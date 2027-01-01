// SPDX-License-Identifier: GPL-2.0
/*
 * KernelSU uapi 6 兼容层实现 (anon_inode:[ksu_driver])
 *
 * 严格约束：
 * 1. 不注册 kprobe / ftrace，不改写 syscall table；
 * 2. 不调用任何 SELinux 策略写入或重载接口；SET_SEPOLICY 仅做安全 no-op 返回 0；
 * 3. 仅使用真机已导出符号（anon_inode_getfd, __kmalloc, kfree, mutex_*, copy_*_user 等）；
 * 4. unlocked_ioctl 上下文全程可睡眠，仅在 mutex 临界区内更新内存状态，严禁自旋锁睡眠。
 */

#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/wait.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "ksu_plu_internal.h"
#include "ksu_profile_apply.h"
#include "ksu_sulog.h"
#include "ksu_uapi_v6.h"

/* 编译期校验 uapi 6 全部关键结构体大小与字段偏移（对齐 APK 逆向结果） */
static_assert(sizeof(struct ksu_get_info_cmd) == 16,
	      "ksu_get_info_cmd 大小必须为 16 字节");
static_assert(offsetof(struct ksu_get_info_cmd, flags) == 4,
	      "ksu_get_info_cmd.flags 偏移必须为 4");
static_assert(offsetof(struct ksu_get_info_cmd, uapi_version) == 12,
	      "ksu_get_info_cmd.uapi_version 偏移必须为 12");
static_assert(sizeof(struct ksu_new_get_allow_list_hdr) == 4,
	      "ksu_new_get_allow_list_hdr 大小必须为 4 字节");
static_assert(sizeof(struct ksu_uid_granted_root_cmd) == 8,
	      "ksu_uid_granted_root_cmd 大小必须为 8 字节");
static_assert(sizeof(struct ksu_uid_should_umount_cmd) == 8,
	      "ksu_uid_should_umount_cmd 大小必须为 8 字节");
static_assert(sizeof(struct ksu_root_profile) == 0xf8,
	      "ksu_root_profile 大小必须为 0xf8 字节");
static_assert(sizeof(struct ksu_app_profile) == 0x310,
	      "ksu_app_profile 大小必须为 0x310 字节");
static_assert(offsetof(struct ksu_app_profile, current_uid) == 0x104,
	      "ksu_app_profile.current_uid 偏移必须为 0x104");
static_assert(offsetof(struct ksu_app_profile, allow_su) == 0x108,
	      "ksu_app_profile.allow_su 偏移必须为 0x108");
static_assert(offsetof(struct ksu_app_profile, rp_config.use_default) == 0x110,
	      "ksu_app_profile.rp_config.use_default 偏移必须为 0x110");
static_assert(offsetof(struct ksu_app_profile, rp_config.template_name) == 0x111,
	      "ksu_app_profile.rp_config.template_name 偏移必须为 0x111");
static_assert(offsetof(struct ksu_app_profile, rp_config.profile.uid) == 0x218,
	      "ksu_app_profile.rp_config.profile.uid 偏移必须为 0x218");
static_assert(offsetof(struct ksu_app_profile, rp_config.profile.capabilities) == 0x2a8,
	      "ksu_app_profile.rp_config.profile.capabilities 偏移必须为 0x2a8");
static_assert(offsetof(struct ksu_app_profile, rp_config.profile.selinux_domain) == 0x2c0,
	      "ksu_app_profile.rp_config.profile.selinux_domain 偏移必须为 0x2c0");
static_assert(offsetof(struct ksu_app_profile, rp_config.profile.namespaces) == 0x300,
	      "ksu_app_profile.rp_config.profile.namespaces 偏移必须为 0x300");
static_assert(offsetof(struct ksu_app_profile, rp_config.profile.flags) == 0x308,
	      "ksu_app_profile.rp_config.profile.flags 偏移必须为 0x308");
static_assert(sizeof(struct ksu_get_feature_cmd) == 24,
	      "ksu_get_feature_cmd 大小必须为 24 字节");
static_assert(sizeof(struct ksu_set_feature_cmd) == 16,
	      "ksu_set_feature_cmd 大小必须为 16 字节");
static_assert(sizeof(struct ksu_get_wrapper_fd_cmd) == 8,
	      "ksu_get_wrapper_fd_cmd 大小必须为 8 字节");
static_assert(sizeof(struct ksu_manage_mark_cmd) == 12,
	      "ksu_manage_mark_cmd 大小必须为 12 字节");
static_assert(sizeof(struct ksu_add_try_umount_cmd) == 16,
	      "ksu_add_try_umount_cmd 大小必须为 16 字节");
static_assert(sizeof(struct ksu_lookup_symbols_cmd) == 24,
	      "ksu_lookup_symbols_cmd 大小必须为 24 字节");
static_assert(sizeof(struct ksu_batch_cmd_v16) == 24,
	      "ksu_batch_cmd_v16 大小必须为 24 字节");
static_assert(sizeof(struct ksu_check_fastbootd_cmd) == 1,
	      "ksu_check_fastbootd_cmd 大小必须为 1 字节");
static_assert(sizeof(struct ksu_uid_policy) == 8,
	      "ksu_uid_policy 大小必须为 8 字节");
static_assert(sizeof(struct ksu_get_uid_policy_snapshot_cmd) == 32,
	      "ksu_get_uid_policy_snapshot_cmd 大小必须为 32 字节");
static_assert(offsetof(struct ksu_get_uid_policy_snapshot_cmd, manager_appid) == 24,
	      "ksu_get_uid_policy_snapshot_cmd.manager_appid 偏移必须为 24");
static_assert(sizeof(struct ksu_get_uid_policy_event_fd_cmd) == 16,
	      "ksu_get_uid_policy_event_fd_cmd 大小必须为 16 字节");
static_assert(sizeof(struct ksu_uid_policy_event) == 8,
	      "ksu_uid_policy_event 大小必须为 8 字节");
static_assert(sizeof(struct ksu_get_full_version_cmd) == 64,
	      "ksu_get_full_version_cmd 大小必须为 64 字节");

#define KSU_V6_MAX_PROFILES	256U
#define KSU_V6_MAX_DISABLED	64U

static DEFINE_MUTEX(ksu_v6_lock);
static struct ksu_app_profile ksu_v6_profiles[KSU_V6_MAX_PROFILES];
static u32 ksu_v6_profile_count;

static u64 ksu_feature_su_compat = 1ULL;
static u64 ksu_feature_kernel_umount;
static u64 ksu_feature_sulog;
static u64 ksu_feature_shell_adb_only;
static u32 ksu_event_flags;
#define KSU_V6_MAX_MANAGERS	4U
static u32 ksu_manager_appid;
static u32 ksu_manager_appids[KSU_V6_MAX_MANAGERS];
static bool ksu_manager_is_finasu[KSU_V6_MAX_MANAGERS];
static u32 ksu_manager_count;
static atomic_t ksu_fast_mgr_uid = ATOMIC_INIT(0);
static atomic_t ksu_fast_mgr_uids[KSU_V6_MAX_MANAGERS];
static atomic_t ksu_fast_su_compat = ATOMIC_INIT(1);
static atomic_t ksu_fast_shell_adb_only = ATOMIC_INIT(0);
static atomic64_t ksu_uid_policy_gen = ATOMIC64_INIT(1);
static DECLARE_WAIT_QUEUE_HEAD(ksu_uid_policy_wq);

struct ksu_disabled_entry {
	pid_t tgid;
	u32 uid;
};

static DEFINE_SPINLOCK(ksu_escape_lock);
static struct ksu_disabled_entry ksu_escape_ring[KSU_V6_MAX_DISABLED];
static u32 ksu_escape_head;
static u32 ksu_escape_count;

void ksu_v6_notify_uid_policy_changed(void)
{
	atomic64_inc(&ksu_uid_policy_gen);
	wake_up_interruptible(&ksu_uid_policy_wq);
}

static bool ksu_v6_is_manager_uid_locked(u32 uid)
{
	u32 i;

	if (uid == 0U)
		return false;
	if (ksu_manager_appid != 0U && uid == ksu_manager_appid)
		return true;
	for (i = 0U; i < ksu_manager_count; i++) {
		if (ksu_manager_appids[i] == uid)
			return true;
	}
	return false;
}

static bool ksu_v6_caller_is_finasu(void)
{
	u32 uid = from_kuid(&init_user_ns, current_uid());
	u32 i;
	bool hit = false;

	mutex_lock(&ksu_v6_lock);
	for (i = 0U; i < ksu_manager_count; i++) {
		if (ksu_manager_appids[i] == uid) {
			hit = ksu_manager_is_finasu[i];
			break;
		}
	}
	mutex_unlock(&ksu_v6_lock);
	return hit;
}

void ksu_v6_set_manager_appid(u32 uid)
{
	mutex_lock(&ksu_v6_lock);
	ksu_manager_appid = uid;
	atomic_set(&ksu_fast_mgr_uid, (int)uid);
	if (uid >= 10000U && !ksu_v6_is_manager_uid_locked(uid) &&
	    ksu_manager_count < KSU_V6_MAX_MANAGERS) {
		ksu_manager_appids[ksu_manager_count] = uid;
		ksu_manager_is_finasu[ksu_manager_count] = false;
		atomic_set(&ksu_fast_mgr_uids[ksu_manager_count], (int)uid);
		ksu_manager_count++;
	}
	mutex_unlock(&ksu_v6_lock);
	ksu_v6_notify_uid_policy_changed();
}

/*
 * 支持官方 KernelSU (me.weishu.kernelsu) 与 FinaSU (me.yuki.fina / .pr)
 * 最多 4 个受信任管理器 UID 共存，同时记录各自管理器类型以便 Feature ID 精确映射。
 */
bool ksu_v6_try_bind_manager_appid_ex(u32 uid, bool is_finasu)
{
	bool bound = false;
	bool changed = false;
	u32 i;

	if (uid < 10000U)
		return false;

	mutex_lock(&ksu_v6_lock);
	for (i = 0U; i < ksu_manager_count; i++) {
		if (ksu_manager_appids[i] == uid) {
			if (is_finasu)
				ksu_manager_is_finasu[i] = true;
			bound = true;
			break;
		}
	}
	if (!bound && ksu_manager_count < KSU_V6_MAX_MANAGERS) {
		ksu_manager_appids[ksu_manager_count] = uid;
		ksu_manager_is_finasu[ksu_manager_count] = is_finasu;
		atomic_set(&ksu_fast_mgr_uids[ksu_manager_count], (int)uid);
		ksu_manager_count++;
		if (ksu_manager_appid == 0U) {
			ksu_manager_appid = uid;
			atomic_set(&ksu_fast_mgr_uid, (int)uid);
		}
		bound = true;
		changed = true;
	}
	mutex_unlock(&ksu_v6_lock);
	if (changed)
		ksu_v6_notify_uid_policy_changed();
	return bound;
}

bool ksu_v6_try_bind_manager_appid(u32 uid)
{
	return ksu_v6_try_bind_manager_appid_ex(uid, false);
}

u32 ksu_v6_get_manager_appid(void)
{
	u32 uid;

	mutex_lock(&ksu_v6_lock);
	uid = ksu_manager_appid;
	mutex_unlock(&ksu_v6_lock);
	return uid;
}

u32 ksu_v6_get_manager_appid_atomic(void)
{
	return (u32)atomic_read(&ksu_fast_mgr_uid);
}

bool ksu_v6_is_manager_uid_atomic(u32 uid)
{
	u32 i;
	u32 mgr;

	if (uid == 0U)
		return false;
	mgr = (u32)atomic_read(&ksu_fast_mgr_uid);
	if (mgr != 0U && uid == mgr)
		return true;
	for (i = 0U; i < KSU_V6_MAX_MANAGERS; i++) {
		u32 slot = (u32)atomic_read(&ksu_fast_mgr_uids[i]);

		if (slot != 0U && slot == uid)
			return true;
	}
	return false;
}

bool ksu_v6_su_compat_enabled_atomic(void)
{
	return atomic_read(&ksu_fast_su_compat) != 0;
}

bool ksu_v6_shell_su_adb_only_atomic(void)
{
	return atomic_read(&ksu_fast_shell_adb_only) != 0;
}

bool ksu_v6_lookup_root_profile_by_uid(u32 uid, struct ksu_root_profile *out)
{
	u32 i;
	bool found = false;

	if (!out || uid == 0U)
		return false;

	mutex_lock(&ksu_v6_lock);
	for (i = 0U; i < ksu_v6_profile_count; i++) {
		const struct ksu_app_profile *p = &ksu_v6_profiles[i];

		if ((u32)p->current_uid == uid && p->allow_su &&
		    !p->rp_config.use_default) {
			memcpy(out, &p->rp_config.profile, sizeof(*out));
			found = true;
			break;
		}
	}
	mutex_unlock(&ksu_v6_lock);
	return found;
}

bool ksu_v6_escape_disabled_atomic(void)
{
	unsigned long flags;
	pid_t tgid;
	u32 uid;
	bool hit = false;
	u32 i;

	if (!current)
		return false;

	tgid = current->tgid;
	uid = from_kuid(&init_user_ns, current_uid());

	spin_lock_irqsave(&ksu_escape_lock, flags);
	for (i = 0U; i < ksu_escape_count; i++) {
		if (ksu_escape_ring[i].tgid == tgid &&
		    ksu_escape_ring[i].uid == uid) {
			hit = true;
			break;
		}
	}
	spin_unlock_irqrestore(&ksu_escape_lock, flags);
	return hit;
}

static void ksu_v6_disable_escape_current(void)
{
	unsigned long flags;
	pid_t tgid;
	u32 uid;
	u32 i;

	if (!current)
		return;

	tgid = current->tgid;
	uid = from_kuid(&init_user_ns, current_uid());

	spin_lock_irqsave(&ksu_escape_lock, flags);
	for (i = 0U; i < ksu_escape_count; i++) {
		if (ksu_escape_ring[i].tgid == tgid &&
		    ksu_escape_ring[i].uid == uid) {
			spin_unlock_irqrestore(&ksu_escape_lock, flags);
			return;
		}
	}
	ksu_escape_ring[ksu_escape_head] = (struct ksu_disabled_entry){
		.tgid = tgid,
		.uid = uid,
	};
	ksu_escape_head = (ksu_escape_head + 1U) % KSU_V6_MAX_DISABLED;
	if (ksu_escape_count < KSU_V6_MAX_DISABLED)
		ksu_escape_count++;
	spin_unlock_irqrestore(&ksu_escape_lock, flags);
}

u32 ksu_v6_export_profiles_locked(void *dst, u32 max_cnt)
{
	u32 cnt;

	if (!dst || max_cnt == 0U)
		return 0U;

	mutex_lock(&ksu_v6_lock);
	cnt = ksu_v6_profile_count;
	if (cnt > max_cnt)
		cnt = max_cnt;
	if (cnt > 0U)
		memcpy(dst, ksu_v6_profiles,
		       cnt * sizeof(struct ksu_app_profile));
	mutex_unlock(&ksu_v6_lock);
	return cnt;
}

void ksu_v6_import_profiles(const void *src, u32 count)
{
	u32 cnt = count;

	if (!src && count > 0U)
		return;
	if (cnt > KSU_V6_MAX_PROFILES)
		cnt = KSU_V6_MAX_PROFILES;

	mutex_lock(&ksu_v6_lock);
	memset(ksu_v6_profiles, 0, sizeof(ksu_v6_profiles));
	if (cnt > 0U)
		memcpy(ksu_v6_profiles, src,
		       cnt * sizeof(struct ksu_app_profile));
	ksu_v6_profile_count = cnt;
	mutex_unlock(&ksu_v6_lock);
	ksu_v6_notify_uid_policy_changed();
}

bool ksu_v6_is_privileged_uid(u32 uid)
{
	bool allowed;
	u32 mgr;
	u32 cur_uid;
	u32 cur_euid;

	if (ksu_v6_escape_disabled_atomic())
		return false;

	if (uid == 0U)
		return true;

	cur_uid = from_kuid(&init_user_ns, current_uid());
	cur_euid = from_kuid(&init_user_ns, current_euid());
	if (uid == 2000U && cur_uid == 2000U &&
	    !ksu_shell_adb_policy_allow(
		    ksu_v6_shell_su_adb_only_atomic() ? 1 : 0, cur_uid,
		    cur_euid, ksu_task_is_adb_shell(current) ? 1 : 0))
		return false;

	(void)mgr;
	if (ksu_v6_is_manager_uid_atomic(uid))
		return true;

	mutex_lock(&ksu_allow_lock);
	allowed = ksu_uid_allowed_locked(uid);
	mutex_unlock(&ksu_allow_lock);
	return allowed;
}

bool ksu_v6_get_su_enabled(void)
{
	bool enabled;

	mutex_lock(&ksu_v6_lock);
	enabled = ksu_feature_su_compat != 0ULL;
	mutex_unlock(&ksu_v6_lock);
	return enabled;
}

void ksu_v6_set_su_enabled(bool enabled)
{
	mutex_lock(&ksu_v6_lock);
	ksu_feature_su_compat = enabled ? 1ULL : 0ULL;
	atomic_set(&ksu_fast_su_compat, enabled ? 1 : 0);
	mutex_unlock(&ksu_v6_lock);
}

u32 ksu_v6_copy_allow_uids(u32 *buf, u32 max_cnt)
{
	u32 total;

	mutex_lock(&ksu_allow_lock);
	total = ksu_allow_count;
	if (total > max_cnt)
		total = max_cnt;
	if (total > 0U)
		memcpy(buf, ksu_allow_uids, total * sizeof(u32));
	mutex_unlock(&ksu_allow_lock);
	return total;
}

u32 ksu_v6_copy_deny_uids(u32 *buf, u32 max_cnt)
{
	u32 total = 0U;
	u32 i;

	mutex_lock(&ksu_v6_lock);
	for (i = 0; i < ksu_v6_profile_count && total < max_cnt; i++) {
		if (!ksu_v6_profiles[i].allow_su)
			buf[total++] = (u32)ksu_v6_profiles[i].current_uid;
	}
	mutex_unlock(&ksu_v6_lock);
	return total;
}

bool ksu_v6_uid_should_umount(u32 uid)
{
	bool allowed;
	bool umount = false;
	u32 i;

	mutex_lock(&ksu_allow_lock);
	allowed = ksu_uid_allowed_locked(uid);
	mutex_unlock(&ksu_allow_lock);

	if (allowed)
		return false;

	mutex_lock(&ksu_v6_lock);
	if (ksu_feature_kernel_umount)
		umount = true;
	for (i = 0; i < ksu_v6_profile_count; i++) {
		if ((u32)ksu_v6_profiles[i].current_uid == uid &&
		    !ksu_v6_profiles[i].allow_su) {
			umount = ksu_v6_profiles[i].nrp_config.profile.umount_modules != 0U;
			break;
		}
	}
	mutex_unlock(&ksu_v6_lock);
	return umount;
}

static bool ksu_v6_caller_is_privileged(void)
{
	u32 uid = from_kuid(&init_user_ns, current_uid());
	u32 euid = from_kuid(&init_user_ns, current_euid());

	if (ksu_v6_escape_disabled_atomic())
		return false;

	if (uid == 0U || euid == 0U)
		return true;
	return ksu_v6_is_privileged_uid(uid);
}

bool ksu_v6_caller_is_admin(void)
{
	u32 uid = from_kuid(&init_user_ns, current_uid());
	u32 euid = from_kuid(&init_user_ns, current_euid());
	u32 mgr;

	if (uid == 0U || euid == 0U)
		return true;

	(void)mgr;
	return ksu_v6_is_manager_uid_atomic(uid);
}

static struct ksu_app_profile *ksu_find_profile_locked(const char *key)
{
	u32 i;

	for (i = 0; i < ksu_v6_profile_count; i++) {
		if (strncmp(ksu_v6_profiles[i].key, key,
			    KSU_MAX_PACKAGE_NAME) == 0)
			return &ksu_v6_profiles[i];
	}
	return NULL;
}

static int ksu_handle_get_info(void __user *uarg, bool legacy_12b)
{
	struct ksu_get_info_cmd info;
	size_t copy_sz = legacy_12b ? 12U : sizeof(info);

	memset(&info, 0, sizeof(info));
	info.version = KSU_KERNEL_VER_CODE;
	info.flags = KSU_GET_INFO_FLAG_LKM | KSU_GET_INFO_FLAG_LATE_LOAD |
		     KSU_GET_INFO_FLAG_HOOK_TRACEPOINT |
		     KSU_GET_INFO_FLAG_HOOK_READY;
	if (ksu_v6_caller_is_admin())
		info.flags |= KSU_GET_INFO_FLAG_MANAGER;
	info.features = KSU_FEATURE_MAX - 1U;
	info.uapi_version = KSU_UAPI_VERSION;

	if (copy_to_user(uarg, &info, copy_sz))
		return -EFAULT;
	return 0;
}

static int ksu_handle_get_allow_list(void __user *uarg, bool allow_mode)
{
	struct ksu_new_get_allow_list_hdr hdr;
	u32 *tmp_uids;
	u32 total;
	u16 to_copy;

	if (!ksu_v6_caller_is_privileged())
		return -EPERM;

	if (copy_from_user(&hdr, uarg, sizeof(hdr)))
		return -EFAULT;

	tmp_uids = kmalloc_array(KSU_PLU_STORE_MAX_UIDS, sizeof(u32),
				 GFP_KERNEL);
	if (!tmp_uids)
		return -ENOMEM;

	if (allow_mode)
		total = ksu_v6_copy_allow_uids(tmp_uids, KSU_PLU_STORE_MAX_UIDS);
	else
		total = ksu_v6_copy_deny_uids(tmp_uids, KSU_PLU_STORE_MAX_UIDS);

	to_copy = hdr.count;
	if (to_copy > total)
		to_copy = (u16)total;
	if (to_copy > 0U &&
	    copy_to_user((u8 __user *)uarg + sizeof(hdr), tmp_uids,
			 to_copy * sizeof(u32))) {
		kfree(tmp_uids);
		return -EFAULT;
	}
	kfree(tmp_uids);

	hdr.count = to_copy;
	hdr.total_count = (u16)total;

	if (copy_to_user(uarg, &hdr, sizeof(hdr)))
		return -EFAULT;
	return 0;
}

int ksu_v6_handle_get_app_profile_user(void __user *uarg)
{
	struct ksu_app_profile *req;
	struct ksu_app_profile *found;
	int ret = 0;

	if (!ksu_v6_caller_is_privileged())
		return -EPERM;

	req = kmalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;

	if (copy_from_user(req, uarg, sizeof(*req))) {
		kfree(req);
		return -EFAULT;
	}

	if (!memchr(req->key, '\0', sizeof(req->key))) {
		kfree(req);
		return -EINVAL;
	}

	mutex_lock(&ksu_v6_lock);
	found = ksu_find_profile_locked(req->key);
	if (found) {
		memcpy(req, found, sizeof(*req));
	} else {
		ret = -ENOENT;
	}
	mutex_unlock(&ksu_v6_lock);

	if (ret == 0 && copy_to_user(uarg, req, sizeof(*req)))
		ret = -EFAULT;

	kfree(req);
	return ret;
}

int ksu_v6_handle_set_app_profile_user(void __user *uarg)
{
	struct ksu_app_profile *req;
	struct ksu_app_profile *slot;
	int ret = 0;

	if (!ksu_v6_caller_is_admin())
		return -EPERM;

	req = kmalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;

	if (copy_from_user(req, uarg, sizeof(*req))) {
		kfree(req);
		return -EFAULT;
	}

	if (req->version != KSU_APP_PROFILE_VER ||
	    !memchr(req->key, '\0', sizeof(req->key))) {
		kfree(req);
		return -EINVAL;
	}

	mutex_lock(&ksu_v6_lock);
	slot = ksu_find_profile_locked(req->key);
	if (!slot) {
		if (ksu_v6_profile_count >= KSU_V6_MAX_PROFILES) {
			mutex_unlock(&ksu_v6_lock);
			kfree(req);
			return -ENOSPC;
		}
		slot = &ksu_v6_profiles[ksu_v6_profile_count++];
	}
	memcpy(slot, req, sizeof(*slot));
	mutex_unlock(&ksu_v6_lock);

	/* 同步更新底层白名单，并在无 uid 变动时也触发异步落盘保存 Profile */
	if (req->current_uid > 0) {
		mutex_lock(&ksu_allow_lock);
		if (req->allow_su)
			ret = ksu_add_uid_locked((u32)req->current_uid);
		else
			(void)ksu_del_uid_locked((u32)req->current_uid);
		mutex_unlock(&ksu_allow_lock);
	}
	ksu_allowlist_store_schedule_save();
	ksu_v6_notify_uid_policy_changed();

	kfree(req);
	return ret;
}

static int ksu_handle_get_feature(void __user *uarg)
{
	struct ksu_get_feature_cmd cmd;
	bool is_finasu = ksu_v6_caller_is_finasu();

	if (copy_from_user(&cmd, uarg, sizeof(cmd)))
		return -EFAULT;

	mutex_lock(&ksu_v6_lock);
	switch (cmd.id) {
	case KSU_FEATURE_SU_COMPAT:
		cmd.value = ksu_feature_su_compat;
		cmd.supported = 1U;
		break;
	case KSU_FEATURE_KERNEL_UMOUNT:
		cmd.value = ksu_feature_kernel_umount;
		cmd.supported = 1U;
		break;
	case KSU_FEATURE_SULOG:
		cmd.value = ksu_feature_sulog;
		cmd.supported = 1U;
		break;
	case KSU_FEATURE_SHELL_SU_ADB_ONLY:
		/* 官方 KernelSU v3.3.2 中 id=6 为 shell_su_adb_only；FinaSU 中 id=6 为 avc_spoof */
		if (is_finasu) {
			cmd.value = 0ULL;
			cmd.supported = 0U;
		} else {
			cmd.value = ksu_feature_shell_adb_only;
			cmd.supported = 1U;
		}
		break;
	case KSU_FEATURE_FINA_SHELL_SU_ADB_ONLY:
		cmd.value = ksu_feature_shell_adb_only;
		cmd.supported = 1U;
		break;
	case KSU_FEATURE_ADB_ROOT:
	case KSU_FEATURE_SELINUX_HIDE:
	case KSU_FEATURE_FINA_DYNAMIC_MANAGER:
	case KSU_FEATURE_FINA_DYNAMIC_MGR_GRANTS:
	case KSU_FEATURE_FINA_UTS_VIEW:
	case KSU_FEATURE_FINA_MOUNT_VIEW_FILTER:
	default:
		/* 内核开启 HKIP_SELINUX_PROT=y，不支持隐藏/伪造 SELinux 或未启用的扩展特性 */
		cmd.value = 0ULL;
		cmd.supported = 0U;
		break;
	}
	mutex_unlock(&ksu_v6_lock);

	if (copy_to_user(uarg, &cmd, sizeof(cmd)))
		return -EFAULT;
	return 0;
}

static int ksu_handle_set_feature(void __user *uarg)
{
	struct ksu_set_feature_cmd cmd;
	bool is_finasu = ksu_v6_caller_is_finasu();
	bool policy_changed = false;
	int ret = 0;

	if (!ksu_v6_caller_is_admin())
		return -EPERM;

	if (copy_from_user(&cmd, uarg, sizeof(cmd)))
		return -EFAULT;

	mutex_lock(&ksu_v6_lock);
	switch (cmd.id) {
	case KSU_FEATURE_SU_COMPAT:
		ksu_feature_su_compat = cmd.value ? 1ULL : 0ULL;
		atomic_set(&ksu_fast_su_compat, cmd.value ? 1 : 0);
		break;
	case KSU_FEATURE_KERNEL_UMOUNT:
		ksu_feature_kernel_umount = cmd.value ? 1ULL : 0ULL;
		policy_changed = true;
		break;
	case KSU_FEATURE_SULOG:
		ksu_feature_sulog = cmd.value ? 1ULL : 0ULL;
		ksu_sulog_set_enabled(cmd.value != 0ULL);
		break;
	case KSU_FEATURE_SHELL_SU_ADB_ONLY:
		if (is_finasu) {
			ret = -EOPNOTSUPP;
		} else {
			ksu_feature_shell_adb_only = cmd.value ? 1ULL : 0ULL;
			atomic_set(&ksu_fast_shell_adb_only, cmd.value ? 1 : 0);
		}
		break;
	case KSU_FEATURE_FINA_SHELL_SU_ADB_ONLY:
		ksu_feature_shell_adb_only = cmd.value ? 1ULL : 0ULL;
		atomic_set(&ksu_fast_shell_adb_only, cmd.value ? 1 : 0);
		break;
	case KSU_FEATURE_ADB_ROOT:
	case KSU_FEATURE_SELINUX_HIDE:
	default:
		ret = -EOPNOTSUPP;
		break;
	}
	mutex_unlock(&ksu_v6_lock);
	if (policy_changed)
		ksu_v6_notify_uid_policy_changed();
	return ret;
}

static int ksu_handle_lookup_symbols(void __user *uarg)
{
	struct ksu_lookup_symbols_cmd req;
	u64 __user *names_arr;
	u64 __user *addrs_arr;
	u32 found = 0U;
	u32 i;

	if (!ksu_v6_caller_is_admin())
		return -EPERM;

	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;

	if (req.flags != 0U || req.count > KSU_LOOKUP_SYMBOLS_MAX)
		return -EINVAL;

	if (req.count == 0U)
		return 0;

	names_arr = (u64 __user *)(uintptr_t)req.names;
	addrs_arr = (u64 __user *)(uintptr_t)req.addrs;
	if (!names_arr || !addrs_arr)
		return -EFAULT;

	for (i = 0U; i < req.count; i++) {
		u64 name_uptr = 0ULL;
		u64 resolved = 0ULL;
		char sym_name[128];
		long slen;

		if (copy_from_user(&name_uptr, &names_arr[i], sizeof(name_uptr)))
			return -EFAULT;
		if (name_uptr != 0ULL) {
			slen = strncpy_from_user(
				sym_name, (const char __user *)(uintptr_t)name_uptr,
				sizeof(sym_name));
			if (slen < 0)
				return -EFAULT;
			sym_name[sizeof(sym_name) - 1U] = '\0';
			if (slen > 0 && sym_name[0] != '\0') {
				resolved = (u64)kallsyms_lookup_name(sym_name);
				if (resolved != 0ULL)
					found++;
			}
		}
		if (copy_to_user(&addrs_arr[i], &resolved, sizeof(resolved)))
			return -EFAULT;
	}

	return (int)found;
}


/* ---------------- UAPI 7 UID Policy Snapshot & Event FD + FinaSU Full Version ---------------- */

struct ksu_uid_policy_reader {
	struct mutex read_mutex;
	atomic64_t generation;
};

static bool ksu_uid_policy_reader_ready(struct ksu_uid_policy_reader *r)
{
	return (u64)atomic64_read(&ksu_uid_policy_gen) !=
	       (u64)atomic64_read(&r->generation);
}

static ssize_t ksu_uid_policy_read(struct file *filp, char __user *buf,
				   size_t count, loff_t *ppos)
{
	struct ksu_uid_policy_reader *r = filp->private_data;
	struct ksu_uid_policy_event ev;
	int ret;

	(void)ppos;
	if (!r || !buf)
		return -EINVAL;
	if (count == 0U)
		return 0;
	if (count < sizeof(ev))
		return -EINVAL;

	if (filp->f_flags & O_NONBLOCK) {
		if (!mutex_trylock(&r->read_mutex))
			return -EAGAIN;
	} else {
		ret = mutex_lock_interruptible(&r->read_mutex);
		if (ret)
			return ret;
	}

	while (!ksu_uid_policy_reader_ready(r)) {
		if (filp->f_flags & O_NONBLOCK) {
			ret = -EAGAIN;
			goto out;
		}
		ret = wait_event_interruptible(ksu_uid_policy_wq,
					       ksu_uid_policy_reader_ready(r));
		if (ret)
			goto out;
	}

	ev.generation = (u64)atomic64_read(&ksu_uid_policy_gen);
	if (copy_to_user(buf, &ev, sizeof(ev))) {
		ret = -EFAULT;
		goto out;
	}

	atomic64_set(&r->generation, (s64)ev.generation);
	ret = (int)sizeof(ev);
out:
	mutex_unlock(&r->read_mutex);
	return ret;
}

static __poll_t ksu_uid_policy_poll(struct file *filp, poll_table *wait)
{
	struct ksu_uid_policy_reader *r = filp->private_data;

	poll_wait(filp, &ksu_uid_policy_wq, wait);
	if (r && ksu_uid_policy_reader_ready(r))
		return EPOLLIN | EPOLLRDNORM;
	return 0;
}

static int ksu_uid_policy_release(struct inode *inode, struct file *filp)
{
	(void)inode;
	kfree(filp->private_data);
	return 0;
}

static const struct file_operations ksu_uid_policy_fops = {
	.owner		= THIS_MODULE,
	.llseek		= noop_llseek,
	.read		= ksu_uid_policy_read,
	.poll		= ksu_uid_policy_poll,
	.release	= ksu_uid_policy_release,
};

static int ksu_handle_get_uid_policy_event_fd(void __user *uarg)
{
	struct ksu_get_uid_policy_event_fd_cmd cmd;
	struct ksu_uid_policy_reader *r;
	int fd;

	if (!ksu_v6_caller_is_privileged())
		return -EPERM;

	if (copy_from_user(&cmd, uarg, sizeof(cmd)))
		return -EFAULT;
	if (cmd.flags != 0U || cmd.reserved != 0U ||
	    cmd.generation > (u64)atomic64_read(&ksu_uid_policy_gen))
		return -EINVAL;

	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return -ENOMEM;
	mutex_init(&r->read_mutex);
	atomic64_set(&r->generation, (s64)cmd.generation);

	fd = anon_inode_getfd("[ksu_uid_policy]", &ksu_uid_policy_fops, r,
			      O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		kfree(r);
	return fd;
}

static void ksu_snapshot_upsert(struct ksu_uid_policy *arr, u32 *cnt, u32 cap,
				u32 uid, u8 allow_su, u8 umount_modules)
{
	u32 i;

	if (uid == 9999U)
		return;
	for (i = 0U; i < *cnt; i++) {
		if (arr[i].uid == uid) {
			arr[i].allow_su = allow_su;
			arr[i].umount_modules = umount_modules;
			return;
		}
	}
	if (*cnt < cap) {
		arr[*cnt].uid = uid;
		arr[*cnt].allow_su = allow_su;
		arr[*cnt].umount_modules = umount_modules;
		arr[*cnt].reserved = 0U;
	}
	(*cnt)++;
}

static int ksu_handle_get_uid_policy_snapshot(void __user *uarg)
{
	struct ksu_get_uid_policy_snapshot_cmd cmd;
	struct ksu_uid_policy *tmp;
	const u32 max_total = KSU_PLU_STORE_MAX_UIDS + KSU_V6_MAX_PROFILES;
	u32 total = 0U;
	u32 i;
	int ret = 0;

	if (!ksu_v6_caller_is_privileged())
		return -EPERM;

	if (copy_from_user(&cmd, uarg, sizeof(cmd)))
		return -EFAULT;
	if (cmd.reserved[0] || cmd.reserved[1] || cmd.reserved[2])
		return -EINVAL;

	tmp = kmalloc_array(max_total, sizeof(*tmp), GFP_KERNEL);
	if (!tmp)
		return -ENOMEM;

	/* 保持固定锁顺序：先 ksu_v6_lock 后 ksu_allow_lock */
	mutex_lock(&ksu_v6_lock);
	mutex_lock(&ksu_allow_lock);

	cmd.generation = (u64)atomic64_read(&ksu_uid_policy_gen);
	cmd.manager_appid = ksu_manager_appid ? ksu_manager_appid : 0xffffffffU;
	cmd.default_umount_modules = ksu_feature_kernel_umount ? 1U : 0U;

	for (i = 0U; i < ksu_allow_count; i++) {
		ksu_snapshot_upsert(tmp, &total, max_total,
				    ksu_allow_uids[i], 1U, 0U);
	}
	for (i = 0U; i < ksu_v6_profile_count; i++) {
		const struct ksu_app_profile *p = &ksu_v6_profiles[i];
		u32 puid;
		u8 allow;
		u8 umount;

		if (p->current_uid < 0)
			continue;
		puid = (u32)p->current_uid;
		allow = p->allow_su ? 1U : 0U;
		if (allow)
			umount = 0U;
		else if (p->nrp_config.use_default)
			umount = cmd.default_umount_modules;
		else
			umount = p->nrp_config.profile.umount_modules ? 1U : 0U;
		ksu_snapshot_upsert(tmp, &total, max_total, puid, allow, umount);
	}

	mutex_unlock(&ksu_allow_lock);
	mutex_unlock(&ksu_v6_lock);

	cmd.count = total;
	if (cmd.capacity < total) {
		ret = -ENOSPC;
	} else if (total > 0U) {
		if (!cmd.entries ||
		    copy_to_user((void __user *)(uintptr_t)cmd.entries, tmp,
				 total * sizeof(*tmp)))
			ret = -EFAULT;
	}

	kfree(tmp);

	if ((ret == 0 || ret == -ENOSPC) && copy_to_user(uarg, &cmd, sizeof(cmd)))
		ret = -EFAULT;
	return ret;
}

static int ksu_handle_get_full_version(void __user *uarg, size_t out_sz)
{
	char ver[256];

	memset(ver, 0, sizeof(ver));
	strscpy(ver, "3.3.2-plu-finasu", sizeof(ver));
	if (out_sz > sizeof(ver))
		out_sz = sizeof(ver);
	if (copy_to_user(uarg, ver, out_sz))
		return -EFAULT;
	return 0;
}
static long ksu_drv_unlocked_ioctl(struct file *file, unsigned int cmd,
				   unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case KSU_IOCTL_GRANT_ROOT:
		if (!ksu_v6_caller_is_privileged())
			return -EPERM;
		return ksu_grant_current_root();
	case KSU_IOCTL_GET_INFO:
		return ksu_handle_get_info(uarg, false);
	case KSU_IOCTL_GET_INFO_LEGACY:
		return ksu_handle_get_info(uarg, true);
	case KSU_IOCTL_REPORT_EVENT: {
		struct ksu_report_event_cmd ev;

		if (!ksu_v6_caller_is_admin())
			return -EPERM;
		if (copy_from_user(&ev, uarg, sizeof(ev)))
			return -EFAULT;
		mutex_lock(&ksu_v6_lock);
		if (ev.event > 0U && ev.event < 32U)
			ksu_event_flags |= (1U << ev.event);
		mutex_unlock(&ksu_v6_lock);
		return 0;
	}
	case KSU_IOCTL_SET_SEPOLICY: {
		struct ksu_set_sepolicy_cmd sep;

		if (!ksu_v6_caller_is_admin())
			return -EPERM;
		if (copy_from_user(&sep, uarg, sizeof(sep)))
			return -EFAULT;
		/*
		 * 安全 no-op：目标机型启用 CONFIG_HKIP_SELINUX_PROT=y，
		 * 严禁修改或重载 SELinux policydb，直接返回 0 表示无策略变更。
		 */
		return 0;
	}
	case KSU_IOCTL_CHECK_SAFEMODE: {
		struct ksu_check_safemode_cmd sm;

		sm.in_safe_mode = 0U;
		if (copy_to_user(uarg, &sm, sizeof(sm)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_CHECK_FASTBOOTD_RESCUE: {
		struct ksu_check_fastbootd_cmd fb;

		fb.in_fastbootd_rescue = 0U;
		if (copy_to_user(uarg, &fb, sizeof(fb)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_NEW_GET_ALLOW_LIST:
	case KSU_IOCTL_GET_ALLOW_LIST_LEGACY:
		return ksu_handle_get_allow_list(uarg, true);
	case KSU_IOCTL_NEW_GET_DENY_LIST:
	case KSU_IOCTL_GET_DENY_LIST_LEGACY:
		return ksu_handle_get_allow_list(uarg, false);
	case KSU_IOCTL_UID_GRANTED_ROOT: {
		struct ksu_uid_granted_root_cmd req;
		bool allowed;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		mutex_lock(&ksu_allow_lock);
		allowed = ksu_uid_allowed_locked(req.uid);
		mutex_unlock(&ksu_allow_lock);
		req.granted = allowed ? 1U : 0U;
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_UID_SHOULD_UMOUNT: {
		struct ksu_uid_should_umount_cmd req;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;

		req.should_umount = ksu_v6_uid_should_umount(req.uid) ? 1U : 0U;
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_GET_MANAGER_APPID:
	case KSU_IOCTL_GET_MANAGER_APPID_RO: {
		struct ksu_get_manager_appid_cmd req;

		req.appid = ksu_v6_get_manager_appid();
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_GET_APP_PROFILE:
		return ksu_v6_handle_get_app_profile_user(uarg);
	case KSU_IOCTL_SET_APP_PROFILE:
		return ksu_v6_handle_set_app_profile_user(uarg);
	case KSU_IOCTL_GET_FEATURE:
		return ksu_handle_get_feature(uarg);
	case KSU_IOCTL_SET_FEATURE:
		return ksu_handle_set_feature(uarg);
	case KSU_IOCTL_GET_WRAPPER_FD:
		/* 无内核 wrapper fd 需求，返回 -EOPNOTSUPP 令 ksud 安全跳过 */
		return -EOPNOTSUPP;
	case KSU_IOCTL_GET_SULOG_FD: {
		struct ksu_get_sulog_fd_cmd req;

		if (!ksu_v6_caller_is_admin())
			return -EPERM;
		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		return ksu_sulog_get_fd(req.flags);
	}
	case KSU_IOCTL_MANAGE_MARK: {
		struct ksu_manage_mark_cmd req;

		if (!ksu_v6_caller_is_admin())
			return -EPERM;
		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		req.result = 0U;
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case KSU_IOCTL_NUKE_EXT4_SYSFS:
	case KSU_IOCTL_ADD_TRY_UMOUNT:
	case KSU_IOCTL_SET_INIT_PGRP:
		if (!ksu_v6_caller_is_admin())
			return -EPERM;
		return 0;
	case KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT:
		ksu_v6_disable_escape_current();
		return 0;
	case KSU_IOCTL_LOOKUP_SYMBOLS:
		return ksu_handle_lookup_symbols(uarg);
	case KSU_IOCTL_GET_UID_POLICY_SNAPSHOT:
		return ksu_handle_get_uid_policy_snapshot(uarg);
	case KSU_IOCTL_GET_UID_POLICY_EVENT_FD:
		return ksu_handle_get_uid_policy_event_fd(uarg);
	case KSU_IOCTL_GET_FULL_VERSION:
		return ksu_handle_get_full_version(uarg, sizeof(struct ksu_get_full_version_cmd));
	case KSU_IOCTL_GET_FULL_VERSION_COMPAT:
		return ksu_handle_get_full_version(uarg, 255U);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations ksu_drv_fops = {
	.owner		= THIS_MODULE,
	.unlocked_ioctl	= ksu_drv_unlocked_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl	= ksu_drv_unlocked_ioctl,
#endif
};

const struct file_operations *ksu_uapi_v6_get_driver_fops(void)
{
	return &ksu_drv_fops;
}

/*
 * 创建名字为 [ksu_driver] 的匿名 inode fd，供用户态读取 /proc/self/fd/N
 * 获得 "anon_inode:[ksu_driver]" 并跨 exec 传递给 ksud / 管理器。
 */
int ksu_uapi_v6_get_driver_fd(u32 flags)
{
	int fd_flags = O_RDWR;

	if (flags & 1U)
		fd_flags |= O_CLOEXEC;

	return anon_inode_getfd(KSU_DRIVER_ANON_NAME, &ksu_drv_fops, NULL,
				fd_flags);
}

/*
 * 预分配未安装 fd 与匿名 file 对象，供 ioctl 路径在 copy_to_user 成功后
 * 再原子执行 fd_install，避免拷贝失败时向进程泄漏已暴露的 fd。
 */
int ksu_uapi_v6_prepare_driver_fd(u32 flags, struct file **out_file)
{
	int fd_flags = O_RDWR;
	struct file *filp;
	int fd;

	if (!out_file)
		return -EINVAL;
	*out_file = NULL;

	if (flags & 1U)
		fd_flags |= O_CLOEXEC;

	fd = get_unused_fd_flags(fd_flags);
	if (fd < 0)
		return fd;

	filp = anon_inode_getfile(KSU_DRIVER_ANON_NAME, &ksu_drv_fops, NULL,
				  fd_flags);
	if (IS_ERR(filp)) {
		put_unused_fd(fd);
		return PTR_ERR(filp);
	}

	*out_file = filp;
	return fd;
}
