// SPDX-License-Identifier: GPL-2.0
/*
 * HUAWEI PLU-AL10 (5.10.43) KernelSU 型提权核心内核模块 (kernelsu.ko)
 *
 * 设计要点：
 * 1. 目标内核未开启 CONFIG_KPROBES / CONFIG_FUNCTION_TRACER，且启用了
 *    CONFIG_HKIP_SELINUX_PROT=y 与 CONFIG_CFI_CLANG=y + CONFIG_HKIP_CFI_HARDEN=y；
 * 2. 严禁修改 syscall table 或重载/写入 SELinux 策略；
 * 3. 保留 /dev/ksu_plu miscdevice 原私有接口不变，并新增 KSU_PLU_IOC_GET_DRIVER_FD
 *    用于向包装器下发 anon_inode:[ksu_driver] fd，以接入官方 KernelSU uapi 6；
 * 4. 内部仅调用真机已导出且含完整 CRC 的内核 API（prepare_creds / commit_creds）。
 */

#include <linux/bitops.h>
#include <linux/build_bug.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/seccomp.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/thread_info.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "ksu_plu_internal.h"
#include "ksu_plu_uapi.h"
#include "ksu_policy_store.h"
#include "ksu_profile_apply.h"
#include "ksu_sulog.h"
#include "ksu_uapi_v6.h"

/* 编译期强校验真机实测结构体偏移，防止任何头文件或配置漂移 */
static_assert(offsetof(struct module, safe_cfi_area) == 0xf0,
	      "struct module.safe_cfi_area 偏移不匹配");
static_assert(offsetof(struct module, init) == 0x178,
	      "struct module.init 偏移不匹配");
static_assert(offsetof(struct module, core_layout) == 0x180,
	      "struct module.core_layout 偏移不匹配");
static_assert(offsetof(struct module, init_layout) == 0x1d0,
	      "struct module.init_layout 偏移不匹配");
static_assert(offsetof(struct module, kallsyms) == 0x280,
	      "struct module.kallsyms 偏移不匹配");

static_assert(offsetof(struct task_struct, policy) == 0x7c8,
	      "struct task_struct.policy 偏移不匹配");
static_assert(offsetof(struct task_struct, tasks) == 0x868,
	      "struct task_struct.tasks 偏移不匹配");
static_assert(offsetof(struct task_struct, active_mm) == 0x8c0,
	      "struct task_struct.active_mm 偏移不匹配");
static_assert(offsetof(struct task_struct, pid) == 0x978,
	      "struct task_struct.pid 偏移不匹配");
static_assert(offsetof(struct task_struct, tgid) == 0x97c,
	      "struct task_struct.tgid 偏移不匹配");
static_assert(offsetof(struct task_struct, real_parent) == 0x988,
	      "struct task_struct.real_parent 偏移不匹配");
static_assert(offsetof(struct task_struct, real_cred) == 0xb50,
	      "struct task_struct.real_cred 偏移不匹配");
static_assert(offsetof(struct task_struct, cred) == 0xb58,
	      "struct task_struct.cred 偏移不匹配");
static_assert(offsetof(struct task_struct, comm) == 0xb68,
	      "struct task_struct.comm 偏移不匹配");
static_assert(offsetof(struct task_struct, signal) == 0xba0,
	      "struct task_struct.signal 偏移不匹配");
static_assert(offsetof(struct task_struct, pi_lock) == 0xc48,
	      "struct task_struct.pi_lock 偏移不匹配");
static_assert(offsetof(struct task_struct, thread_info) == 0x0,
	      "struct task_struct.thread_info 偏移不匹配");
static_assert(offsetof(struct thread_info, flags) == 0x0,
	      "struct thread_info.flags 偏移不匹配");
static_assert(offsetof(struct task_struct, atomic_flags) == 0x940,
	      "struct task_struct.atomic_flags 偏移不匹配");
static_assert(offsetof(struct task_struct, sighand) == 0xba8,
	      "struct task_struct.sighand 偏移不匹配");
static_assert(offsetof(struct task_struct, seccomp) == 0xc10,
	      "struct task_struct.seccomp 偏移不匹配");
static_assert(offsetof(struct seccomp, mode) == 0x0,
	      "struct seccomp.mode 偏移不匹配");
static_assert(offsetof(struct seccomp, filter_count) == 0x4,
	      "struct seccomp.filter_count 偏移不匹配");
static_assert(offsetof(struct seccomp, filter) == 0x8,
	      "struct seccomp.filter 偏移不匹配");
static_assert(offsetof(struct sighand_struct, siglock) == 0x0,
	      "struct sighand_struct.siglock 偏移不匹配");
static_assert(TIF_SECCOMP == 11,
	      "TIF_SECCOMP 位偏移不匹配");
static_assert(PFA_NO_NEW_PRIVS == 0,
	      "PFA_NO_NEW_PRIVS 位偏移不匹配");
static_assert(SECCOMP_MODE_DISABLED == 0,
	      "SECCOMP_MODE_DISABLED 枚举值不匹配");

static_assert(offsetof(struct cred, uid) == 0x04,
	      "struct cred.uid 偏移不匹配");
static_assert(offsetof(struct cred, gid) == 0x08,
	      "struct cred.gid 偏移不匹配");
static_assert(offsetof(struct cred, suid) == 0x0c,
	      "struct cred.suid 偏移不匹配");
static_assert(offsetof(struct cred, sgid) == 0x10,
	      "struct cred.sgid 偏移不匹配");
static_assert(offsetof(struct cred, euid) == 0x14,
	      "struct cred.euid 偏移不匹配");
static_assert(offsetof(struct cred, egid) == 0x18,
	      "struct cred.egid 偏移不匹配");
static_assert(offsetof(struct cred, fsuid) == 0x1c,
	      "struct cred.fsuid 偏移不匹配");
static_assert(offsetof(struct cred, fsgid) == 0x20,
	      "struct cred.fsgid 偏移不匹配");
static_assert(offsetof(struct cred, securebits) == 0x24,
	      "struct cred.securebits 偏移不匹配");
static_assert(offsetof(struct cred, cap_inheritable) == 0x28,
	      "struct cred.cap_inheritable 偏移不匹配");
static_assert(offsetof(struct cred, cap_permitted) == 0x30,
	      "struct cred.cap_permitted 偏移不匹配");
static_assert(offsetof(struct cred, cap_effective) == 0x38,
	      "struct cred.cap_effective 偏移不匹配");
static_assert(offsetof(struct cred, cap_bset) == 0x40,
	      "struct cred.cap_bset 偏移不匹配");
static_assert(offsetof(struct cred, cap_ambient) == 0x48,
	      "struct cred.cap_ambient 偏移不匹配");
static_assert(offsetof(struct cred, security) == 0x78,
	      "struct cred.security 偏移不匹配");

static_assert(sizeof(struct file_operations) == 0x108,
	      "struct file_operations 大小不匹配");
static_assert(offsetof(struct miscdevice, fops) == 0x10,
	      "struct miscdevice.fops 偏移不匹配");

/* 使用睡眠互斥锁保护 UID 白名单；同时同步一份 spinlock 快照供 sys_enter 原子上下文查询 */
/* 默认白名单仅包含 ADB shell (2000)；uid=0 由内核放行逻辑直接放行，不再占用白名单计数 */
DEFINE_MUTEX(ksu_allow_lock);
u32 ksu_allow_uids[KSU_PLU_STORE_MAX_UIDS] = { 2000U };
u32 ksu_allow_count = 1U;

static DEFINE_SPINLOCK(ksu_fast_allow_lock);
static u32 ksu_fast_allow_uids[KSU_PLU_STORE_MAX_UIDS] = { 2000U };
static u32 ksu_fast_allow_count = 1U;

void ksu_sync_fast_allowlist_locked(void)
{
	unsigned long flags;
	u32 cnt = ksu_allow_count;

	if (cnt > KSU_PLU_STORE_MAX_UIDS)
		cnt = KSU_PLU_STORE_MAX_UIDS;

	spin_lock_irqsave(&ksu_fast_allow_lock, flags);
	ksu_fast_allow_count = cnt;
	if (cnt > 0U)
		memcpy(ksu_fast_allow_uids, ksu_allow_uids, cnt * sizeof(u32));
	spin_unlock_irqrestore(&ksu_fast_allow_lock, flags);
}

void ksu_replace_allowlist_from_store(const u32 *uids, u32 count)
{
	u32 cnt = count;

	if (!uids)
		return;
	if (cnt > KSU_PLU_STORE_MAX_UIDS)
		cnt = KSU_PLU_STORE_MAX_UIDS;

	mutex_lock(&ksu_allow_lock);
	memset(ksu_allow_uids, 0, sizeof(ksu_allow_uids));
	if (cnt > 0U)
		memcpy(ksu_allow_uids, uids, cnt * sizeof(u32));
	ksu_allow_count = cnt;
	ksu_sync_fast_allowlist_locked();
	mutex_unlock(&ksu_allow_lock);
	ksu_v6_notify_uid_policy_changed();
}

bool ksu_uid_allowed_locked(u32 uid)
{
	u32 i;

	if (uid == 0U)
		return true;

	for (i = 0; i < ksu_allow_count; i++) {
		if (ksu_allow_uids[i] == uid)
			return true;
	}
	return false;
}

bool ksu_uid_allowed_atomic(u32 uid)
{
	unsigned long flags;
	bool found = false;
	u32 mgr;
	u32 i;

	if (uid == 0U)
		return true;

	(void)mgr;
	if (ksu_v6_is_manager_uid_atomic(uid))
		return true;

	spin_lock_irqsave(&ksu_fast_allow_lock, flags);
	for (i = 0; i < ksu_fast_allow_count; i++) {
		if (ksu_fast_allow_uids[i] == uid) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&ksu_fast_allow_lock, flags);
	return found;
}

int ksu_add_uid_locked(u32 uid)
{
	u32 i;

	if (uid == 0U)
		return 0;

	for (i = 0; i < ksu_allow_count; i++) {
		if (ksu_allow_uids[i] == uid)
			return 0;
	}
	if (ksu_allow_count >= KSU_PLU_STORE_MAX_UIDS)
		return -ENOSPC;

	ksu_allow_uids[ksu_allow_count++] = uid;
	ksu_sync_fast_allowlist_locked();
	ksu_allowlist_store_schedule_save();
	ksu_v6_notify_uid_policy_changed();
	return 0;
}

int ksu_del_uid_locked(u32 uid)
{
	u32 i;

	if (uid == 0U)
		return -EINVAL;

	for (i = 0; i < ksu_allow_count; i++) {
		if (ksu_allow_uids[i] == uid) {
			ksu_allow_uids[i] = ksu_allow_uids[ksu_allow_count - 1];
			ksu_allow_uids[ksu_allow_count - 1] = 0U;
			ksu_allow_count--;
			ksu_sync_fast_allowlist_locked();
			ksu_allowlist_store_schedule_save();
			return 0;
		}
	}
	return -ENOENT;
}

/*
 * 清理当前进程从 Zygote 继承的 Seccomp 过滤器与可选的 NO_NEW_PRIVS 标志：
 * 仅使用已导出自旋锁符号在 siglock 下解除 TIF_SECCOMP、seccomp.mode 与 filter 引用，
 * 避免提权后子进程调用 mount/setgid/bpf/setns 时触发 SIGSYS (SYS_SECCOMP)；
 * 严禁调用未导出的 seccomp_filter_release 以规避 KCFI 异常。
 */
static void ksu_disable_seccomp(bool keep_no_new_privs)
{
	struct sighand_struct *sighand;
	unsigned long flags;

	if (keep_no_new_privs)
		set_bit(PFA_NO_NEW_PRIVS, &current->atomic_flags);
	else
		clear_bit(PFA_NO_NEW_PRIVS, &current->atomic_flags);

	if (!test_tsk_thread_flag(current, TIF_SECCOMP) &&
	    current->seccomp.mode == SECCOMP_MODE_DISABLED &&
	    current->seccomp.filter == NULL)
		return;

	sighand = current->sighand;
	if (likely(sighand)) {
		spin_lock_irqsave(&sighand->siglock, flags);
		clear_tsk_thread_flag(current, TIF_SECCOMP);
		smp_wmb();
		current->seccomp.mode = SECCOMP_MODE_DISABLED;
		atomic_set(&current->seccomp.filter_count, 0);
		current->seccomp.filter = NULL;
		spin_unlock_irqrestore(&sighand->siglock, flags);
	} else {
		clear_tsk_thread_flag(current, TIF_SECCOMP);
		smp_wmb();
		current->seccomp.mode = SECCOMP_MODE_DISABLED;
		atomic_set(&current->seccomp.filter_count, 0);
		current->seccomp.filter = NULL;
	}
}

/*
 * 判断给定任务是否由 adbd（uid 0 或 2000）派生（用于 shell_su_adb_only）。
 */
bool ksu_task_is_adb_shell(struct task_struct *tsk)
{
	struct task_struct *cur;
	int depth;
	bool hit = false;

	if (!tsk)
		return false;

	rcu_read_lock();
	cur = tsk;
	for (depth = 0; depth < 16 && cur != NULL; depth++) {
		const struct cred *pcred;
		struct task_struct *parent;
		u32 puid;

		if (cur->pid <= 1)
			break;

		if (strcmp(cur->comm, "adbd") == 0) {
			pcred = rcu_dereference(cur->cred);
			if (pcred) {
				puid = from_kuid(&init_user_ns, pcred->uid);
				if (puid == 0U || puid == 2000U) {
					hit = true;
					break;
				}
			}
		}

		parent = rcu_dereference(cur->real_parent);
		if (!parent || parent == cur)
			break;
		cur = parent;
	}
	rcu_read_unlock();
	return hit;
}

static void ksu_apply_cap_u64(kernel_cap_t *dst, u64 mask)
{
	dst->cap[0] = (u32)(mask & 0xFFFFFFFFULL);
	dst->cap[1] = (u32)(mask >> 32);
}

static u64 ksu_cap_full_mask_u64(void)
{
	return ((u64)CAP_FULL_SET.cap[1] << 32) | (u64)CAP_FULL_SET.cap[0];
}

/*
 * 将当前进程凭证提升至 root 或按自定义 App Profile 精准授予 UID/GID/Groups/Caps，
 * 并按配置或单次显式覆盖将新凭证副本切换到原厂 Enforcing 内建域，绝不修改原厂 policydb。
 */
int ksu_grant_current_root_ctx(const char *ctx_override)
{
	struct cred *new_cred;
	struct ksu_root_profile rp;
	struct ksu_resolved_profile_cred resolved;
	bool has_custom_profile = false;
	u32 caller_uid = from_kuid(&init_user_ns, current_uid());
	u32 caller_euid = from_kuid(&init_user_ns, current_euid());
	const char *profile_dom = NULL;
	int ret;

	if (ksu_v6_escape_disabled_atomic()) {
		ksu_sulog_emit_uid(KSU_SULOG_EVENT_IOCTL_GRANT, -EPERM,
				   caller_uid, caller_euid, NULL, ctx_override);
		return -EPERM;
	}

	if (caller_uid != 0U &&
	    ksu_v6_lookup_root_profile_by_uid(caller_uid, &rp)) {
		has_custom_profile = true;
		ksu_profile_resolve_cred(&rp, ksu_cap_full_mask_u64(),
					 &resolved);
		if (resolved.selinux_domain[0] != '\0')
			profile_dom = resolved.selinux_domain;
	} else {
		ksu_profile_resolve_cred(NULL, ksu_cap_full_mask_u64(),
					 &resolved);
	}

	new_cred = prepare_creds();
	if (!new_cred) {
		ksu_sulog_emit_uid(KSU_SULOG_EVENT_IOCTL_GRANT, -ENOMEM,
				   caller_uid, caller_euid, NULL, ctx_override);
		return -ENOMEM;
	}

	if (has_custom_profile) {
		kuid_t kuid = make_kuid(&init_user_ns, resolved.uid);
		kgid_t kgid = make_kgid(&init_user_ns, resolved.gid);

		new_cred->uid = kuid;
		new_cred->suid = kuid;
		new_cred->euid = kuid;
		new_cred->fsuid = kuid;
		new_cred->gid = kgid;
		new_cred->sgid = kgid;
		new_cred->egid = kgid;
		new_cred->fsgid = kgid;
		new_cred->securebits = 0;

		if (resolved.groups_count > 0U) {
			u32 i;
			struct group_info *gi =
				groups_alloc((int)resolved.groups_count);

			if (!gi) {
				abort_creds(new_cred);
				ksu_sulog_emit_uid(
					KSU_SULOG_EVENT_IOCTL_GRANT, -ENOMEM,
					caller_uid, caller_euid, NULL,
					ctx_override);
				return -ENOMEM;
			}
			for (i = 0U; i < resolved.groups_count; i++) {
				gi->gid[i] = make_kgid(&init_user_ns,
						       resolved.groups[i]);
			}
			set_groups(new_cred, gi);
			put_group_info(gi);
		}

		ksu_apply_cap_u64(&new_cred->cap_inheritable,
				  resolved.cap_inheritable);
		ksu_apply_cap_u64(&new_cred->cap_permitted,
				  resolved.cap_permitted);
		ksu_apply_cap_u64(&new_cred->cap_effective,
				  resolved.cap_effective);
		ksu_apply_cap_u64(&new_cred->cap_bset, resolved.cap_bset);
		ksu_apply_cap_u64(&new_cred->cap_ambient,
				  resolved.cap_ambient);
	} else {
		new_cred->uid = GLOBAL_ROOT_UID;
		new_cred->gid = GLOBAL_ROOT_GID;
		new_cred->suid = GLOBAL_ROOT_UID;
		new_cred->sgid = GLOBAL_ROOT_GID;
		new_cred->euid = GLOBAL_ROOT_UID;
		new_cred->egid = GLOBAL_ROOT_GID;
		new_cred->fsuid = GLOBAL_ROOT_UID;
		new_cred->fsgid = GLOBAL_ROOT_GID;
		new_cred->securebits = 0;

		new_cred->cap_inheritable = CAP_FULL_SET;
		new_cred->cap_permitted = CAP_FULL_SET;
		new_cred->cap_effective = CAP_FULL_SET;
		new_cred->cap_bset = CAP_FULL_SET;
		new_cred->cap_ambient = CAP_FULL_SET;
	}

	ret = ksu_selinux_apply_cred_with_fallback(new_cred, caller_uid,
						   ctx_override, profile_dom);
	if (ret != 0) {
		abort_creds(new_cred);
		ksu_sulog_emit_uid(KSU_SULOG_EVENT_IOCTL_GRANT, ret,
				   caller_uid, caller_euid, NULL, ctx_override);
		return ret;
	}

	ret = commit_creds(new_cred);
	if (ret == 0)
		ksu_disable_seccomp(resolved.keep_no_new_privs != 0);

	ksu_sulog_emit_uid(KSU_SULOG_EVENT_IOCTL_GRANT, ret,
			   caller_uid, caller_euid, NULL, ctx_override);
	return ret;
}

int ksu_grant_current_root(void)
{
	return ksu_grant_current_root_ctx(NULL);
}

static bool ksu_verify_plu_token_and_uid(const char *token)
{
	u32 caller_uid;

	if (!memchr(token, '\0', KSU_PLU_TOKEN_LEN) ||
	    strcmp(token, KSU_PLU_TOKEN) != 0)
		return false;

	caller_uid = from_kuid(&init_user_ns, current_uid());
	return ksu_v6_is_privileged_uid(caller_uid);
}

static int ksu_open(struct inode *inode, struct file *file)
{
	return 0;
}

static long ksu_unlocked_ioctl(struct file *file, unsigned int cmd,
			       unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case KSU_PLU_IOC_GET_INFO: {
		struct ksu_plu_info info;
		u32 caller_uid = from_kuid(&init_user_ns, current_uid());
		u32 caller_euid = from_kuid(&init_user_ns, current_euid());

		if (caller_uid != 0U && caller_euid != 0U &&
		    caller_uid != 2000U &&
		    !ksu_v6_is_privileged_uid(caller_uid))
			return -EPERM;

		memset(&info, 0, sizeof(info));
		info.version = KSU_PLU_VERSION;
		info.caller_uid = caller_uid;
		info.caller_euid = caller_euid;
		mutex_lock(&ksu_allow_lock);
		info.allow_count = ksu_allow_count;
		mutex_unlock(&ksu_allow_lock);
		info.selinux_touched = 0U;
		info.abi_verified = 1U;

		if (copy_to_user(uarg, &info, sizeof(info)))
			return -EFAULT;
		return 0;
	}
	case KSU_PLU_IOC_GRANT_ROOT: {
		struct ksu_plu_grant_req req;
		u32 caller_uid;
		bool allowed;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (req.magic != KSU_PLU_MAGIC || req.flags != 0U)
			return -EINVAL;
		if (!memchr(req.token, '\0', sizeof(req.token)) ||
		    strcmp(req.token, KSU_PLU_TOKEN) != 0)
			return -EPERM;

		caller_uid = from_kuid(&init_user_ns, current_uid());
		allowed = ksu_v6_is_privileged_uid(caller_uid);

		if (!allowed) {
			pr_warn("kernelsu: deny root grant for uid=%u (%s)\n",
				caller_uid, current->comm);
			return -EACCES;
		}
		return ksu_grant_current_root();
	}
	case KSU_PLU_IOC_GRANT_ROOT_CTX: {
		struct ksu_plu_grant_ctx_req req;
		u32 caller_uid;
		bool allowed;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (req.magic != KSU_PLU_MAGIC || req.flags != 0U)
			return -EINVAL;
		if (!memchr(req.token, '\0', sizeof(req.token)) ||
		    strcmp(req.token, KSU_PLU_TOKEN) != 0)
			return -EPERM;
		if (!memchr(req.context, '\0', sizeof(req.context)))
			return -EINVAL;

		caller_uid = from_kuid(&init_user_ns, current_uid());
		allowed = ksu_v6_is_privileged_uid(caller_uid);
		if (!allowed) {
			pr_warn("kernelsu: deny ctx root grant for uid=%u (%s)\n",
				caller_uid, current->comm);
			return -EACCES;
		}
		return ksu_grant_current_root_ctx(req.context[0] ? req.context : NULL);
	}
	case KSU_PLU_IOC_ALLOWLIST: {
		struct ksu_plu_allow_req req;
		u32 caller_uid = from_kuid(&init_user_ns, current_uid());
		u32 caller_euid = from_kuid(&init_user_ns, current_euid());
		int ret = 0;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (req.magic != KSU_PLU_MAGIC)
			return -EINVAL;

		if (req.op == KSU_ALLOW_OP_ADD || req.op == KSU_ALLOW_OP_DEL) {
			if (!ksu_v6_caller_is_admin())
				return -EPERM;
		} else if (caller_uid != 0U && caller_euid != 0U &&
			   caller_uid != 2000U &&
			   !ksu_v6_is_privileged_uid(caller_uid)) {
			return -EPERM;
		}

		mutex_lock(&ksu_allow_lock);
		switch (req.op) {
		case KSU_ALLOW_OP_ADD:
			ret = ksu_add_uid_locked(req.uid);
			req.count = ksu_allow_count;
			break;
		case KSU_ALLOW_OP_DEL:
			ret = ksu_del_uid_locked(req.uid);
			req.count = ksu_allow_count;
			break;
		case KSU_ALLOW_OP_CHECK:
			req.count = ksu_uid_allowed_locked(req.uid) ? 1U : 0U;
			break;
		case KSU_ALLOW_OP_LIST:
			memset(req.uids, 0, sizeof(req.uids));
			req.count = ksu_allow_count;
			if (req.count > KSU_PLU_MAX_ALLOW_UIDS)
				req.count = KSU_PLU_MAX_ALLOW_UIDS;
			memcpy(req.uids, ksu_allow_uids,
			       req.count * sizeof(u32));
			break;
		default:
			ret = -EINVAL;
			break;
		}
		mutex_unlock(&ksu_allow_lock);

		if (ret == 0 && copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return ret;
	}
	case KSU_PLU_IOC_GET_DRIVER_FD: {
		struct ksu_plu_driver_fd_req req;
		struct file *drv_file = NULL;
		int drv_fd;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (req.magic != KSU_PLU_MAGIC)
			return -EINVAL;
		if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) &&
		    !ksu_verify_plu_token_and_uid(req.token))
			return -EPERM;

		drv_fd = ksu_uapi_v6_prepare_driver_fd(req.flags, &drv_file);
		if (drv_fd < 0)
			return drv_fd;

		req.fd = drv_fd;
		if (copy_to_user(uarg, &req, sizeof(req))) {
			fput(drv_file);
			put_unused_fd(drv_fd);
			return -EFAULT;
		}
		fd_install(drv_fd, drv_file);
		return 0;
	}
	case KSU_PLU_IOC_GET_AUDIT: {
		struct ksu_plu_audit_info *audit;
		u32 caller_uid = from_kuid(&init_user_ns, current_uid());
		u32 caller_euid = from_kuid(&init_user_ns, current_euid());
		int copy_err = 0;

		if (caller_uid != 0U && caller_euid != 0U &&
		    caller_uid != 2000U &&
		    !ksu_v6_is_privileged_uid(caller_uid))
			return -EPERM;

		audit = kzalloc(sizeof(*audit), GFP_KERNEL);
		if (!audit)
			return -ENOMEM;
		ksu_selinux_fill_audit_info(audit);
		if (copy_to_user(uarg, audit, sizeof(*audit)))
			copy_err = -EFAULT;
		kfree(audit);
		return copy_err;
	}
	case KSU_PLU_IOC_POLICY_CTL: {
		struct ksu_plu_policy_req req;
		int rc = 0;

		if (!uid_eq(current_uid(), GLOBAL_ROOT_UID) ||
		    !uid_eq(current_euid(), GLOBAL_ROOT_UID))
			return -EPERM;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (req.magic != KSU_PLU_MAGIC)
			return -EINVAL;

		switch (req.op) {
		case KSU_POLICY_OP_STATUS:
			ksu_policy_store_get_status(&req);
			break;
		case KSU_POLICY_OP_REBIND_ORIG:
			rc = ksu_policy_store_rebind_orig((unsigned long)req.orig_addr);
			if (rc)
				return rc;
			ksu_policy_store_get_status(&req);
			break;
		case KSU_POLICY_OP_RESTORE:
			rc = ksu_policy_store_restore();
			if (rc)
				return rc;
			ksu_policy_store_get_status(&req);
			break;
		case KSU_POLICY_OP_AVCBACK:
			rc = ksu_policy_store_avcback();
			if (rc)
				return rc;
			ksu_policy_store_get_status(&req);
			break;
		default:
			return -EINVAL;
		}

		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations ksu_fops = {
	.owner		= THIS_MODULE,
	.open		= ksu_open,
	.unlocked_ioctl	= ksu_unlocked_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl	= ksu_unlocked_ioctl,
#endif
};

/*
 * 仅允许 root(uid=0) 打开 /dev/ksu_plu：
 * 提权走 prctl 超调用、管理器走 anon_inode:[ksu_driver]、ksud 以 root 运行，
 * 收紧至 0600 可防止银行/风控类普通 App 扫描设备节点特征。
 */
static struct miscdevice ksu_miscdev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= KSU_PLU_DEV_NAME,
	.fops	= &ksu_fops,
	.mode	= 0600,
};

static int __init kernelsu_init(void)
{
	int ret;

	(void)ksu_selinux_convergence_init();
	(void)ksu_policy_store_init();
	(void)ksu_sulog_init();
	(void)ksu_allowlist_store_init();
	(void)ksu_allowlist_store_load();

	ret = misc_register(&ksu_miscdev);
	if (ret) {
		ksu_allowlist_store_exit();
		ksu_sulog_exit();
		ksu_policy_store_exit();
		ksu_selinux_convergence_exit();
		pr_err("kernelsu: misc_register(%s) failed: %d\n",
		       KSU_PLU_DEV_NAME, ret);
		return ret;
	}

	ret = ksu_prctl_hook_init();
	if (ret) {
		misc_deregister(&ksu_miscdev);
		ksu_allowlist_store_exit();
		ksu_sulog_exit();
		ksu_policy_store_exit();
		ksu_selinux_convergence_exit();
		pr_err("kernelsu: ksu_prctl_hook_init failed (%d), rolled back miscdev\n",
		       ret);
		return ret;
	}

	pr_info("kernelsu: loaded ok (/dev/%s, minor=%d, uapi=7, prctl_hook=tracepoint, abi_verified=1, selinux_touched=0)\n",
		KSU_PLU_DEV_NAME, ksu_miscdev.minor);
	return 0;
}

static void __exit kernelsu_exit(void)
{
	ksu_allowlist_store_exit();
	ksu_policy_store_exit();
	ksu_prctl_hook_exit();
	misc_deregister(&ksu_miscdev);
	ksu_sulog_exit();
	ksu_selinux_convergence_exit();
	pr_info("kernelsu: unloaded ok\n");
}

module_init(kernelsu_init);
module_exit(kernelsu_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("PLU-AL10 LKM");
MODULE_DESCRIPTION("HUAWEI PLU-AL10 KernelSU-style Root Manager LKM (uapi 6 compat)");
