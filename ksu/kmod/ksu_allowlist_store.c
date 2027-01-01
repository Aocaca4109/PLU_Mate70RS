// SPDX-License-Identifier: GPL-2.0
/*
 * HUAWEI PLU-AL10 白名单与 App Profile 内核态持久化存储实现
 *
 * 安全与 HKIP 约束：
 * 1. 严禁在非 root 调用者的 ioctl 上下文中 override_creds(uid=0) 写文件，
 *    以免触发 hkip_check_uid_root 一致性 panic；
 * 2. 加载在模块 init（已通过正统 commit_creds 登记的 root insmod 进程）同步执行；
 * 3. 保存通过 system_wq 投递给天然 uid=0 的 kworker 异步执行，并从 PID 1 (init) 继承
 *    全局 _ses fscrypt keyring 后通过 prepare_creds + ksu_selinux_apply_cred_ctx 缓存凭证，
 *    读写前 override_creds 并在完成后立即 revert_creds，确保兼容 FBE 加密目录且不触碰 HKIP；
 * 4. 仅使用真机已导出符号（filp_open, filp_close, kernel_read, kernel_write,
 *    vfs_fsync, override_creds, revert_creds, prepare_creds, abort_creds, __put_cred,
 *    find_task_by_vpid, get_task_cred, queue_work_on, system_wq, cancel_work_sync,
 *    kvmalloc_node, kvfree）。
 */

#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/workqueue.h>

#include "ksu_allowlist_store.h"
#include "ksu_plu_internal.h"
#include "ksu_uapi_v6.h"

static char ksu_allowlist_path[128] = "/data/adb/ksu/.allowlist";
module_param_string(allowlist_path, ksu_allowlist_path,
		    sizeof(ksu_allowlist_path), 0600);
MODULE_PARM_DESC(allowlist_path,
		 "Persistent allowlist and app_profile store path");

static unsigned int ksu_al_loaded;
module_param_named(allowlist_loaded, ksu_al_loaded, uint, 0400);
MODULE_PARM_DESC(allowlist_loaded,
		 "Whether persistent allowlist was loaded from storage");

static unsigned int ksu_al_save_cnt;
module_param_named(allowlist_save_cnt, ksu_al_save_cnt, uint, 0400);
MODULE_PARM_DESC(allowlist_save_cnt,
		 "Successful persistent allowlist save count");

static int ksu_al_load_err;
module_param_named(allowlist_load_err, ksu_al_load_err, int, 0400);
MODULE_PARM_DESC(allowlist_load_err,
		 "Last allowlist load error code (0 or negative errno)");

static int ksu_al_save_err;
module_param_named(allowlist_save_err, ksu_al_save_err, int, 0400);
MODULE_PARM_DESC(allowlist_save_err,
		 "Last allowlist save error code (0 or negative errno)");

static DEFINE_MUTEX(ksu_al_io_lock);
static bool ksu_al_exiting;
static struct cred *ksu_al_cached_cred;

static void ksu_al_read_path_snap(char *dst, size_t dst_sz)
{
	size_t i;

	for (i = 0U; i + 1U < dst_sz; i++) {
		char ch = READ_ONCE(ksu_allowlist_path[i]);

		dst[i] = ch;
		if (ch == '\0')
			break;
	}
	dst[dst_sz - 1U] = '\0';
}

/*
 * 基于 PID 1 (init) 的凭证构建并缓存供持久化 VFS 读写的 root 凭证：
 * 1. 继承 init 全局 _ses keyring（持有 /data 分区 fscrypt 密钥），避免 kworker 触发 -ENOKEY；
 * 2. 切入最小放宽域 u:r:system_server:s0（失败退避 u:r:init:s0）。
 * 必须在持有 ksu_al_io_lock 时调用。
 */
static struct cred *ksu_al_prepare_cached_cred_locked(void)
{
	struct task_struct *init_p;
	const struct cred *pid1_cred = NULL;
	const struct cred *saved_cred;
	struct cred *io_cred;
	int rc;

	if (ksu_al_cached_cred)
		return ksu_al_cached_cred;

	rcu_read_lock();
	init_p = find_task_by_vpid(1);
	if (init_p)
		pid1_cred = get_task_cred(init_p);
	rcu_read_unlock();

	if (pid1_cred) {
		saved_cred = override_creds(pid1_cred);
		io_cred = prepare_creds();
		revert_creds(saved_cred);
		put_cred(pid1_cred);
	} else {
		io_cred = prepare_creds();
	}
	if (!io_cred)
		return NULL;

	rc = ksu_selinux_apply_cred_ctx(io_cred, 0U, "u:r:system_server:s0");
	if (rc != 0)
		rc = ksu_selinux_apply_cred_ctx(io_cred, 0U, "u:r:init:s0");
	if (rc != 0) {
		abort_creds(io_cred);
		return NULL;
	}

	ksu_al_cached_cred = io_cred;
	return ksu_al_cached_cred;
}

static const struct cred *ksu_al_enter_io_cred_locked(void)
{
	struct cred *io_cred = ksu_al_prepare_cached_cred_locked();

	if (!io_cred)
		return NULL;
	return override_creds(io_cred);
}

static void ksu_al_leave_io_cred_locked(const struct cred *old_cred)
{
	if (old_cred)
		revert_creds(old_cred);
}

static int ksu_al_save_sync(void)
{
	char path_snap[sizeof(ksu_allowlist_path)];
	u32 *uids_snap = NULL;
	struct ksu_app_profile *profs_snap = NULL;
	u8 *file_buf = NULL;
	u32 allow_cnt = 0U;
	u32 prof_cnt = 0U;
	size_t buf_cap;
	size_t out_bytes = 0U;
	const struct cred *old_cred = NULL;
	struct file *filp;
	loff_t pos = 0;
	ssize_t wr;
	int ret;

	ksu_al_read_path_snap(path_snap, sizeof(path_snap));
	if (path_snap[0] != '/') {
		WRITE_ONCE(ksu_al_save_err, -EINVAL);
		return -EINVAL;
	}

	uids_snap = kmalloc_array(KSU_AL_STORE_MAX_UIDS, sizeof(u32),
				  GFP_KERNEL);
	profs_snap = kvmalloc_array(KSU_AL_STORE_MAX_PROFILES,
				    sizeof(*profs_snap), GFP_KERNEL);
	if (!uids_snap || !profs_snap) {
		ret = -ENOMEM;
		goto out_free;
	}

	mutex_lock(&ksu_allow_lock);
	allow_cnt = ksu_allow_count;
	if (allow_cnt > KSU_AL_STORE_MAX_UIDS)
		allow_cnt = KSU_AL_STORE_MAX_UIDS;
	if (allow_cnt > 0U)
		memcpy(uids_snap, ksu_allow_uids, allow_cnt * sizeof(u32));
	mutex_unlock(&ksu_allow_lock);

	prof_cnt = ksu_v6_export_profiles_locked(profs_snap,
						 KSU_AL_STORE_MAX_PROFILES);

	buf_cap = ksu_al_calc_size(allow_cnt, prof_cnt);
	file_buf = kvmalloc(buf_cap, GFP_KERNEL);
	if (!file_buf) {
		ret = -ENOMEM;
		goto out_free;
	}

	ret = ksu_al_encode(uids_snap, allow_cnt, profs_snap, prof_cnt,
			    file_buf, buf_cap, &out_bytes);
	if (ret != 0)
		goto out_free;

	mutex_lock(&ksu_al_io_lock);
	old_cred = ksu_al_enter_io_cred_locked();
	if (!old_cred) {
		mutex_unlock(&ksu_al_io_lock);
		ret = -ENOMEM;
		goto out_free;
	}

	filp = filp_open(path_snap, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (IS_ERR(filp)) {
		ret = PTR_ERR(filp);
		ksu_al_leave_io_cred_locked(old_cred);
		mutex_unlock(&ksu_al_io_lock);
		goto out_free;
	}

	wr = kernel_write(filp, file_buf, out_bytes, &pos);
	if (wr < 0) {
		ret = (int)wr;
	} else if ((size_t)wr != out_bytes) {
		ret = -EIO;
	} else {
		(void)vfs_fsync(filp, 0);
		ret = 0;
	}
	filp_close(filp, NULL);
	ksu_al_leave_io_cred_locked(old_cred);
	mutex_unlock(&ksu_al_io_lock);

	if (ret == 0) {
		WRITE_ONCE(ksu_al_save_cnt, READ_ONCE(ksu_al_save_cnt) + 1U);
		WRITE_ONCE(ksu_al_save_err, 0);
	}

out_free:
	if (ret != 0)
		WRITE_ONCE(ksu_al_save_err, ret);
	kvfree(file_buf);
	kvfree(profs_snap);
	kfree(uids_snap);
	return ret;
}

/*
 * kworker 异步落盘回调，由 system_wq 执行。
 * 注意：此函数通过 &ksu_al_save_work.func 被 process_one_work 间接调用，
 * 其 CFI 跳表与 64-bit typeid 需经 verify_ko.py 审计。
 */
void ksu_al_save_work_fn(struct work_struct *work)
{
	int rc;

	(void)work;
	if (READ_ONCE(ksu_al_exiting))
		return;

	rc = ksu_al_save_sync();
	if (rc != 0 && rc != -ENOENT) {
		pr_warn_ratelimited("kernelsu: allowlist save failed (%d)\n", rc);
	}
}

static DECLARE_WORK(ksu_al_save_work, ksu_al_save_work_fn);

void ksu_allowlist_store_schedule_save(void)
{
	if (READ_ONCE(ksu_al_exiting))
		return;
	(void)queue_work(system_wq, &ksu_al_save_work);
}

int ksu_allowlist_store_load(void)
{
	char path_snap[sizeof(ksu_allowlist_path)];
	const struct cred *old_cred = NULL;
	struct file *filp;
	loff_t fsize;
	loff_t pos = 0;
	u8 *file_buf = NULL;
	u32 *uids_out = NULL;
	struct ksu_app_profile *profs_out = NULL;
	u32 uid_cnt = 0U;
	u32 prof_cnt = 0U;
	ssize_t rd;
	int ret = 0;

	ksu_al_read_path_snap(path_snap, sizeof(path_snap));
	if (path_snap[0] != '/') {
		WRITE_ONCE(ksu_al_load_err, -EINVAL);
		return -EINVAL;
	}

	mutex_lock(&ksu_al_io_lock);
	old_cred = ksu_al_enter_io_cred_locked();
	if (!old_cred) {
		mutex_unlock(&ksu_al_io_lock);
		WRITE_ONCE(ksu_al_load_err, -ENOMEM);
		return -ENOMEM;
	}

	filp = filp_open(path_snap, O_RDONLY, 0);
	if (IS_ERR(filp)) {
		ret = PTR_ERR(filp);
		ksu_al_leave_io_cred_locked(old_cred);
		mutex_unlock(&ksu_al_io_lock);
		if (ret == -ENOENT) {
			WRITE_ONCE(ksu_al_load_err, 0);
			return 0;
		}
		WRITE_ONCE(ksu_al_load_err, ret);
		return ret;
	}

	fsize = i_size_read(file_inode(filp));
	if (fsize < (loff_t)sizeof(struct ksu_al_file_hdr) ||
	    fsize > (loff_t)KSU_AL_STORE_MAX_FILE_SIZE) {
		filp_close(filp, NULL);
		ksu_al_leave_io_cred_locked(old_cred);
		mutex_unlock(&ksu_al_io_lock);
		WRITE_ONCE(ksu_al_load_err, -EINVAL);
		return -EINVAL;
	}

	file_buf = kvmalloc((size_t)fsize, GFP_KERNEL);
	if (!file_buf) {
		filp_close(filp, NULL);
		ksu_al_leave_io_cred_locked(old_cred);
		mutex_unlock(&ksu_al_io_lock);
		WRITE_ONCE(ksu_al_load_err, -ENOMEM);
		return -ENOMEM;
	}

	rd = kernel_read(filp, file_buf, (size_t)fsize, &pos);
	filp_close(filp, NULL);
	ksu_al_leave_io_cred_locked(old_cred);
	mutex_unlock(&ksu_al_io_lock);

	if (rd != (ssize_t)fsize) {
		kvfree(file_buf);
		ret = rd < 0 ? (int)rd : -EIO;
		WRITE_ONCE(ksu_al_load_err, ret);
		return ret;
	}

	uids_out = kmalloc_array(KSU_AL_STORE_MAX_UIDS, sizeof(u32),
				 GFP_KERNEL);
	profs_out = kvmalloc_array(KSU_AL_STORE_MAX_PROFILES,
				   sizeof(*profs_out), GFP_KERNEL);
	if (!uids_out || !profs_out) {
		ret = -ENOMEM;
		goto out_free;
	}

	ret = ksu_al_decode(file_buf, (size_t)fsize,
			    uids_out, KSU_AL_STORE_MAX_UIDS, &uid_cnt,
			    profs_out, KSU_AL_STORE_MAX_PROFILES, &prof_cnt);
	if (ret == 0) {
		ksu_v6_import_profiles(profs_out, prof_cnt);
		ksu_replace_allowlist_from_store(uids_out, uid_cnt);
		WRITE_ONCE(ksu_al_loaded, 1U);
		WRITE_ONCE(ksu_al_load_err, 0);
		pr_info("kernelsu: allowlist loaded (%u uids, %u profiles)\n",
			uid_cnt, prof_cnt);
	} else {
		WRITE_ONCE(ksu_al_load_err, ret);
		pr_warn("kernelsu: allowlist decode failed (%d)\n", ret);
	}

out_free:
	kvfree(profs_out);
	kfree(uids_out);
	kvfree(file_buf);
	return ret;
}

int ksu_allowlist_store_init(void)
{
	WRITE_ONCE(ksu_al_exiting, false);
	WRITE_ONCE(ksu_al_loaded, 0U);
	WRITE_ONCE(ksu_al_load_err, 0);
	WRITE_ONCE(ksu_al_save_err, 0);
	mutex_lock(&ksu_al_io_lock);
	(void)ksu_al_prepare_cached_cred_locked();
	mutex_unlock(&ksu_al_io_lock);
	return 0;
}

void ksu_allowlist_store_exit(void)
{
	WRITE_ONCE(ksu_al_exiting, true);
	cancel_work_sync(&ksu_al_save_work);
	mutex_lock(&ksu_al_io_lock);
	if (ksu_al_cached_cred) {
		put_cred(ksu_al_cached_cred);
		ksu_al_cached_cred = NULL;
	}
	mutex_unlock(&ksu_al_io_lock);
}
