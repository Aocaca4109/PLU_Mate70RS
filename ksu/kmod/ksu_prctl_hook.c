// SPDX-License-Identifier: GPL-2.0
/*
 * HUAWEI PLU-AL10 (5.10.43) App 进程侧 KernelSU 识别与超调用兼容层
 *
 * 架构说明（基于 plu_172.Image 离线反汇编实证）：
 * 1. 目标内核启用 CONFIG_HKIP_EARLY_RODATA_PROTECTION=y 与 CONFIG_HKIP_XOM_CODE=y，
 *    sys_call_table 所在 .rodata 及 __arm64_sys_prctl 所在 .text 在 EL2 Hypervisor
 *    Stage-2 被永久锁定为只读，set_memory_rw 对内核映像区域返回 -EINVAL；
 * 2. 因此采用目标内核原生启用且全符号导出的 sys_enter Tracepoint
 *    （tracepoint_probe_register）+ 当前任务 task_work（TWA_RESUME）架构：
 *    - sys_enter 探针处于 preempt_disable() 上下文：零侵入只读过滤，
 *      99.99% 常规系统调用原样透传、不触碰任何寄存器与内核表；
 *    - 仅当命中 prctl(0xDEADBEEF, ...) 或 reboot(0xDEADBEEF, 0xCAFEBABE, ...)
 *      时持有模块引用并投递 task_work 到当前任务队列；
 *    - 返回用户态前 do_notify_resume -> task_work_run 在可睡眠进程上下文完成
 *      管理器识别、版本/标志写回与 anon_inode:[ksu_driver] fd 按需安装。
 */

#include <linux/build_bug.h>
#include <linux/compat.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <asm/cmpxchg.h>
#include <asm/thread_info.h>

#include "ksu_plu_internal.h"
#include "ksu_policy_store.h"
#include "ksu_prctl_dispatch.h"
#include "ksu_profile_apply.h"
#include "ksu_sulog.h"
#include "ksu_uapi_v6.h"

/* 编译期强校验真机 task_struct / mm_struct 关键偏移，防止 ABI 漂移 */
static_assert(offsetof(struct task_struct, mm) == 0x8b8,
	      "struct task_struct.mm 偏移不匹配真机 (0x790)");
static_assert(offsetof(struct task_struct, files) == 0xb88,
	      "struct task_struct.files 偏移不匹配真机 (0xa58)");
static_assert(offsetof(struct task_struct, task_works) == 0xbf8,
	      "struct task_struct.task_works 偏移不匹配真机 (0xac8)");
static_assert(offsetof(struct task_struct, alloc_lock) == 0xc30,
	      "struct task_struct.alloc_lock 偏移不匹配真机 (0xb00)");
static_assert(offsetof(struct mm_struct, arg_lock) == 0x140,
	      "struct mm_struct.arg_lock 偏移不匹配真机 (0x140)");
static_assert(offsetof(struct mm_struct, arg_start) == 0x190,
	      "struct mm_struct.arg_start 偏移不匹配真机 (0x190)");
static_assert(offsetof(struct mm_struct, arg_end) == 0x198,
	      "struct mm_struct.arg_end 偏移不匹配真机 (0x198)");
static_assert(offsetof(struct pt_regs, sp) == 0xf8,
	      "struct pt_regs.sp 偏移不匹配 ARM64 ABI (0xf8)");

#define KSU_MANAGER_PKG_NAME		"me.weishu.kernelsu"
#define KSU_FINASU_PKG_NAME		"me.yuki.fina"
#define KSU_FINASU_PR_PKG_NAME		"me.yuki.fina.pr"

static char ksu_su_target_path[64] = "/data/adb/su";
module_param_string(su_path, ksu_su_target_path, sizeof(ksu_su_target_path), 0600);

static bool ksu_su_stat_redirect = true;
module_param_named(su_stat_redirect, ksu_su_stat_redirect, bool, 0600);

struct ksu_tw_req {
	struct callback_head cb;
	struct ksu_syscall_work_args args;
};

static struct tracepoint *ksu_sys_enter_tp;
static struct callback_head *ksu_work_exited_sentinel;
static bool ksu_tp_registered;
static DEFINE_MUTEX(ksu_fd_install_lock);

/*
 * 4 个跨内核模块通过函数指针回调的函数使用外部链接（非 static），
 * 确保 Clang Cross-DSO CFI 生成完整 .cfi_jt 跳表与 64-bit typeid。
 */
void ksu_find_sys_enter_tp_cb(struct tracepoint *tp, void *priv);
void ksu_sys_enter_probe(void *data, struct pt_regs *regs, long id);
void ksu_tw_handler(struct callback_head *cb);
int ksu_find_driver_fd_cb(const void *data, struct file *file, unsigned int fd);

int ksu_find_driver_fd_cb(const void *data, struct file *file, unsigned int fd)
{
	(void)data;
	if (file && file->f_op == ksu_uapi_v6_get_driver_fops())
		return (int)(fd + 1U);
	return 0;
}

static int ksu_ensure_driver_fd(bool cloexec)
{
	int found_plus_one;
	int fd;

	if (unlikely(!current->files))
		return -EBADF;

	mutex_lock(&ksu_fd_install_lock);
	found_plus_one = iterate_fd(current->files, 0U, ksu_find_driver_fd_cb, NULL);
	if (found_plus_one > 0) {
		fd = found_plus_one - 1;
	} else {
		fd = ksu_uapi_v6_get_driver_fd(cloexec ? 1U : 0U);
	}
	mutex_unlock(&ksu_fd_install_lock);
	return fd;
}

static bool ksu_match_pkg_name(const char *buf, const char *pkg, size_t pkg_len)
{
	if (strcmp(buf, pkg) == 0)
		return true;
	if (strncmp(buf, pkg, pkg_len) == 0 && buf[pkg_len] == ':')
		return true;
	return false;
}

static bool ksu_is_manager_cmdline(bool *out_is_finasu)
{
	struct mm_struct *mm = READ_ONCE(current->mm);
	unsigned long arg_start;
	unsigned long arg_end;
	unsigned long len;
	char buf[64];

	if (out_is_finasu)
		*out_is_finasu = false;
	if (!mm)
		return false;

	spin_lock(&mm->arg_lock);
	arg_start = mm->arg_start;
	arg_end = mm->arg_end;
	spin_unlock(&mm->arg_lock);

	if (!arg_start || arg_end <= arg_start)
		return false;

	len = arg_end - arg_start;
	if (len >= sizeof(buf))
		len = sizeof(buf) - 1U;

	memset(buf, 0, sizeof(buf));
	if (copy_from_user(buf, (const void __user *)arg_start, len))
		return false;
	buf[sizeof(buf) - 1U] = '\0';

	if (ksu_match_pkg_name(buf, KSU_FINASU_PKG_NAME,
			       sizeof(KSU_FINASU_PKG_NAME) - 1U) ||
	    ksu_match_pkg_name(buf, KSU_FINASU_PR_PKG_NAME,
			       sizeof(KSU_FINASU_PR_PKG_NAME) - 1U)) {
		if (out_is_finasu)
			*out_is_finasu = true;
		return true;
	}
	if (ksu_match_pkg_name(buf, KSU_MANAGER_PKG_NAME,
			       sizeof(KSU_MANAGER_PKG_NAME) - 1U))
		return true;

	return false;
}

static bool ksu_caller_authorized(u32 uid, u32 euid)
{
	bool is_finasu = false;

	if (ksu_v6_escape_disabled_atomic())
		return false;

	if (ksu_is_manager_cmdline(&is_finasu)) {
		if (uid == 0U || ksu_v6_try_bind_manager_appid_ex(uid, is_finasu))
			return true;
	}
	if (uid == 0U || euid == 0U)
		return true;
	if (uid == 2000U)
		return ksu_shell_adb_policy_allow(
			       ksu_v6_shell_su_adb_only_atomic() ? 1 : 0, uid,
			       euid, ksu_task_is_adb_shell(current) ? 1 : 0) !=
		       0;
	return ksu_v6_is_privileged_uid(uid);
}

static void ksu_reply_magic_ok(u64 arg4)
{
	u32 ok = KSU_PRCTL_OPTION;

	if (arg4)
		(void)copy_to_user((void __user *)(uintptr_t)arg4, &ok,
				   sizeof(ok));
}

static void ksu_handle_prctl_work(const struct ksu_syscall_work_args *args,
				  u32 uid, u32 euid)
{
	void __user *p2 = (void __user *)(uintptr_t)args->arg2;
	void __user *p3 = (void __user *)(uintptr_t)args->arg3;

	switch (args->cmd) {
	case KSU_PRCTL_CMD_GET_VERSION: {
		/*
		 * 对齐 libkernelsu.so @ 0x5498..0x54d8:
		 * arg2 = &version (u32), arg3 = &flags (u32), arg4 = &reply
		 */
		u32 ver = KSU_KERNEL_VER_CODE;
		u32 flags = KSU_GET_INFO_FLAG_LKM |
			    KSU_GET_INFO_FLAG_LATE_LOAD |
			    KSU_GET_INFO_FLAG_HOOK_TRACEPOINT |
			    KSU_GET_INFO_FLAG_HOOK_READY;

		if (ksu_v6_caller_is_admin())
			flags |= KSU_GET_INFO_FLAG_MANAGER;

		if (p2 && copy_to_user(p2, &ver, sizeof(ver)))
			return;
		if (p3 && copy_to_user(p3, &flags, sizeof(flags)))
			return;

		/* 仅对管理员进程按需安装 anon_inode:[ksu_driver] fd，其他普通提权进程按原有策略走 ioctl */
		if (ksu_v6_caller_is_admin())
			(void)ksu_ensure_driver_fd(true);
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_GET_FD: {
		int fd = ksu_ensure_driver_fd(true);
		s32 fd32 = (s32)fd;

		if (fd >= 0 && p2 && !copy_to_user(p2, &fd32, sizeof(fd32)))
			ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_POLICY_CTL: {
		struct ksu_plu_policy_req req;
		int rc;

		/* 仅限 root 或 ADB shell (uid=2000) 通过超调用执行策略托管控制 */
		if (uid != 0U && euid != 0U && uid != 2000U)
			break;
		if (!p2 || copy_from_user(&req, p2, sizeof(req)))
			return;
		if (req.magic != KSU_PLU_MAGIC)
			break;

		switch (req.op) {
		case KSU_POLICY_OP_STATUS:
			rc = 0;
			break;
		case KSU_POLICY_OP_REBIND_ORIG:
			rc = ksu_policy_store_rebind_orig((unsigned long)req.orig_addr);
			break;
		case KSU_POLICY_OP_RESTORE:
			rc = ksu_policy_store_restore();
			break;
		case KSU_POLICY_OP_AVCBACK:
			rc = ksu_policy_store_avcback();
			break;
		default:
			rc = -EINVAL;
			break;
		}
		if (rc != 0)
			break;

		ksu_policy_store_get_status(&req);
		if (copy_to_user(p2, &req, sizeof(req)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_GRANT_ROOT: {
		char ctx_buf[KSU_PLU_SELINUX_CTX_LEN];

		if (ksu_v6_escape_disabled_atomic())
			break;
		if (!ksu_v6_is_privileged_uid(uid) &&
		    !ksu_v6_is_privileged_uid(euid))
			break;
		if (args->arg2 != 0ULL &&
		    args->arg3 == KSU_PRCTL_GRANT_CTX_MAGIC) {
			if (!p2 || copy_from_user(ctx_buf, p2, sizeof(ctx_buf)))
				return;
			if (!memchr(ctx_buf, '\0', sizeof(ctx_buf)) ||
			    ctx_buf[0] == '\0')
				break;
			if (ksu_grant_current_root_ctx(ctx_buf) == 0)
				ksu_reply_magic_ok(args->arg4);
			break;
		}
		if (ksu_grant_current_root() == 0)
			ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_GET_ALLOW_LIST:
	case KSU_PRCTL_CMD_GET_DENY_LIST: {
		u32 tmp_uids[KSU_PLU_MAX_ALLOW_UIDS];
		u32 cnt;

		if (args->cmd == KSU_PRCTL_CMD_GET_ALLOW_LIST)
			cnt = ksu_v6_copy_allow_uids(tmp_uids,
						     KSU_PLU_MAX_ALLOW_UIDS);
		else
			cnt = ksu_v6_copy_deny_uids(tmp_uids,
						    KSU_PLU_MAX_ALLOW_UIDS);

		if (p2 && cnt > 0U &&
		    copy_to_user(p2, tmp_uids, cnt * sizeof(u32)))
			return;
		if (p3 && copy_to_user(p3, &cnt, sizeof(cnt)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_CHECK_SAFEMODE: {
		u8 in_safe = 0U;

		if (p2 && copy_to_user(p2, &in_safe, sizeof(in_safe)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_GET_APP_PROFILE:
		if (p2 && ksu_v6_handle_get_app_profile_user(p2) == 0)
			ksu_reply_magic_ok(args->arg4);
		break;
	case KSU_PRCTL_CMD_SET_APP_PROFILE:
		if (ksu_v6_caller_is_admin() && p2 &&
		    ksu_v6_handle_set_app_profile_user(p2) == 0)
			ksu_reply_magic_ok(args->arg4);
		break;
	case KSU_PRCTL_CMD_UID_GRANTED_ROOT: {
		bool allowed;
		u8 res;

		mutex_lock(&ksu_allow_lock);
		allowed = ksu_uid_allowed_locked((u32)args->arg2);
		mutex_unlock(&ksu_allow_lock);
		res = allowed ? 1U : 0U;

		if (p3 && copy_to_user(p3, &res, sizeof(res)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_UID_SHOULD_UMOUNT: {
		u8 res = ksu_v6_uid_should_umount((u32)args->arg2) ? 1U : 0U;

		if (p3 && copy_to_user(p3, &res, sizeof(res)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_IS_SU_ENABLED: {
		u8 res = ksu_v6_get_su_enabled() ? 1U : 0U;

		if (p2 && copy_to_user(p2, &res, sizeof(res)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	case KSU_PRCTL_CMD_ENABLE_SU:
		if (ksu_v6_caller_is_admin()) {
			ksu_v6_set_su_enabled(args->arg2 != 0ULL);
			ksu_reply_magic_ok(args->arg4);
		}
		break;
	case KSU_PRCTL_CMD_GET_MANAGER_UID: {
		u32 mgr_uid = ksu_v6_get_manager_appid();

		if (p2 && copy_to_user(p2, &mgr_uid, sizeof(mgr_uid)))
			return;
		ksu_reply_magic_ok(args->arg4);
		break;
	}
	default:
		break;
	}
}

/*
 * task_work 可睡眠进程上下文执行体。
 * KCFI 签名严格对齐真机 task_work_run: void (*)(struct callback_head *)
 */
void ksu_tw_handler(struct callback_head *cb)
{
	struct ksu_tw_req *tw = container_of(cb, struct ksu_tw_req, cb);
	u32 uid = from_kuid(&init_user_ns, current_uid());
	u32 euid = from_kuid(&init_user_ns, current_euid());

	if (ksu_caller_authorized(uid, euid)) {
		if (tw->args.kind == KSU_DISPATCH_PRCTL) {
			ksu_handle_prctl_work(&tw->args, uid, euid);
		} else if (tw->args.kind == KSU_DISPATCH_REBOOT_INSTALL_FD) {
			int fd = ksu_ensure_driver_fd(false);
			s32 fd32 = (s32)fd;

			if (fd >= 0 && tw->args.arg3)
				(void)copy_to_user(
					(void __user *)(uintptr_t)tw->args.arg3,
					&fd32, sizeof(fd32));
		}
	}

	kfree(tw);
	module_put(THIS_MODULE);
}

static int ksu_queue_current_task_work(struct callback_head *cb)
{
	struct callback_head *head;

	do {
		head = READ_ONCE(current->task_works);
		if (unlikely(head == ksu_work_exited_sentinel))
			return -ESRCH;
		cb->next = head;
	} while (cmpxchg(&current->task_works, head, cb) != head);

	/* 置位 TIF_NOTIFY_RESUME，确保本系统调用返回用户态前执行 task_work_run */
	set_thread_flag(TIF_NOTIFY_RESUME);
	return 0;
}

static bool ksu_read_user_path_nofault(u64 user_addr, char *buf, size_t buf_sz)
{
	size_t n1;
	size_t n2;

	if (!user_addr || user_addr < 0x10000ULL || buf_sz < 4U)
		return false;

	n1 = (size_t)(PAGE_SIZE - (user_addr & ~PAGE_MASK));
	if (n1 > buf_sz - 1U)
		n1 = buf_sz - 1U;

	if (copy_from_user_nofault(buf, (const void __user *)(uintptr_t)user_addr,
				   n1) != 0)
		return false;

	if (memchr(buf, '\0', n1)) {
		buf[buf_sz - 1U] = '\0';
		return true;
	}

	n2 = (buf_sz - 1U) - n1;
	if (n2 > 0U &&
	    copy_from_user_nofault(buf + n1,
				   (const void __user *)(uintptr_t)(user_addr + n1),
				   n2) == 0) {
		buf[buf_sz - 1U] = '\0';
		return memchr(buf, '\0', buf_sz) != NULL;
	}

	return false;
}

/*
 * 原子上下文（preempt_disable / RCU read-side）对白名单与管理器进程执行
 * sucompat 路径重定向；任何拷贝失败一律无副作用原样放行。
 */
static void ksu_try_redirect_su_path(struct pt_regs *regs, long id)
{
	int path_reg_idx = -1;
	enum ksu_sucompat_kind kind;
	bool compat;
	u32 uid;
	u32 euid;
	u64 raw_path_ptr;
	char kbuf[128];
	char target_snap[sizeof(ksu_su_target_path)];
	size_t tlen;
	size_t i;

	if (unlikely(!ksu_v6_su_compat_enabled_atomic()) ||
	    unlikely(ksu_v6_escape_disabled_atomic()))
		return;

	compat = is_compat_task();
	kind = ksu_classify_sucompat_syscall(compat ? 1 : 0, id, regs->regs,
					     ksu_su_stat_redirect ? 1 : 0,
					     &path_reg_idx);
	if (likely(kind == KSU_SUCOMPAT_NONE))
		return;

	if (unlikely(path_reg_idx < 0 || path_reg_idx >= 6))
		return;

	uid = from_kuid(&init_user_ns, current_uid());
	euid = from_kuid(&init_user_ns, current_euid());
	if (uid == 2000U && euid != 0U &&
	    !ksu_shell_adb_policy_allow(
		    ksu_v6_shell_su_adb_only_atomic() ? 1 : 0, uid, euid,
		    ksu_task_is_adb_shell(current) ? 1 : 0))
		return;
	if (!ksu_uid_allowed_atomic(uid) &&
	    (euid == uid || !ksu_uid_allowed_atomic(euid)))
		return;

	raw_path_ptr = compat ? (u64)(u32)regs->regs[path_reg_idx]
			      : regs->regs[path_reg_idx];
	if (!ksu_read_user_path_nofault(raw_path_ptr, kbuf, sizeof(kbuf)))
		return;

	/* 逐字节读取模块参数快照，防止 sysfs 并发写 su_path 时出现竞态截断 */
	for (i = 0U; i < sizeof(target_snap) - 1U; i++) {
		char ch = READ_ONCE(ksu_su_target_path[i]);

		target_snap[i] = ch;
		if (ch == '\0')
			break;
	}
	target_snap[sizeof(target_snap) - 1U] = '\0';

	if (!ksu_path_should_redirect(kbuf, sizeof(kbuf), target_snap))
		return;

	tlen = strnlen(target_snap, sizeof(target_snap) - 1U) + 1U;
	if (unlikely(tlen <= 1U || tlen > sizeof(target_snap)))
		return;

	if (compat) {
		u32 dst32 = 0U;

		/* ARM32 compat 任务的栈指针位于 regs[13] */
		if (!ksu_pick_compat_stack_slot((u32)regs->regs[13], tlen,
						&dst32))
			return;
		if (copy_to_user_nofault((void __user *)(uintptr_t)dst32,
					 target_snap, tlen) == 0) {
			regs->regs[path_reg_idx] = (u64)dst32;
			if (kind == KSU_SUCOMPAT_EXEC)
				ksu_sulog_emit_current(KSU_SULOG_EVENT_SUCOMPAT,
						       0, kbuf, target_snap);
		}
	} else {
		u64 dst = 0ULL;

		if (!ksu_pick_user_stack_slot(regs->sp, tlen, &dst))
			return;
		if (copy_to_user_nofault((void __user *)(uintptr_t)dst,
					 target_snap, tlen) == 0) {
			regs->regs[path_reg_idx] = dst;
			if (kind == KSU_SUCOMPAT_EXEC)
				ksu_sulog_emit_current(KSU_SULOG_EVENT_SUCOMPAT,
						       0, kbuf, target_snap);
		}
	}
}

/*
 * sys_enter tracepoint 探针。
 * 运行于 preempt_disable() 上下文，只读过滤、零阻塞，未命中立即返回。
 * KCFI 签名严格对齐 __traceiter_sys_enter: void (*)(void *, struct pt_regs *, long)
 */
void ksu_sys_enter_probe(void *data, struct pt_regs *regs, long id)
{
	struct ksu_syscall_work_args args;
	struct ksu_tw_req *tw;

	(void)data;
	if (unlikely(!regs))
		return;

	if (likely(ksu_classify_sys_enter(is_compat_task() ? 1 : 0, id,
					  regs->regs, &args) ==
		   KSU_DISPATCH_PASSTHROUGH)) {
		ksu_try_redirect_su_path(regs, id);
		return;
	}

	if (unlikely(!try_module_get(THIS_MODULE)))
		return;

	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (unlikely(!tw)) {
		module_put(THIS_MODULE);
		return;
	}

	tw->cb.func = ksu_tw_handler;
	tw->args = args;

	if (unlikely(ksu_queue_current_task_work(&tw->cb) != 0)) {
		kfree(tw);
		module_put(THIS_MODULE);
	}
}

void ksu_find_sys_enter_tp_cb(struct tracepoint *tp, void *priv)
{
	struct tracepoint **out = (struct tracepoint **)priv;

	if (tp && tp->name && strcmp(tp->name, "sys_enter") == 0)
		*out = tp;
}

int ksu_prctl_hook_init(void)
{
	unsigned long sentinel_addr;
	int ret;

	sentinel_addr = kallsyms_lookup_name("work_exited");
	if (!sentinel_addr) {
		pr_err("kernelsu: kallsyms_lookup_name('work_exited') failed\n");
		return -ENOENT;
	}
	ksu_work_exited_sentinel = (struct callback_head *)sentinel_addr;

	ksu_sys_enter_tp = NULL;
	for_each_kernel_tracepoint(ksu_find_sys_enter_tp_cb, &ksu_sys_enter_tp);
	if (!ksu_sys_enter_tp) {
		pr_err("kernelsu: sys_enter tracepoint not found\n");
		return -ENOENT;
	}

	ret = tracepoint_probe_register(ksu_sys_enter_tp,
					(void *)ksu_sys_enter_probe, NULL);
	if (ret) {
		pr_err("kernelsu: tracepoint_probe_register(sys_enter) failed: %d\n",
		       ret);
		ksu_sys_enter_tp = NULL;
		return ret;
	}

	ksu_tp_registered = true;
	pr_info("kernelsu: sys_enter tracepoint hook installed (tp=%px)\n",
		ksu_sys_enter_tp);
	return 0;
}

void ksu_prctl_hook_exit(void)
{
	if (ksu_tp_registered && ksu_sys_enter_tp) {
		tracepoint_probe_unregister(ksu_sys_enter_tp,
					    (void *)ksu_sys_enter_probe, NULL);
		/* 等待 RCU 宽限期结束，确保无正在执行的探针后再卸载代码段 */
		synchronize_rcu();
		ksu_tp_registered = false;
	}
	ksu_sys_enter_tp = NULL;
	ksu_work_exited_sentinel = NULL;
}
