/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * KernelSU App 进程侧 prctl/reboot 超调用分类与常量定义
 *
 * 依据（来自 KernelSU_050506.apk 内 libkernelsu.so 与 libksud.so 静态反汇编）：
 * - libkernelsu.so @ 0x5498..0x54d8:
 *   prctl(0xDEADBEEF, 2, &version_out, &flags_out, &result_out)
 * - libksud.so @ 0x37dda4..0x37ddc4:
 *   syscall(SYS_reboot, 0xDEADBEEF, 0xCAFEBABE, 0, &fd_out)
 * - Linux ARM64 ABI: __NR_reboot = 142, __NR_prctl = 167
 */

#ifndef _KSU_PRCTL_DISPATCH_H
#define _KSU_PRCTL_DISPATCH_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef __u32 ksu_disp_u32_t;
typedef __u64 ksu_disp_u64_t;
#else
#include <stddef.h>
#include <stdint.h>
typedef uint32_t ksu_disp_u32_t;
typedef uint64_t ksu_disp_u64_t;
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define KSU_ARM64_NR_FACCESSAT		48L
#define KSU_ARM64_NR_NEWFSTATAT		79L
#define KSU_ARM64_NR_REBOOT		142L
#define KSU_ARM64_NR_PRCTL		167L
#define KSU_ARM64_NR_EXECVE		221L
#define KSU_ARM64_NR_EXECVEAT		281L
#define KSU_ARM64_NR_FACCESSAT2		439L

#define KSU_ARM32_NR_EXECVE		11L
#define KSU_ARM32_NR_FSTATAT64		327L
#define KSU_ARM32_NR_FACCESSAT		334L
#define KSU_ARM32_NR_EXECVEAT		387L
#define KSU_ARM32_NR_FACCESSAT2		439L

#define KSU_AT_EMPTY_PATH		0x1000U

enum ksu_sucompat_kind {
	KSU_SUCOMPAT_NONE = 0,
	KSU_SUCOMPAT_EXEC = 1,
	KSU_SUCOMPAT_STAT = 2,
};

#define KSU_PRCTL_OPTION		0xDEADBEEFU
#define KSU_INSTALL_MAGIC1		0xDEADBEEFU
#define KSU_INSTALL_MAGIC2		0xCAFEBABEU
#define KSU_PRCTL_GRANT_CTX_MAGIC	0x43545831ULL /* "CTX1"：单次切域标志 */

/* prctl(0xDEADBEEF, cmd, arg2, arg3, arg4) 子命令编号 */
#define KSU_PRCTL_CMD_GRANT_ROOT	0U
#define KSU_PRCTL_CMD_BECOME_MANAGER	1U
#define KSU_PRCTL_CMD_GET_VERSION	2U
#define KSU_PRCTL_CMD_ALLOW_SU		3U
#define KSU_PRCTL_CMD_DENY_SU		4U
#define KSU_PRCTL_CMD_GET_ALLOW_LIST	5U
#define KSU_PRCTL_CMD_GET_DENY_LIST	6U
#define KSU_PRCTL_CMD_REPORT_EVENT	7U
#define KSU_PRCTL_CMD_SET_SEPOLICY	8U
#define KSU_PRCTL_CMD_CHECK_SAFEMODE	9U
#define KSU_PRCTL_CMD_GET_APP_PROFILE	10U
#define KSU_PRCTL_CMD_SET_APP_PROFILE	11U
#define KSU_PRCTL_CMD_UID_GRANTED_ROOT	12U
#define KSU_PRCTL_CMD_UID_SHOULD_UMOUNT	13U
#define KSU_PRCTL_CMD_IS_SU_ENABLED	14U
#define KSU_PRCTL_CMD_ENABLE_SU		15U
#define KSU_PRCTL_CMD_GET_MANAGER_UID	16U
#define KSU_PRCTL_CMD_GET_FD		100U
#define KSU_PRCTL_CMD_POLICY_CTL	101U

enum ksu_dispatch_kind {
	KSU_DISPATCH_PASSTHROUGH = 0,
	KSU_DISPATCH_PRCTL = 1,
	KSU_DISPATCH_REBOOT_INSTALL_FD = 2,
};

struct ksu_syscall_work_args {
	enum ksu_dispatch_kind kind;
	ksu_disp_u32_t cmd;
	ksu_disp_u64_t arg2;
	ksu_disp_u64_t arg3;
	ksu_disp_u64_t arg4;
};

/*
 * 对 sys_enter 上下文的 ARM64 系统调用进行纯值分类与参数提取。
 * 该函数无任何副作用，绝不修改寄存器数组，确保常规系统调用 100% 透传。
 */
static inline enum ksu_dispatch_kind
ksu_classify_sys_enter(int is_compat, long nr, const ksu_disp_u64_t regs[6],
		       struct ksu_syscall_work_args *out)
{
	if (out) {
		out->kind = KSU_DISPATCH_PASSTHROUGH;
		out->cmd = 0U;
		out->arg2 = 0ULL;
		out->arg3 = 0ULL;
		out->arg4 = 0ULL;
	}

	/* 仅处理原生 64 位 ARM64 任务，32 位 compat 系统调用一律透传 */
	if (is_compat != 0 || !regs)
		return KSU_DISPATCH_PASSTHROUGH;

	if (nr == KSU_ARM64_NR_PRCTL &&
	    (ksu_disp_u32_t)regs[0] == KSU_PRCTL_OPTION) {
		if (out) {
			out->kind = KSU_DISPATCH_PRCTL;
			out->cmd = (ksu_disp_u32_t)regs[1];
			out->arg2 = regs[2];
			out->arg3 = regs[3];
			out->arg4 = regs[4];
		}
		return KSU_DISPATCH_PRCTL;
	}

	if (nr == KSU_ARM64_NR_REBOOT &&
	    (ksu_disp_u32_t)regs[0] == KSU_INSTALL_MAGIC1 &&
	    (ksu_disp_u32_t)regs[1] == KSU_INSTALL_MAGIC2) {
		if (out) {
			out->kind = KSU_DISPATCH_REBOOT_INSTALL_FD;
			out->cmd = (ksu_disp_u32_t)regs[2];
			out->arg2 = regs[2];
			out->arg3 = regs[3];
			out->arg4 = regs[4];
		}
		return KSU_DISPATCH_REBOOT_INSTALL_FD;
	}

	return KSU_DISPATCH_PASSTHROUGH;
}

/*
 * 判定 sys_enter 是否属于 sucompat 关注的 exec / stat / access 系统调用，
 * 并返回存放用户态路径指针的寄存器下标（x0 或 x1）。
 */
static inline enum ksu_sucompat_kind
ksu_classify_sucompat_syscall(int is_compat, long nr,
			      const ksu_disp_u64_t regs[6],
			      int stat_redirect_enabled,
			      int *path_reg_idx_out)
{
	if (path_reg_idx_out)
		*path_reg_idx_out = -1;

	if (!regs)
		return KSU_SUCOMPAT_NONE;

	if (is_compat != 0) {
		if (nr == KSU_ARM32_NR_EXECVE) {
			if (path_reg_idx_out)
				*path_reg_idx_out = 0;
			return KSU_SUCOMPAT_EXEC;
		}
		if (nr == KSU_ARM32_NR_EXECVEAT) {
			if (((ksu_disp_u32_t)regs[4] & KSU_AT_EMPTY_PATH) != 0U)
				return KSU_SUCOMPAT_NONE;
			if (path_reg_idx_out)
				*path_reg_idx_out = 1;
			return KSU_SUCOMPAT_EXEC;
		}
		if (stat_redirect_enabled != 0) {
			if (nr == KSU_ARM32_NR_FACCESSAT ||
			    nr == KSU_ARM32_NR_FACCESSAT2) {
				if (path_reg_idx_out)
					*path_reg_idx_out = 1;
				return KSU_SUCOMPAT_STAT;
			}
			if (nr == KSU_ARM32_NR_FSTATAT64) {
				if (((ksu_disp_u32_t)regs[3] & KSU_AT_EMPTY_PATH) != 0U)
					return KSU_SUCOMPAT_NONE;
				if (path_reg_idx_out)
					*path_reg_idx_out = 1;
				return KSU_SUCOMPAT_STAT;
			}
		}
		return KSU_SUCOMPAT_NONE;
	}

	if (nr == KSU_ARM64_NR_EXECVE) {
		if (path_reg_idx_out)
			*path_reg_idx_out = 0;
		return KSU_SUCOMPAT_EXEC;
	}

	if (nr == KSU_ARM64_NR_EXECVEAT) {
		if (((ksu_disp_u32_t)regs[4] & KSU_AT_EMPTY_PATH) != 0U)
			return KSU_SUCOMPAT_NONE;
		if (path_reg_idx_out)
			*path_reg_idx_out = 1;
		return KSU_SUCOMPAT_EXEC;
	}

	if (stat_redirect_enabled != 0) {
		if (nr == KSU_ARM64_NR_FACCESSAT ||
		    nr == KSU_ARM64_NR_FACCESSAT2) {
			if (path_reg_idx_out)
				*path_reg_idx_out = 1;
			return KSU_SUCOMPAT_STAT;
		}
		if (nr == KSU_ARM64_NR_NEWFSTATAT) {
			if (((ksu_disp_u32_t)regs[3] & KSU_AT_EMPTY_PATH) != 0U)
				return KSU_SUCOMPAT_NONE;
			if (path_reg_idx_out)
				*path_reg_idx_out = 1;
			return KSU_SUCOMPAT_STAT;
		}
	}

	return KSU_SUCOMPAT_NONE;
}

static inline int
ksu_path_has_prefix(const char *path, size_t len,
		    const char *prefix, size_t plen)
{
	size_t i;

	if (!path || !prefix || len <= plen)
		return 0;
	for (i = 0U; i < plen; i++) {
		if (path[i] != prefix[i])
			return 0;
	}
	return 1;
}

/*
 * 精确匹配是否需要重定向为目标 su 路径：
 * 1. 若路径已等于 target_path（例如 "/data/adb/su"），直接放行；
 * 2. 放行裸 "su" 与 "./su"；
 * 3. 若以 "/su" 结尾，仅命中标准系统 PATH 目录前缀，避免误伤 /data/local/tmp 等部署/调试路径。
 */
static inline int
ksu_path_should_redirect(const char *path, size_t max_len,
			 const char *target_path)
{
	size_t len = 0U;
	size_t i;

	if (!path || max_len == 0U)
		return 0;

	while (len < max_len && path[len] != '\0')
		len++;
	if (len == 0U || len >= max_len)
		return 0;

	/* 若与目标路径完全一致则直接放行，避免二次改写 */
	if (target_path && target_path[0] != '\0') {
		int same = 1;
		for (i = 0U; i <= len; i++) {
			if (path[i] != target_path[i]) {
				same = 0;
				break;
			}
			if (target_path[i] == '\0')
				break;
		}
		if (same && target_path[len] == '\0')
			return 0;
	}

	if (len == 2U && path[0] == 's' && path[1] == 'u')
		return 1;

	if (len == 4U && path[0] == '.' && path[1] == '/' &&
	    path[2] == 's' && path[3] == 'u')
		return 1;

	if (len < 3U || path[len - 3U] != '/' || path[len - 2U] != 's' ||
	    path[len - 1U] != 'u')
		return 0;

	if (ksu_path_has_prefix(path, len, "/system/", 8U) ||
	    ksu_path_has_prefix(path, len, "/vendor/", 8U) ||
	    ksu_path_has_prefix(path, len, "/product/", 9U) ||
	    ksu_path_has_prefix(path, len, "/system_ext/", 12U) ||
	    ksu_path_has_prefix(path, len, "/odm/", 5U) ||
	    ksu_path_has_prefix(path, len, "/apex/", 6U) ||
	    ksu_path_has_prefix(path, len, "/sbin/", 6U) ||
	    ksu_path_has_prefix(path, len, "/debug_ramdisk/", 15U) ||
	    ksu_path_has_prefix(path, len, "/bin/", 5U) ||
	    ksu_path_has_prefix(path, len, "/xbin/", 6U))
		return 1;

	return 0;
}

/*
 * 在调用者用户态栈（ARM64 red-zone / sp 下方安全暂存区）挑选 16 字节对齐地址：
 * - 常规情况取 (sp - 256) & ~15；
 * - 若距当前 4KB 页首不足 256B（>= 64B），退回 sp-64；
 * - 若不足 64B 但仍能容纳对齐后的 need_bytes，紧贴 sp 下方对齐分配以尽量留在已映射页内。
 */
static inline int
ksu_pick_user_stack_slot(ksu_disp_u64_t user_sp, size_t need_bytes,
			 ksu_disp_u64_t *dst_out)
{
	ksu_disp_u64_t page_off;
	ksu_disp_u64_t aligned_need;
	ksu_disp_u64_t dst;

	if (!dst_out || user_sp <= 0x10000ULL || need_bytes == 0U ||
	    need_bytes > 64U)
		return 0;

	page_off = user_sp & 0xFFFULL;
	aligned_need = ((ksu_disp_u64_t)need_bytes + 15ULL) & ~0xFULL;

	if (page_off >= 256ULL)
		dst = (user_sp - 256ULL) & ~0xFULL;
	else if (page_off >= 64ULL)
		dst = (user_sp - 64ULL) & ~0xFULL;
	else if (page_off >= aligned_need)
		dst = (user_sp - aligned_need) & ~0xFULL;
	else
		dst = (user_sp - 256ULL) & ~0xFULL;

	if (dst >= user_sp || (user_sp - dst) < (ksu_disp_u64_t)need_bytes)
		return 0;

	*dst_out = dst;
	return 1;
}

/*
 * 为 32 位 ARM32 compat 进程计算用户栈下方 8 字节对齐的安全暂存地址：
 * 同页优先策略与 64 位一致，并防止 32 位地址下溢。
 */
static inline int
ksu_pick_compat_stack_slot(ksu_disp_u32_t sp32, size_t need_bytes,
			   ksu_disp_u32_t *dst_out)
{
	ksu_disp_u32_t page_off;
	ksu_disp_u32_t aligned_need;
	ksu_disp_u32_t dst;

	if (!dst_out || sp32 <= 0x10000U || need_bytes == 0U ||
	    need_bytes > 64U)
		return 0;

	page_off = sp32 & 0xFFFU;
	aligned_need = ((ksu_disp_u32_t)need_bytes + 7U) & ~0x7U;

	if (page_off >= 256U)
		dst = (sp32 - 256U) & ~0x7U;
	else if (page_off >= 64U)
		dst = (sp32 - 64U) & ~0x7U;
	else if (page_off >= aligned_need)
		dst = (sp32 - aligned_need) & ~0x7U;
	else
		dst = (sp32 - 256U) & ~0x7U;

	if (dst >= sp32 || (sp32 - dst) < (ksu_disp_u32_t)need_bytes)
		return 0;

	*dst_out = dst;
	return 1;
}

#ifdef __cplusplus
}
#endif

#endif /* _KSU_PRCTL_DISPATCH_H */
