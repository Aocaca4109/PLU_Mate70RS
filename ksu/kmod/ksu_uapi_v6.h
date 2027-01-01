/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * KernelSU uapi 6/7 兼容层头文件
 * 基于官方 KernelSU APK (me.weishu.kernelsu, v3.3.2 / 32767, uapi: 7)
 * 内嵌 lib/arm64-v8a/libkernelsu.so 与 lib/arm64-v8a/libksud.so 静态反汇编实证提取。
 */

#ifndef _KSU_UAPI_V6_H
#define _KSU_UAPI_V6_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
typedef __u8 ksu_u8_t;
typedef __u16 ksu_u16_t;
typedef __u32 ksu_u32_t;
typedef __s32 ksu_s32_t;
typedef __u64 ksu_u64_t;
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint8_t ksu_u8_t;
typedef uint16_t ksu_u16_t;
typedef uint32_t ksu_u32_t;
typedef int32_t ksu_s32_t;
typedef uint64_t ksu_u64_t;
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * UAPI 版本与内核驱动版本常量
 * 依据:
 * - libkernelsu.so: Java_me_weishu_kernelsu_Natives_getManagerUAPIVersion @ 0x54f0: mov w0, #0x6
 * - libksud.so: .rodata 版本字符串 "3.3.1-61-g339c2ac7 (uapi: 6)" @ 0x2a000+
 * - libkernelsu.so: Java_me_weishu_kernelsu_Natives_getVersion @ 0x5484: cmp w0, #0x0; b.gt (要求 version > 0)
 */
#define KSU_UAPI_VERSION		7U
#define KSU_KERNEL_VER_CODE		32767U

/*
 * 匿名 inode 驱动文件描述符名称
 * 依据:
 * - libkernelsu.so: .rodata @ 0x1338 常量字符串 "[ksu_driver]"
 * - libkernelsu.so: @ 0x66ec..0x67c0 遍历 /proc/self/fd 并用 strstr(readlink_buf, "[ksu_driver]") 识别
 * - libksud.so: .rodata @ 0x2be42a 常量字符串 "anon_inode:[ksu_driver]"
 */
#define KSU_DRIVER_ANON_NAME		"[ksu_driver]"

/*
 * GET_INFO 返回的标志位 (struct ksu_get_info_cmd.flags)
 * 依据: libkernelsu.so 将 [sp,#0x18] (version) 与 [sp,#0x1c] (flags) 拼为 64-bit 返回:
 * - Natives_isLkmMode      @ 0x5590: ubfx x0, x0, #32, #1 -> bit 0
 * - Natives_isManager      @ 0x55e0: ubfx x0, x0, #33, #1 -> bit 1
 * - Natives_isLateLoadMode @ 0x55c0: ubfx x8, x0, #34, #1 -> bit 2
 * - Natives_isPrBuild      @ 0x5604: ubfx x8, x0, #35, #1 -> bit 3
 * - Natives_isLkmBundled   @ 0x55a4: mov x8, #0x1100000000; bics -> bit 4 | bit 0
 */
#define KSU_GET_INFO_FLAG_LKM		(1U << 0)
#define KSU_GET_INFO_FLAG_MANAGER	(1U << 1)
#define KSU_GET_INFO_FLAG_LATE_LOAD	(1U << 2)
#define KSU_GET_INFO_FLAG_PR_BUILD	(1U << 3)
#define KSU_GET_INFO_FLAG_LKM_BUNDLED	(1U << 4)
#define KSU_GET_INFO_FLAG_PREINIT	(1U << 5)
#define KSU_GET_INFO_FLAG_HOOK_TRACEPOINT (1U << 6)
#define KSU_GET_INFO_FLAG_HOOK_SUSFS_INLINE (1U << 7)
#define KSU_GET_INFO_FLAG_HOOK_READY	(1U << 8)

/*
 * Feature ID 枚举 (KSU_IOCTL_GET_FEATURE / KSU_IOCTL_SET_FEATURE)
 * 依据:
 * - libkernelsu.so: Natives_isSuEnabled / setSuEnabled @ 0x62d8..0x6330 -> id=0 (su_compat)
 * - libkernelsu.so: Natives_isKernelUmountEnabled / setKernelUmountEnabled @ 0x6344..0x63a0 -> id=1
 * - libkernelsu.so: Natives_isSelinuxHideEnabled / setSelinuxHideEnabled @ 0x63ac..0x6420 -> id=4
 * - libksud.so: .rodata @ 0x2b517f feature 表: "su_compat", "kernel_umount", "sulog", "selinux_hide", "shell_su_adb_only"
 */
#define KSU_FEATURE_SU_COMPAT		0U
#define KSU_FEATURE_KERNEL_UMOUNT	1U
#define KSU_FEATURE_SULOG		2U
#define KSU_FEATURE_ADB_ROOT		3U
#define KSU_FEATURE_SELINUX_HIDE	4U
/* 5U 为历史 webview_zygote_umount 废弃占位 */
#define KSU_FEATURE_SHELL_SU_ADB_ONLY	6U
/* FinaSU 扩展 Feature ID 对齐 (uapi/feature.h) */
#define KSU_FEATURE_FINA_DYNAMIC_MANAGER	5U
#define KSU_FEATURE_FINA_AVC_SPOOF		6U
#define KSU_FEATURE_FINA_SHELL_SU_ADB_ONLY	7U
#define KSU_FEATURE_FINA_DYNAMIC_MGR_GRANTS	8U
#define KSU_FEATURE_FINA_UTS_VIEW		9U
#define KSU_FEATURE_FINA_MOUNT_VIEW_FILTER	10U
#define KSU_FEATURE_MAX				11U

/*
 * 事件上报 ID (KSU_IOCTL_REPORT_EVENT)
 * 依据: libksud.so @ 0x377b98 (mov w8, #0x4; bl 0x36283c) 及 @ 0x395900 事件上报分支
 */
#define KSU_EVENT_POST_FS_DATA		1U
#define KSU_EVENT_BOOT_COMPLETED	2U
#define KSU_EVENT_MODULE_MOUNTED	3U
#define KSU_EVENT_LATE_LOAD		4U

/*
 * App Profile 常量
 * 依据:
 * - libkernelsu.so: getAppProfile @ 0x5694: mov w8, #0x4 (version=4)
 * - libkernelsu.so: getAppProfile @ 0x56a0: mov w2, #0x100 (key/template 长度 256)
 * - libkernelsu.so: getAppProfile @ 0x59d8..0x5bb4: groups 最多 32 项，selinux_domain 64 字节
 */
#define KSU_APP_PROFILE_VER		4U
#define KSU_MAX_PACKAGE_NAME		256U
#define KSU_MAX_GROUPS			32U
#define KSU_SELINUX_DOMAIN		64U

/*
 * 1. GET_INFO (0x80104b02 / 兼容旧版 0x80004b02)
 * 依据:
 * - libksud.so @ 0x37ddd4..0x37dde8: w1=0x80104b02 (_IOR('K', 2, 16)), 16 字节清零后传入
 * - libksud.so @ 0x37ddfc..0x37de14: 失败后回退 w1=0x80004b02 (旧版 12 字节: version/flags/features)
 * - libkernelsu.so @ 0x54dc..0x54e8 & 0x6674..0x66a0: 同样先试 0x80104b02, 回退 0x80004b02
 */
struct ksu_get_info_cmd {
	ksu_u32_t version;
	ksu_u32_t flags;
	ksu_u32_t features;
	ksu_u32_t uapi_version;
};

/*
 * 2. REPORT_EVENT (0x40004b03)
 * 依据: libksud.so @ 0x36285c (mov w1, #0x4b03; bl 0x49cfd0 -> movk w1, #0x4000, lsl #16)
 *       及 @ 0x377b98 / 0x39590c: str w0, [sp, #0xc] 传入 u32 event
 */
struct ksu_report_event_cmd {
	ksu_u32_t event;
};

/*
 * 3. SET_SEPOLICY (0xc0004b04)
 * 依据: libksud.so @ 0x396a78..0x396ac0:
 *       mov w1, #0x4b04; bl 0x4a1018 (movk w1, #0xc000, lsl #16), 传入 {u64 len, u64 ptr} (16B)
 */
struct ksu_set_sepolicy_cmd {
	ksu_u64_t data_len;
	ksu_u64_t data_ptr;
};

/*
 * 4. CHECK_SAFEMODE (0x80004b05)
 * 依据:
 * - libkernelsu.so: isSafeMode @ 0x555c: mov w1, #0x4b05; movk w1, #0x8000, lsl #16; ldrb w8,[sp,#0xc]
 * - libksud.so @ 0x38a9b8..0x38a9cc: mov w1, #0x4b05; movk w1, #0x8000, lsl #16; ldurb w8,[x29,#-0x24]
 */
struct ksu_check_safemode_cmd {
	ksu_u8_t in_safe_mode;
};

/*
 * 5. NEW_GET_ALLOW_LIST / NEW_GET_DENY_LIST 头部 (0xc0044b06 / 0xc0044b07; 兼容 0xc0004b06 / 0xc0004b07)
 * 依据: libkernelsu.so: Natives_getSuperuserCount @ 0x5504..0x5528:
 *       str wzr, [sp,#0xc]; mov w1, #0x4b06; movk w1, #0xc004, lsl #16; ldrh w8, [sp,#0xe]
 *       说明头部 4 字节为: [0..1] u16 count (输入缓冲区容量/输出实际条数), [2..3] u16 total_count,
 *       其后紧随 count 个 u32 uid (避免 C++ 柔性数组兼容性问题，单独定义 4 字节固定头部)
 */
struct ksu_new_get_allow_list_hdr {
	ksu_u16_t count;
	ksu_u16_t total_count;
};

/*
 * 6. UID_GRANTED_ROOT (0xc0004b08) 与 UID_SHOULD_UMOUNT (0xc0004b09)
 * 依据: libkernelsu.so: Natives_uidShouldUmount @ 0x629c..0x62c4:
 *       str xzr, [sp,#0x8]; str w2, [sp,#0x8]; mov w1, #0x4b09; movk w1, #0xc000; ldrb w8, [sp,#0xc]
 *       即 8 字节结构体: offset 0 为 u32 uid, offset 4 为 u8 结果布尔值
 */
struct ksu_uid_granted_root_cmd {
	ksu_u32_t uid;
	ksu_u8_t granted;
	ksu_u8_t _pad[3];
};

struct ksu_uid_should_umount_cmd {
	ksu_u32_t uid;
	ksu_u8_t should_umount;
	ksu_u8_t _pad[3];
};

/*
 * 7. GET_MANAGER_APPID (0xc0004b0a)
 * 依据: KernelSU uapi 6 命令表编号 10 (0x0a), 读写 4 字节 u32 appid
 */
struct ksu_get_manager_appid_cmd {
	ksu_u32_t appid;
};

/*
 * 8. GET_APP_PROFILE (0xc0004b0b) & SET_APP_PROFILE (0x40004b0c)
 * 依据: libkernelsu.so: Natives_getAppProfile @ 0x5688..0x5bf0 与 Natives_setAppProfile @ 0x5f0c..0x622c:
 * - 总大小 0x310 (784B): mov w2, #0x310
 * - +0x000: u32 version (4)
 * - +0x004: char key[256]
 * - +0x104: s32 current_uid (str w20, [sp,#0x164]; 0x164-0x60=0x104)
 * - +0x108: u8 allow_su (ldrb w9, [sp,#0x168]; 0x168-0x60=0x108)
 * - +0x110: rp_config.use_default / nrp_config.use_default (ldrb w3, [sp,#0x170]; 0x170-0x60=0x110)
 * - +0x111: rp_config.template_name[256] / nrp_config.profile.umount_modules (0x171-0x60=0x111)
 * - +0x218: rp_config.profile (struct ksu_root_profile, 0xf8 = 248B):
 *     +0x00 (0x218): s32 uid (0x278-0x60)
 *     +0x04 (0x21c): s32 gid (0x27c-0x60)
 *     +0x08 (0x220): s32 groups_count (0x280-0x60)
 *     +0x0c (0x224): s32 groups[32] (128B)
 *     +0x90 (0x2a8): capabilities { u64 effective, permitted, inheritable } (24B)
 *     +0xa8 (0x2c0): char selinux_domain[64] (add x1, x9, #0x2c0)
 *     +0xe8 (0x300): s32 namespaces (0x360-0x60)
 *     +0xf0 (0x308): u64 flags (0x368-0x60)
 */
struct ksu_root_profile {
	ksu_s32_t uid;
	ksu_s32_t gid;
	ksu_s32_t groups_count;
	ksu_s32_t groups[KSU_MAX_GROUPS];
	ksu_u32_t _pad_cap;
	struct {
		ksu_u64_t effective;
		ksu_u64_t permitted;
		ksu_u64_t inheritable;
	} capabilities;
	char selinux_domain[KSU_SELINUX_DOMAIN];
	ksu_s32_t namespaces;
	ksu_u32_t _pad_ns;
	ksu_u64_t flags;
};

struct ksu_non_root_profile {
	ksu_u8_t umount_modules;
};

struct ksu_app_profile {
	ksu_u32_t version;
	char key[KSU_MAX_PACKAGE_NAME];
	ksu_s32_t current_uid;
	ksu_u8_t allow_su;
	ksu_u8_t _pad0[7];
	union {
		struct {
			ksu_u8_t use_default;
			char template_name[KSU_MAX_PACKAGE_NAME];
			ksu_u8_t _pad1[7];
			struct ksu_root_profile profile;
		} rp_config;
		struct {
			ksu_u8_t use_default;
			struct ksu_non_root_profile profile;
		} nrp_config;
	};
};

/*
 * 9. GET_FEATURE (0xc0004b0d) & SET_FEATURE (0x40004b0e)
 * 依据: libkernelsu.so @ 0x6864..0x694c 与 libksud.so @ 0x395770..0x395880:
 * - GET_FEATURE: w1=0xc0004b0d, +0x00 u32 id, +0x08 u64 value, +0x10 u8 supported (24B)
 * - SET_FEATURE: w1=0x40004b0e, +0x00 u32 id, +0x08 u64 value (16B)
 */
struct ksu_get_feature_cmd {
	ksu_u32_t id;
	ksu_u32_t _pad0;
	ksu_u64_t value;
	ksu_u8_t supported;
	ksu_u8_t _pad1[7];
};

struct ksu_set_feature_cmd {
	ksu_u32_t id;
	ksu_u32_t _pad0;
	ksu_u64_t value;
};

/*
 * 10. GET_WRAPPER_FD (0x40004b0f)
 * 依据: libksud.so @ 0x37c934..0x37c99c:
 *       stp w0, wzr, [x29, #-0x10]; mov w1, #0x4b0f; bl 0x49cfd0 (movk #0x4000) -> 返回新 fd
 */
struct ksu_get_wrapper_fd_cmd {
	ksu_s32_t fd;
	ksu_u32_t flags;
};

/*
 * 11. MANAGE_MARK (0xc0004b10)
 * 依据: libksud.so @ 0x3627d8 & @ 0x497f40..0x497f4c:
 *       str w8, [sp,#0x5b0] (op), str w19, [sp,#0x5b4] (pid), str wzr, [sp,#0x5b8] (result)
 */
struct ksu_manage_mark_cmd {
	ksu_u32_t operation;
	ksu_s32_t pid;
	ksu_u32_t result;
};

/*
 * 12. NUKE_EXT4_SYSFS (0x40004b11)
 * 依据: libksud.so @ 0x37e13c..0x37e160: str x22, [sp,#0xc50]; mov w1, #0x4b11; movk #0x4000
 */
struct ksu_nuke_ext4_sysfs_cmd {
	ksu_u64_t arg;
};

/*
 * 13. ADD_TRY_UMOUNT (0x40004b12)
 * 依据: libksud.so @ 0x37f464..0x37f478:
 *       str x21, [sp,#0x2e0] (arg), str w19, [sp,#0x2e8] (flags), strb w8, [sp,#0x2ec] (mode)
 */
struct ksu_add_try_umount_cmd {
	ksu_u64_t arg;
	ksu_u32_t flags;
	ksu_u8_t mode;
	ksu_u8_t _pad[3];
};

/*
 * 14. SET_INIT_PGRP (0x00004b13) / DISABLE_ESCAPE_TO_ROOT (0x00004b15)
 * 15. GET_SULOG_FD (0x40044b14)
 * 16. LOOKUP_SYMBOLS (0x40184b16)
 */
struct ksu_get_sulog_fd_cmd {
	ksu_u32_t flags;
};

#define KSU_LOOKUP_SYMBOLS_MAX		1024U

struct ksu_lookup_symbols_cmd {
	ksu_u64_t names;
	ksu_u64_t addrs;
	ksu_u32_t count;
	ksu_u32_t flags;
};

/* 向后兼容既有结构体别名 */
struct ksu_batch_cmd_v16 {
	ksu_u64_t arg0;
	ksu_u64_t arg1;
	ksu_u32_t count;
	ksu_u32_t flags;
};

/*
 * 17. CHECK_FASTBOOTD_RESCUE (0x80004b17)
 * 依据: v3.3.2 (32767) libksud.so: mov w1, #0x4b17; movk w1, #0x8000, lsl #16; ldrb w8, [sp, #0x4]
 */
struct ksu_check_fastbootd_cmd {
	ksu_u8_t in_fastbootd_rescue;
};

/*
 * 18. GET_UID_POLICY_SNAPSHOT (24) & GET_UID_POLICY_EVENT_FD (25) — UAPI 7 标准
 * 19. GET_FULL_VERSION (29 / compat 100) — FinaSU 完整驱动版本字符串
 */
struct ksu_uid_policy {
	ksu_u32_t uid;
	ksu_u8_t allow_su;
	ksu_u8_t umount_modules;
	ksu_u16_t reserved;
};

struct ksu_get_uid_policy_snapshot_cmd {
	ksu_u64_t entries;
	ksu_u64_t generation;
	ksu_u32_t capacity;
	ksu_u32_t count;
	ksu_u32_t manager_appid;
	ksu_u8_t default_umount_modules;
	ksu_u8_t reserved[3];
};

struct ksu_get_uid_policy_event_fd_cmd {
	ksu_u64_t generation;
	ksu_u32_t flags;
	ksu_u32_t reserved;
};

struct ksu_uid_policy_event {
	ksu_u64_t generation;
};

struct ksu_get_full_version_cmd {
	char version_full[64];
};
/* ioctl 命令号定义（与 libkernelsu.so / libksud.so / FinaSU uapi 逐一对应） */
#define KSU_IOCTL_MAGIC			'K'

#define KSU_IOCTL_GRANT_ROOT		_IOC(_IOC_NONE, KSU_IOCTL_MAGIC, 0x01, 0)
#define KSU_IOCTL_GET_INFO		_IOR(KSU_IOCTL_MAGIC, 0x02, struct ksu_get_info_cmd)
#define KSU_IOCTL_GET_INFO_LEGACY	_IOC(_IOC_READ, KSU_IOCTL_MAGIC, 0x02, 0)
#define KSU_IOCTL_REPORT_EVENT		_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x03, 0)
#define KSU_IOCTL_SET_SEPOLICY		_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x04, 0)
#define KSU_IOCTL_CHECK_SAFEMODE	_IOC(_IOC_READ, KSU_IOCTL_MAGIC, 0x05, 0)
#define KSU_IOCTL_NEW_GET_ALLOW_LIST	_IOWR(KSU_IOCTL_MAGIC, 0x06, struct ksu_new_get_allow_list_hdr)
#define KSU_IOCTL_GET_ALLOW_LIST_LEGACY	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x06, 0)
#define KSU_IOCTL_NEW_GET_DENY_LIST	_IOWR(KSU_IOCTL_MAGIC, 0x07, struct ksu_new_get_allow_list_hdr)
#define KSU_IOCTL_GET_DENY_LIST_LEGACY	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x07, 0)
#define KSU_IOCTL_UID_GRANTED_ROOT	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x08, 0)
#define KSU_IOCTL_UID_SHOULD_UMOUNT	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x09, 0)
#define KSU_IOCTL_GET_MANAGER_APPID	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x0a, 0)
#define KSU_IOCTL_GET_MANAGER_APPID_RO	_IOC(_IOC_READ, KSU_IOCTL_MAGIC, 0x0a, 0)
#define KSU_IOCTL_GET_APP_PROFILE	_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x0b, 0)
#define KSU_IOCTL_SET_APP_PROFILE	_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x0c, 0)
#define KSU_IOCTL_GET_FEATURE		_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x0d, 0)
#define KSU_IOCTL_SET_FEATURE		_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x0e, 0)
#define KSU_IOCTL_GET_WRAPPER_FD	_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x0f, 0)
#define KSU_IOCTL_MANAGE_MARK		_IOC(_IOC_READ | _IOC_WRITE, KSU_IOCTL_MAGIC, 0x10, 0)
#define KSU_IOCTL_NUKE_EXT4_SYSFS	_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x11, 0)
#define KSU_IOCTL_ADD_TRY_UMOUNT	_IOC(_IOC_WRITE, KSU_IOCTL_MAGIC, 0x12, 0)
#define KSU_IOCTL_SET_INIT_PGRP		_IOC(_IOC_NONE, KSU_IOCTL_MAGIC, 0x13, 0)
#define KSU_IOCTL_GET_SULOG_FD		_IOW(KSU_IOCTL_MAGIC, 0x14, struct ksu_get_sulog_fd_cmd)
#define KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT _IOC(_IOC_NONE, KSU_IOCTL_MAGIC, 0x15, 0)
#define KSU_IOCTL_LATE_LOAD_COMPLETE	KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT
#define KSU_IOCTL_LOOKUP_SYMBOLS	_IOW(KSU_IOCTL_MAGIC, 0x16, struct ksu_lookup_symbols_cmd)
#define KSU_IOCTL_COMPAT_BATCH_V16	KSU_IOCTL_LOOKUP_SYMBOLS
#define KSU_IOCTL_CHECK_FASTBOOTD_RESCUE	_IOC(_IOC_READ, KSU_IOCTL_MAGIC, 0x17, 0)
#define KSU_IOCTL_GET_UID_POLICY_SNAPSHOT	_IOWR(KSU_IOCTL_MAGIC, 24, struct ksu_get_uid_policy_snapshot_cmd)
#define KSU_IOCTL_GET_UID_POLICY_EVENT_FD	_IOW(KSU_IOCTL_MAGIC, 25, struct ksu_get_uid_policy_event_fd_cmd)
#define KSU_IOCTL_GET_FULL_VERSION		_IOR(KSU_IOCTL_MAGIC, 29, struct ksu_get_full_version_cmd)
#define KSU_IOCTL_GET_FULL_VERSION_COMPAT	_IOC(_IOC_READ, KSU_IOCTL_MAGIC, 100, 0)

#ifdef __cplusplus
}
#endif

#endif /* _KSU_UAPI_V6_H */
