/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * HUAWEI PLU-AL10 KernelSU 型 LKM 用户态/内核态共享 UAPI 定义
 * 仅提供进程凭证提权、白名单管理及获取 KSU uapi 6 驱动 fd 接口，
 * 绝不触碰 SELinux 策略与 syscall table。
 */

#ifndef _KSU_PLU_UAPI_H
#define _KSU_PLU_UAPI_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define KSU_PLU_DEV_NAME	"ksu_plu"
#define KSU_PLU_DEV_PATH	"/dev/ksu_plu"

#define KSU_PLU_MAGIC		0x48424E4B53553130ULL /* "PLUKSU10" */
#define KSU_PLU_VERSION		0x00010000U
#define KSU_PLU_TOKEN		"PLU-AL10-KSU-208"
#define KSU_PLU_TOKEN_LEN	32
#define KSU_PLU_MAX_ALLOW_UIDS	64

/* 白名单操作类型 */
#define KSU_ALLOW_OP_ADD	1U
#define KSU_ALLOW_OP_DEL	2U
#define KSU_ALLOW_OP_CHECK	3U
#define KSU_ALLOW_OP_LIST	4U

/* 查询模块状态与调用者凭证信息 */
struct ksu_plu_info {
	uint32_t version;
	uint32_t caller_uid;
	uint32_t caller_euid;
	uint32_t allow_count;
	uint32_t selinux_touched;	/* 固定为 0：严禁重载或修改 SELinux 策略 */
	uint32_t abi_verified;		/* 固定为 1：编译期已通过全套偏移静态断言 */
};

/* 提权请求结构体 */
struct ksu_plu_grant_req {
	uint64_t magic;
	char token[KSU_PLU_TOKEN_LEN];
	uint32_t flags;			/* 保留字段，当前仅支持 0（纯凭证提权） */
	uint32_t reserved;
};

/* UID 白名单管理结构体 */
struct ksu_plu_allow_req {
	uint64_t magic;
	uint32_t op;
	uint32_t uid;
	uint32_t count;			/* 仅 LIST / CHECK 时输出 */
	uint32_t reserved;
	uint32_t uids[KSU_PLU_MAX_ALLOW_UIDS];
};

/* 通过 /dev/ksu_plu 请求创建 anon_inode:[ksu_driver] 驱动 fd */
struct ksu_plu_driver_fd_req {
	uint64_t magic;
	char token[KSU_PLU_TOKEN_LEN];
	int32_t fd;			/* 输出：当前进程新分配的驱动 fd */
	uint32_t flags;			/* 预留：0 表示不设 FD_CLOEXEC */
};

#define KSU_PLU_SELINUX_CTX_LEN		64
#define KSU_PLU_AUDIT_MAX_EVENTS	16
#define KSU_PLU_AUDIT_FLAG_DOMAIN_SW	(1U << 0)
#define KSU_PLU_AUDIT_FLAG_SW_FAILED	(1U << 1)

/* 单条提权与 SELinux 上下文收敛审计记录 */
struct ksu_plu_audit_event {
	uint32_t uid;
	uint32_t pid;
	uint32_t from_sid;
	uint32_t to_sid;
	uint32_t flags;
	uint32_t reserved;
	char comm[16];
};

/* 模块 SELinux 策略收敛状态与审计清单查询结构体 */
struct ksu_plu_audit_info {
	uint32_t version;
	uint32_t policy_modified;	/* 固定为 0：严禁修改原厂只读 policydb */
	uint32_t hkip_selinux_prot;	/* 固定为 1：目标内核启用 PRMEM 只读保护 */
	uint32_t domain_switch_enabled;	/* 1=开启按需域切换，0=关闭 */
	uint32_t domain_verified;	/* 1=已完成 task_security_struct 偏移自检 */
	uint32_t lbs_cred_offset;	/* selinux_blob_sizes.lbs_cred 实测值 */
	uint32_t target_secid;		/* 当前生效目标域 secid (0 表示未启用/未解析) */
	uint32_t grant_count;		/* 累计合法提权次数 */
	uint32_t domain_switch_count;	/* 成功切换目标域次数 */
	uint32_t domain_switch_fail_count;
	uint32_t allow_count;		/* 当前白名单 UID 数量 */
	uint32_t manager_uid;		/* 已识别的管理器 UID */
	uint32_t recent_count;		/* recent_events 有效条数 (<= 16) */
	uint32_t reserved;
	char su_domain_cfg[KSU_PLU_SELINUX_CTX_LEN];
	char active_domain[KSU_PLU_SELINUX_CTX_LEN];
	struct ksu_plu_audit_event recent_events[KSU_PLU_AUDIT_MAX_EVENTS];
};

/* 模块托管策略副本控制操作类型 */
#define KSU_POLICY_OP_STATUS		1U
#define KSU_POLICY_OP_REBIND_ORIG	2U
#define KSU_POLICY_OP_RESTORE		3U
#define KSU_POLICY_OP_AVCBACK		4U

/* ksu_plu_policy_req.flags 状态标志位（56 字节 ABI 保持不变） */
#define KSU_POLICY_FLAG_AVC_OK		(1U << 0)
#define KSU_POLICY_FLAG_PERM_ALL	(1U << 1)
#define KSU_POLICY_FLAG_PERM_CNT_SHIFT	8U
#define KSU_POLICY_FLAG_PERM_CNT_MASK	0x0000FF00U

/* 查询或重锚定模块托管的 SELinux 策略副本状态 */
struct ksu_plu_policy_req {
	uint64_t magic;
	uint32_t op;
	uint32_t flags;
	uint64_t orig_addr;
	uint64_t clone_addr;
	uint64_t real_addr;
	uint32_t sidtab_ok;
	uint32_t reinstall_cnt;
	uint32_t anomaly_cnt;
	uint32_t active;
};

/* 提权并单次切换 SELinux 上下文请求结构体 */
struct ksu_plu_grant_ctx_req {
	uint64_t magic;
	char token[KSU_PLU_TOKEN_LEN];
	char context[KSU_PLU_SELINUX_CTX_LEN];
	uint32_t flags;			/* 保留字段，当前仅支持 0 */
	uint32_t reserved;
};

#define KSU_PLU_IOC_MAGIC		'K'
#define KSU_PLU_IOC_GET_INFO		_IOR(KSU_PLU_IOC_MAGIC, 0x01, struct ksu_plu_info)
#define KSU_PLU_IOC_GRANT_ROOT		_IOW(KSU_PLU_IOC_MAGIC, 0x02, struct ksu_plu_grant_req)
#define KSU_PLU_IOC_ALLOWLIST		_IOWR(KSU_PLU_IOC_MAGIC, 0x03, struct ksu_plu_allow_req)
#define KSU_PLU_IOC_GET_DRIVER_FD	_IOWR(KSU_PLU_IOC_MAGIC, 0x04, struct ksu_plu_driver_fd_req)
#define KSU_PLU_IOC_GET_AUDIT		_IOR(KSU_PLU_IOC_MAGIC, 0x05, struct ksu_plu_audit_info)
#define KSU_PLU_IOC_POLICY_CTL		_IOWR(KSU_PLU_IOC_MAGIC, 0x06, struct ksu_plu_policy_req)
#define KSU_PLU_IOC_GRANT_ROOT_CTX	_IOW(KSU_PLU_IOC_MAGIC, 0x07, struct ksu_plu_grant_ctx_req)

#ifdef __cplusplus
}
#endif

#endif /* _KSU_PLU_UAPI_H */
