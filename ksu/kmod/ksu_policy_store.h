/* SPDX-License-Identifier: GPL-2.0 */
/*
 * PLU-AL10 kernelsu.ko — 内核托管的 permissive 策略副本（接口声明）
 */

#ifndef _KSU_POLICY_STORE_H
#define _KSU_POLICY_STORE_H

#include <linux/types.h>

#include "ksu_plu_uapi.h"

/*
 * 把 selinux_state.policy 指向的“放宽副本”托管到模块自己的内核内存里。
 * 失败不影响模块其余功能（仅 su 的放宽语义不可用）。
 * 返回 0 = 已接管；-ENODEV = 找不到 selinux_state；-ENOMEM = 分配失败
 */
int ksu_policy_store_init(void);

/* 卸载前调用：不写回潜在失效指针，仅清理模块内索引（故意保留纯数据页存活） */
void ksu_policy_store_exit(void);

/*
 * 幂等体检：策略被内核整体替换则重装，否则按快照与活跃副本做一致性自检，
 * 发现漂移时新建并原子切换副本。
 */
void ksu_policy_store_refresh(void);

/* 显式还原原厂策略（应急：root 会失效，但最稳） */
int ksu_policy_store_restore(void);

/* 确保 selinux_state.avc 指向内核原生 selinux_avc（摆脱载荷 @plu-rw 依赖） */
int ksu_policy_store_avcback(void);

/* 1 = 当前 selinux_state.policy 指向我们的副本 */
bool ksu_policy_store_active(void);

/* 以真原厂策略地址重锚定快照与新副本，发布后替换 ksps_real */
int ksu_policy_store_rebind_orig(unsigned long orig_addr);

/* 读取当前模块托管策略状态信息 */
void ksu_policy_store_get_status(struct ksu_plu_policy_req *out);

#endif /* _KSU_POLICY_STORE_H */
