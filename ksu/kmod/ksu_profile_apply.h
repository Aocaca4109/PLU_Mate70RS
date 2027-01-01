/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HUAWEI PLU-AL10 App Profile 凭证/能力/域解析辅助逻辑（内核与单测共用）
 *
 * 约定：
 * - 当未配置自定义 Profile 或 rp_config.use_default != 0 时，完全沿用默认提权策略；
 * - 当命中自定义 Profile (allow_su != 0 && rp_config.use_default == 0) 时：
 *   1. 解析目标 UID/GID（负数保留为 0）；
 *   2. 对 groups[] 过滤负数、去重并升序排列（上限 KSU_MAX_GROUPS = 32）；
 *   3. 按目标内核能力位宽掩码裁剪 effective/permitted/inheritable，
 *      确保 cap_ambient = permitted & inheritable（满足内核 exec 校验）；
 *   4. 按 ctx_override (-Z) > profile.selinux_domain > 全局默认配置 决定目标域；
 *   5. 提取 FLAG_KSU_NO_NEW_PRIVS 标记位，决定提权后是否保留 PFA_NO_NEW_PRIVS。
 */

#ifndef _KSU_PROFILE_APPLY_H
#define _KSU_PROFILE_APPLY_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdint.h>
#include <string.h>
#endif

#include "ksu_uapi_v6.h"

#ifndef KSU_FLAG_NO_NEW_PRIVS
#define KSU_FLAG_NO_NEW_PRIVS		(1ULL << 0)
#endif

struct ksu_resolved_profile_cred {
	ksu_u32_t uid;
	ksu_u32_t gid;
	ksu_u32_t groups_count;
	ksu_u32_t groups[KSU_MAX_GROUPS];
	ksu_u64_t cap_effective;
	ksu_u64_t cap_permitted;
	ksu_u64_t cap_inheritable;
	ksu_u64_t cap_bset;
	ksu_u64_t cap_ambient;
	int keep_no_new_privs;
	char selinux_domain[KSU_SELINUX_DOMAIN];
};

static inline void ksu_profile_sort_dedup_groups(const ksu_s32_t *in_groups,
						 ksu_s32_t in_cnt,
						 ksu_u32_t *out_gids,
						 ksu_u32_t *out_cnt)
{
	ksu_u32_t cnt = 0U;
	ksu_s32_t limit = in_cnt;
	ksu_s32_t i;
	ksu_u32_t j;

	if (!out_gids || !out_cnt)
		return;
	*out_cnt = 0U;
	if (!in_groups || limit <= 0)
		return;
	if (limit > (ksu_s32_t)KSU_MAX_GROUPS)
		limit = (ksu_s32_t)KSU_MAX_GROUPS;

	for (i = 0; i < limit; i++) {
		ksu_s32_t g = in_groups[i];
		int dup = 0;

		if (g < 0)
			continue;
		for (j = 0U; j < cnt; j++) {
			if (out_gids[j] == (ksu_u32_t)g) {
				dup = 1;
				break;
			}
		}
		if (!dup && cnt < KSU_MAX_GROUPS)
			out_gids[cnt++] = (ksu_u32_t)g;
	}

	/* 升序插入排序，符合内核 groups_sort 要求 */
	for (j = 1U; j < cnt; j++) {
		ksu_u32_t key = out_gids[j];
		ksu_u32_t k = j;

		while (k > 0U && out_gids[k - 1U] > key) {
			out_gids[k] = out_gids[k - 1U];
			k--;
		}
		out_gids[k] = key;
	}

	*out_cnt = cnt;
}

static inline void
ksu_profile_resolve_cred(const struct ksu_root_profile *rp,
			 ksu_u64_t cap_full_mask,
			 struct ksu_resolved_profile_cred *out)
{
	ksu_u64_t eff;
	ksu_u64_t perm;
	ksu_u64_t inh;
	size_t i = 0U;

	if (!out)
		return;

	memset(out, 0, sizeof(*out));
	if (!rp) {
		out->cap_effective = cap_full_mask;
		out->cap_permitted = cap_full_mask;
		out->cap_inheritable = cap_full_mask;
		out->cap_bset = cap_full_mask;
		out->cap_ambient = cap_full_mask;
		return;
	}

	out->uid = (rp->uid >= 0) ? (ksu_u32_t)rp->uid : 0U;
	out->gid = (rp->gid >= 0) ? (ksu_u32_t)rp->gid : 0U;

	ksu_profile_sort_dedup_groups(rp->groups, rp->groups_count,
				      out->groups, &out->groups_count);

	eff = rp->capabilities.effective & cap_full_mask;
	perm = rp->capabilities.permitted & cap_full_mask;
	inh = rp->capabilities.inheritable & cap_full_mask;

	/* 若三者全 0 且目标为 root，兼容管理器刚初始化的空能力模板，回退全满能力 */
	if (out->uid == 0U && eff == 0ULL && perm == 0ULL && inh == 0ULL) {
		eff = cap_full_mask;
		perm = cap_full_mask;
		inh = cap_full_mask;
	}

	out->cap_effective = eff;
	out->cap_permitted = perm;
	out->cap_inheritable = inh;
	out->cap_bset = (out->uid == 0U) ? cap_full_mask : ((perm | eff) & cap_full_mask);
	out->cap_ambient = perm & inh;
	out->keep_no_new_privs = (rp->flags & KSU_FLAG_NO_NEW_PRIVS) ? 1 : 0;

	while (i + 1U < sizeof(out->selinux_domain) &&
	       rp->selinux_domain[i] != '\0') {
		out->selinux_domain[i] = rp->selinux_domain[i];
		i++;
	}
	out->selinux_domain[i] = '\0';
}

/*
 * 决定是否允许对当前 uid=2000 进程放行 shell root：
 * - 当 adb_only 开关关闭时，始终放行；
 * - 当开关开启且 euid != 0 时，必须祖先链中存在满足条件的 adbd 进程。
 */
static inline int ksu_shell_adb_policy_allow(int adb_only_enabled,
					     ksu_u32_t uid,
					     ksu_u32_t euid,
					     int has_adbd_ancestor)
{
	if (!adb_only_enabled)
		return 1;
	if (uid == 2000U && euid != 0U)
		return has_adbd_ancestor ? 1 : 0;
	return 1;
}

#endif /* _KSU_PROFILE_APPLY_H */
