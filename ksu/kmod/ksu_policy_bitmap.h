/* SPDX-License-Identifier: GPL-2.0 */
/*
 * PLU-AL10 kernelsu.ko — 精确 permissive_map 位图与真机 sidtab 解析纯逻辑头文件
 *
 * 偏移依据（plu_boot_172.img 离线反汇编实证）：
 *   - sidtab_search_entry @ 0xffffffc01020c0d0
 *   - security_compute_av @ 0xffffffc0101a3ef4
 *   - struct ebitmap / struct ebitmap_node (CONFIG_HKIP_SELINUX_PROT=y)
 *
 * 本头文件仅包含纯内联函数与静态结构断言，不引入未导出内核符号与函数指针回调，
 * 同时支持内核模块与宿主侧离线单元测试直接包含。
 */

#ifndef _KSU_POLICY_BITMAP_H
#define _KSU_POLICY_BITMAP_H

#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
typedef u8 ksps_u8_t;
typedef u32 ksps_u32_t;
typedef u64 ksps_u64_t;
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t ksps_u8_t;
typedef uint32_t ksps_u32_t;
typedef uint64_t ksps_u64_t;
#ifndef BITS_PER_LONG
#define BITS_PER_LONG 64U
#endif
#endif

/*
 * 与 security/selinux/ss/ebitmap.h 布局一致（5.10 + CONFIG_HKIP_SELINUX_PROT=y）：
 *   struct ebitmap_node { struct ebitmap_node *next; unsigned long maps[6]; u32 startbit; };  // 64B
 *   struct ebitmap      { struct ebitmap_node *node; u32 highbit; bool protectable; };        // 16B
 */
#define KSPS_NODE_UNITS		6U
#define KSPS_NODE_BITS		(KSPS_NODE_UNITS * 64U)	/* 384 */
#define KSPS_NODES		16U			/* 16 * 384 = 6144 位 */
#define KSPS_BITS		(KSPS_NODES * KSPS_NODE_BITS)

#define KSPS_MAX_PERM_DOMAINS	16U
#define KSPS_PERM_DOMAIN_LEN	64U

/* 真机 sidtab 布局与树参数（反汇编 sidtab_search_entry @ 0xffffffc01020c0d0 实证） */
#define KSPS_SIDTAB_ROOTS_OFF		0x00UL
#define KSPS_SIDTAB_COUNT_OFF		0x20UL
#define KSPS_SIDTAB_ISIDS_OFF		0x80UL
#define KSPS_SECINITSID_NUM		27U	/* 0x1b，常规 SID 自 28 (0x1c) 起 */
#define KSPS_ISID_ENTRY_SIZE		0x70UL	/* 112B: u32 set @ +0x00, entry @ +0x08 */
#define KSPS_ISID_ENTRY_OFF		0x08UL
#define KSPS_SIDTAB_ENTRY_SIZE		0x68UL	/* 104B */
#define KSPS_SIDTAB_LEAF_ENTRIES	39U	/* 0x27 = 4096 / 104 */
#define KSPS_SIDTAB_INNER_SHIFT		9U	/* 每层 512 项 */
#define KSPS_SIDTAB_INNER_MASK		0x1ffU
#define KSPS_SIDTAB_MAX_LEVEL		3U
#define KSPS_ENTRY_SID_OFF		0x00UL
#define KSPS_ENTRY_TYPE_OFF		0x10UL	/* context @ +0x08, type @ +0x08 */
#define KSPS_ENTRY_LEN_OFF		0x14UL	/* context.len：必须为 0 才是已映射上下文 */

struct ksps_ebitmap_node {
	void *next;
	unsigned long maps[KSPS_NODE_UNITS];
	ksps_u32_t startbit;
};

struct ksps_ebitmap {
	struct ksps_ebitmap_node *node;
	ksps_u32_t highbit;
#if defined(CONFIG_HKIP_SELINUX_PROT) || !defined(__KERNEL__)
	ksps_u8_t protectable;
#endif
};

#ifdef __KERNEL__
static_assert(sizeof(struct ksps_ebitmap_node) == 64, "ebitmap_node 大小不符");
static_assert(offsetof(struct ksps_ebitmap_node, maps) == 8, "ebitmap_node.maps 偏移不符");
static_assert(offsetof(struct ksps_ebitmap_node, startbit) == 56, "ebitmap_node.startbit 偏移不符");
static_assert(sizeof(struct ksps_ebitmap) == 16, "ebitmap 大小不符");
static_assert(offsetof(struct ksps_ebitmap, highbit) == 8, "ebitmap.highbit 偏移不符");
#ifdef CONFIG_HKIP_SELINUX_PROT
static_assert(offsetof(struct ksps_ebitmap, protectable) == 12, "ebitmap.protectable 偏移不符");
#endif
#endif

static inline bool ksps_ptr_is_valid(const void *p)
{
#ifdef __KERNEL__
	unsigned long v = (unsigned long)p;

	return v >= 0xffffff8000000000UL && v != ~0UL;
#else
	return p != NULL;
#endif
}

/**
 * ksps_sidtab_lookup_type - 从真机 sidtab 树/初始表查询指定 SID 对应的 SELinux type 编号
 * @sidtab: struct sidtab 只读基址
 * @sid: 待查询的 SECID (>= 1)
 * @out_type: 输出解析出的 type 编号 (1..KSPS_BITS-1)
 *
 * 返回 0 表示成功；负数为错误码 (-EINVAL / -ENOENT / -ERANGE)。
 */
static inline int ksps_sidtab_lookup_type(const void *sidtab,
					  ksps_u32_t sid,
					  ksps_u32_t *out_type)
{
	const ksps_u8_t *entry = NULL;
	ksps_u32_t len_field;
	ksps_u32_t type_val;

	if (!out_type || sid == 0U || !ksps_ptr_is_valid(sidtab))
		return -EINVAL;

	if (sid <= KSPS_SECINITSID_NUM) {
		const ksps_u8_t *isid_base =
			(const ksps_u8_t *)sidtab + KSPS_SIDTAB_ISIDS_OFF +
			(size_t)(sid - 1U) * KSPS_ISID_ENTRY_SIZE;
		ksps_u32_t is_set = *(const ksps_u32_t *)isid_base;

		if (is_set == 0U)
			return -ENOENT;
		entry = isid_base + KSPS_ISID_ENTRY_OFF;
	} else {
		ksps_u32_t index = sid - (KSPS_SECINITSID_NUM + 1U);
		ksps_u32_t count =
			*(const ksps_u32_t *)((const ksps_u8_t *)sidtab +
					      KSPS_SIDTAB_COUNT_OFF);
		ksps_u32_t leaf_idx;
		ksps_u32_t leaf_off;
		ksps_u32_t level = 0U;
		ksps_u64_t cap = KSPS_SIDTAB_LEAF_ENTRIES;
		const void *node;
		ksps_u32_t cur_lvl;

		if (index >= count)
			return -ENOENT;

		leaf_idx = index / KSPS_SIDTAB_LEAF_ENTRIES;
		leaf_off = index % KSPS_SIDTAB_LEAF_ENTRIES;

		while (level < KSPS_SIDTAB_MAX_LEVEL && (ksps_u64_t)index >= cap) {
			cap <<= KSPS_SIDTAB_INNER_SHIFT;
			level++;
		}

		node = ((void *const *)((const ksps_u8_t *)sidtab +
					KSPS_SIDTAB_ROOTS_OFF))[level];
		if (!ksps_ptr_is_valid(node))
			return -ENOENT;

		for (cur_lvl = level; cur_lvl > 0U; cur_lvl--) {
			ksps_u32_t shift = (cur_lvl - 1U) * KSPS_SIDTAB_INNER_SHIFT;
			ksps_u32_t slot = (leaf_idx >> shift) & KSPS_SIDTAB_INNER_MASK;

			node = ((void *const *)node)[slot];
			if (!ksps_ptr_is_valid(node))
				return -ENOENT;
		}

		entry = (const ksps_u8_t *)node +
			(size_t)leaf_off * KSPS_SIDTAB_ENTRY_SIZE;
	}

	/* context.len != 0 表示未映射到有效类型字符串的占位条目 */
	len_field = *(const ksps_u32_t *)(entry + KSPS_ENTRY_LEN_OFF);
	if (len_field != 0U)
		return -EINVAL;

	type_val = *(const ksps_u32_t *)(entry + KSPS_ENTRY_TYPE_OFF);
	if (type_val == 0U || type_val >= KSPS_BITS)
		return -ERANGE;

	*out_type = type_val;
	return 0;
}

static inline bool ksps_is_space_char(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/**
 * ksps_parse_domain_list - 解析逗号分隔的安全上下文列表并去重
 * @csv: 逗号分隔的输入字符串（如 "u:r:init:s0, u:r:zygote:s0"）
 * @out_domains: 输出域二维数组，每个槽位大小为 KSPS_PERM_DOMAIN_LEN
 * @max_domains: 输出数组最大容量
 *
 * 返回解析得到的有效去重域个数。
 */
static inline ksps_u32_t
ksps_parse_domain_list(const char *csv,
		       char out_domains[][KSPS_PERM_DOMAIN_LEN],
		       ksps_u32_t max_domains)
{
	const char *p;
	ksps_u32_t count = 0U;

	if (!csv || !out_domains || max_domains == 0U)
		return 0U;

	p = csv;
	while (*p != '\0' && count < max_domains) {
		const char *seg_start;
		const char *seg_end;
		size_t len;
		char tok[KSPS_PERM_DOMAIN_LEN];
		ksps_u32_t i;
		bool dup = false;

		while (*p == ',' || ksps_is_space_char(*p))
			p++;
		if (*p == '\0')
			break;

		seg_start = p;
		while (*p != '\0' && *p != ',')
			p++;
		seg_end = p;

		while (seg_end > seg_start && ksps_is_space_char(seg_end[-1]))
			seg_end--;

		len = (size_t)(seg_end - seg_start);
		if (len == 0U || len >= KSPS_PERM_DOMAIN_LEN)
			continue;

		memcpy(tok, seg_start, len);
		tok[len] = '\0';

		for (i = 0U; i < count; i++) {
			if (strcmp(out_domains[i], tok) == 0) {
				dup = true;
				break;
			}
		}
		if (dup)
			continue;

		memcpy(out_domains[count], tok, len + 1U);
		count++;
	}

	return count;
}

/**
 * ksps_fill_ebitmap_for_types - 将 16 节点链表初始化为仅指定 type 编号置位的位图
 */
static inline void
ksps_fill_ebitmap_for_types(struct ksps_ebitmap_node *nodes,
			    ksps_u32_t max_nodes,
			    const ksps_u32_t *types,
			    ksps_u32_t type_cnt,
			    ksps_u32_t *out_highbit)
{
	ksps_u32_t i;

	if (!nodes || max_nodes == 0U) {
		if (out_highbit)
			*out_highbit = 0U;
		return;
	}

	memset(nodes, 0, sizeof(*nodes) * max_nodes);
	for (i = 0U; i < max_nodes; i++) {
		nodes[i].startbit = i * KSPS_NODE_BITS;
		nodes[i].next = (i + 1U < max_nodes) ? &nodes[i + 1U] : NULL;
	}

	if (types) {
		for (i = 0U; i < type_cnt; i++) {
			ksps_u32_t t = types[i];
			ksps_u32_t node_idx;
			ksps_u32_t rel;

			if (t == 0U || t >= max_nodes * KSPS_NODE_BITS)
				continue;
			node_idx = t / KSPS_NODE_BITS;
			rel = t % KSPS_NODE_BITS;
			nodes[node_idx].maps[rel / 64U] |= (1UL << (rel % 64U));
		}
	}

	if (out_highbit)
		*out_highbit = max_nodes * KSPS_NODE_BITS;
}

/**
 * ksps_fill_ebitmap_all - 将 16 节点链表初始化为全 1 兜底放宽位图
 */
static inline void
ksps_fill_ebitmap_all(struct ksps_ebitmap_node *nodes,
		      ksps_u32_t max_nodes,
		      ksps_u32_t *out_highbit)
{
	ksps_u32_t i;
	ksps_u32_t j;

	if (!nodes || max_nodes == 0U) {
		if (out_highbit)
			*out_highbit = 0U;
		return;
	}

	for (i = 0U; i < max_nodes; i++) {
		for (j = 0U; j < KSPS_NODE_UNITS; j++)
			nodes[i].maps[j] = ~0UL;
		nodes[i].startbit = i * KSPS_NODE_BITS;
		nodes[i].next = (i + 1U < max_nodes) ? &nodes[i + 1U] : NULL;
	}

	if (out_highbit)
		*out_highbit = max_nodes * KSPS_NODE_BITS;
}

/**
 * ksps_ebitmap_test_bit - 按真机 security_compute_av 完全相同的逻辑检测 bit 是否置位
 */
static inline bool ksps_ebitmap_test_bit(const struct ksps_ebitmap *bm,
					 ksps_u32_t bit)
{
	const struct ksps_ebitmap_node *n;

	if (!bm || bm->highbit < bit)
		return false;

	n = bm->node;
	while (n) {
		if (bit < n->startbit)
			return false;
		if (bit < n->startbit + KSPS_NODE_BITS) {
			ksps_u32_t rel = bit - n->startbit;
			unsigned long word = n->maps[rel / 64U];

			return ((word >> (rel % 64U)) & 1UL) != 0UL;
		}
		n = (const struct ksps_ebitmap_node *)n->next;
	}
	return false;
}

#endif /* _KSU_POLICY_BITMAP_H */
