/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HUAWEI PLU-AL10 白名单与 App Profile 持久化二进制编解码辅助（内核与单测共用）
 *
 * 格式布局：
 *   [struct ksu_al_file_hdr (32B)]
 *   [u32 allow_uids[allow_count]]
 *   [struct ksu_app_profile profiles[profile_count]]
 *
 * 说明：
 * - CRC32 覆盖头部之后全部载荷字节，任何截断、错位或比特损坏均拒绝加载；
 * - 解码阶段自动跳过无效 UID 0、对白名单去重，并确保默认 ADB shell (2000) 始终存在；
 * - 同时将 allow_su != 0 的有效 Profile UID 合并进白名单，保证一致性。
 */

#ifndef _KSU_ALLOWLIST_STORE_H
#define _KSU_ALLOWLIST_STORE_H

#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/errno.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

#include "ksu_uapi_v6.h"

#define KSU_AL_STORE_MAGIC		0x55534B48U /* "HKSU" */
#define KSU_AL_STORE_VERSION		1U
#define KSU_AL_STORE_MAX_UIDS		256U
#define KSU_AL_STORE_MAX_PROFILES	256U
#define KSU_AL_STORE_MAX_FILE_SIZE	(512U * 1024U)

struct ksu_al_file_hdr {
	ksu_u32_t magic;
	ksu_u32_t version;
	ksu_u32_t header_size;
	ksu_u32_t profile_size;
	ksu_u32_t allow_count;
	ksu_u32_t profile_count;
	ksu_u32_t flags;
	ksu_u32_t crc32;
};

#ifdef __KERNEL__
static_assert(sizeof(struct ksu_al_file_hdr) == 32,
	      "ksu_al_file_hdr 大小必须为 32 字节");
#else
_Static_assert(sizeof(struct ksu_al_file_hdr) == 32,
	       "ksu_al_file_hdr size must be 32 bytes");
#endif

/* 标准 IEEE 802.3 CRC32 按位实现，无查找表开销与外部符号依赖 */
static inline ksu_u32_t ksu_al_crc32(const void *data, size_t len)
{
	const ksu_u8_t *p = (const ksu_u8_t *)data;
	ksu_u32_t crc = 0xFFFFFFFFU;
	size_t i;
	int b;

	if (!p || len == 0U)
		return 0U;

	for (i = 0U; i < len; i++) {
		crc ^= (ksu_u32_t)p[i];
		for (b = 0; b < 8; b++) {
			if (crc & 1U)
				crc = (crc >> 1) ^ 0xEDB88320U;
			else
				crc >>= 1;
		}
	}
	return crc ^ 0xFFFFFFFFU;
}

static inline size_t ksu_al_calc_size(ksu_u32_t allow_count,
				      ksu_u32_t profile_count)
{
	return sizeof(struct ksu_al_file_hdr) +
	       (size_t)allow_count * sizeof(ksu_u32_t) +
	       (size_t)profile_count * sizeof(struct ksu_app_profile);
}

static inline int ksu_al_uid_exists(const ksu_u32_t *uids, ksu_u32_t cnt,
				    ksu_u32_t target)
{
	ksu_u32_t i;

	for (i = 0U; i < cnt; i++) {
		if (uids[i] == target)
			return 1;
	}
	return 0;
}

/*
 * 将白名单 UID 与 App Profile 数组序列化到调用方提供的缓冲区。
 * 成功返回 0，并通过 *out_bytes 返回写入字节数。
 */
static inline int ksu_al_encode(const ksu_u32_t *uids, ksu_u32_t allow_count,
				const struct ksu_app_profile *profiles,
				ksu_u32_t profile_count,
				void *dst, size_t dst_cap, size_t *out_bytes)
{
	struct ksu_al_file_hdr hdr;
	ksu_u8_t *buf = (ksu_u8_t *)dst;
	size_t payload_bytes;
	size_t total_bytes;
	size_t off;

	if (!dst || !out_bytes)
		return -EINVAL;
	if (allow_count > KSU_AL_STORE_MAX_UIDS ||
	    profile_count > KSU_AL_STORE_MAX_PROFILES)
		return -E2BIG;
	if ((allow_count > 0U && !uids) || (profile_count > 0U && !profiles))
		return -EINVAL;

	payload_bytes = (size_t)allow_count * sizeof(ksu_u32_t) +
			(size_t)profile_count * sizeof(struct ksu_app_profile);
	total_bytes = sizeof(hdr) + payload_bytes;
	if (total_bytes > dst_cap || total_bytes > KSU_AL_STORE_MAX_FILE_SIZE)
		return -ENOSPC;

	off = sizeof(hdr);
	if (allow_count > 0U) {
		memcpy(buf + off, uids, (size_t)allow_count * sizeof(ksu_u32_t));
		off += (size_t)allow_count * sizeof(ksu_u32_t);
	}
	if (profile_count > 0U) {
		memcpy(buf + off, profiles,
		       (size_t)profile_count * sizeof(struct ksu_app_profile));
		off += (size_t)profile_count * sizeof(struct ksu_app_profile);
	}

	memset(&hdr, 0, sizeof(hdr));
	hdr.magic = KSU_AL_STORE_MAGIC;
	hdr.version = KSU_AL_STORE_VERSION;
	hdr.header_size = (ksu_u32_t)sizeof(hdr);
	hdr.profile_size = (ksu_u32_t)sizeof(struct ksu_app_profile);
	hdr.allow_count = allow_count;
	hdr.profile_count = profile_count;
	hdr.flags = 0U;
	hdr.crc32 = payload_bytes > 0U
			    ? ksu_al_crc32(buf + sizeof(hdr), payload_bytes)
			    : 0U;
	memcpy(buf, &hdr, sizeof(hdr));

	*out_bytes = total_bytes;
	return 0;
}

/*
 * 校验并反序列化磁盘缓冲数据，输出去重后的白名单与有效 Profile 数组。
 * 保证 2000U 始终位于白名单首位（除非超出容量，256 槽内恒成立）。
 */
static inline int ksu_al_decode(const void *src, size_t src_len,
				ksu_u32_t *out_uids, ksu_u32_t uid_cap,
				ksu_u32_t *out_allow_count,
				struct ksu_app_profile *out_profiles,
				ksu_u32_t prof_cap,
				ksu_u32_t *out_profile_count)
{
	struct ksu_al_file_hdr hdr;
	const ksu_u8_t *buf = (const ksu_u8_t *)src;
	size_t expect_len;
	size_t payload_bytes;
	ksu_u32_t calc_crc;
	ksu_u32_t uid_cnt = 0U;
	ksu_u32_t prof_cnt = 0U;
	ksu_u32_t i;
	size_t off;

	if (!src || !out_uids || !out_allow_count ||
	    !out_profiles || !out_profile_count)
		return -EINVAL;
	if (src_len < sizeof(hdr) || src_len > KSU_AL_STORE_MAX_FILE_SIZE)
		return -EINVAL;

	memcpy(&hdr, buf, sizeof(hdr));
	if (hdr.magic != KSU_AL_STORE_MAGIC ||
	    hdr.version != KSU_AL_STORE_VERSION ||
	    hdr.header_size != (ksu_u32_t)sizeof(hdr) ||
	    hdr.profile_size != (ksu_u32_t)sizeof(struct ksu_app_profile))
		return -EINVAL;
	if (hdr.allow_count > KSU_AL_STORE_MAX_UIDS ||
	    hdr.profile_count > KSU_AL_STORE_MAX_PROFILES)
		return -E2BIG;

	expect_len = ksu_al_calc_size(hdr.allow_count, hdr.profile_count);
	if (src_len != expect_len)
		return -EINVAL;

	payload_bytes = expect_len - sizeof(hdr);
	calc_crc = payload_bytes > 0U
			   ? ksu_al_crc32(buf + sizeof(hdr), payload_bytes)
			   : 0U;
	if (calc_crc != hdr.crc32)
		return -EILSEQ;

	if (uid_cap > 0U)
		out_uids[uid_cnt++] = 2000U;

	off = sizeof(hdr);
	for (i = 0U; i < hdr.allow_count; i++) {
		ksu_u32_t u = 0U;

		memcpy(&u, buf + off, sizeof(u));
		off += sizeof(u);
		if (u == 0U || ksu_al_uid_exists(out_uids, uid_cnt, u))
			continue;
		if (uid_cnt < uid_cap)
			out_uids[uid_cnt++] = u;
	}

	for (i = 0U; i < hdr.profile_count; i++) {
		struct ksu_app_profile prof;

		memcpy(&prof, buf + off, sizeof(prof));
		off += sizeof(prof);
		if (prof.version != KSU_APP_PROFILE_VER ||
		    !memchr(prof.key, '\0', sizeof(prof.key)) ||
		    prof.key[0] == '\0')
			continue;
		if (prof_cnt < prof_cap)
			memcpy(&out_profiles[prof_cnt++], &prof, sizeof(prof));
		if (prof.allow_su && prof.current_uid > 0) {
			ksu_u32_t puid = (ksu_u32_t)prof.current_uid;

			if (!ksu_al_uid_exists(out_uids, uid_cnt, puid) &&
			    uid_cnt < uid_cap)
				out_uids[uid_cnt++] = puid;
		}
	}

	*out_allow_count = uid_cnt;
	*out_profile_count = prof_cnt;
	return 0;
}

#endif /* _KSU_ALLOWLIST_STORE_H */
