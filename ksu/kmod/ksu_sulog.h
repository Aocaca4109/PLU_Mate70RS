/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * HUAWEI PLU-AL10 KernelSU SULOG 二进制帧协议定义与编解码辅助（内核与单测共用）
 *
 * 严格对齐官方 KernelSU v3.3.2 ksud (`userspace/ksud/src/sulog.rs`) 反汇编实证：
 * - 外层帧头 ksu_sulog_frame_hdr (24B): { u16 type, u16 flags, u32 len, u64 seq, u64 ts_ns }
 * - 常规事件载荷 (52B 固定头 + filename + argv):
 *   { u16 version=1, u16 event_type, s32 retval, u32 pid, u32 tgid, u32 ppid,
 *     u32 uid, u32 euid, char comm[16], u32 filename_len, u32 argv_len }
 * - 丢包汇总帧 (type=0xFFFF, flags=1, len=24): { u64 dropped, u64 first_seq, u64 last_seq }
 */

#ifndef _KSU_SULOG_H
#define _KSU_SULOG_H

#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/errno.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
typedef __u8 sulog_u8_t;
typedef __u16 sulog_u16_t;
typedef __u32 sulog_u32_t;
typedef __s32 sulog_s32_t;
typedef __u64 sulog_u64_t;
#else
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t sulog_u8_t;
typedef uint16_t sulog_u16_t;
typedef uint32_t sulog_u32_t;
typedef int32_t sulog_s32_t;
typedef uint64_t sulog_u64_t;
#endif

#define KSU_SULOG_EVENT_VERSION		1U
#define KSU_SULOG_COMM_LEN		16U

#define KSU_SULOG_EVENT_ROOT_EXECVE	1U
#define KSU_SULOG_EVENT_SUCOMPAT	2U
#define KSU_SULOG_EVENT_IOCTL_GRANT	3U

#define KSU_SULOG_FRAME_DROPPED_TYPE	0xFFFFU
#define KSU_SULOG_FRAME_DROPPED_FLAG	0x0001U

#define KSU_SULOG_MAX_FILENAME		96U
#define KSU_SULOG_MAX_ARGV		64U
#define KSU_SULOG_SLOT_BYTES		256U

struct ksu_sulog_frame_hdr {
	sulog_u16_t type;
	sulog_u16_t flags;
	sulog_u32_t len;
	sulog_u64_t seq;
	sulog_u64_t ts_ns;
} __attribute__((packed));

struct ksu_sulog_event_hdr {
	sulog_u16_t version;
	sulog_u16_t event_type;
	sulog_s32_t retval;
	sulog_u32_t pid;
	sulog_u32_t tgid;
	sulog_u32_t ppid;
	sulog_u32_t uid;
	sulog_u32_t euid;
	char comm[KSU_SULOG_COMM_LEN];
	sulog_u32_t filename_len;
	sulog_u32_t argv_len;
} __attribute__((packed));

struct ksu_sulog_dropped_body {
	sulog_u64_t dropped;
	sulog_u64_t first_seq;
	sulog_u64_t last_seq;
} __attribute__((packed));

#ifdef __KERNEL__
static_assert(sizeof(struct ksu_sulog_frame_hdr) == 24,
	      "ksu_sulog_frame_hdr 大小必须为 24 字节");
static_assert(sizeof(struct ksu_sulog_event_hdr) == 52,
	      "ksu_sulog_event_hdr 大小必须为 52 字节");
static_assert(sizeof(struct ksu_sulog_dropped_body) == 24,
	      "ksu_sulog_dropped_body 大小必须为 24 字节");
#else
_Static_assert(sizeof(struct ksu_sulog_frame_hdr) == 24,
	       "ksu_sulog_frame_hdr size must be 24 bytes");
_Static_assert(sizeof(struct ksu_sulog_event_hdr) == 52,
	       "ksu_sulog_event_hdr size must be 52 bytes");
_Static_assert(sizeof(struct ksu_sulog_dropped_body) == 24,
	       "ksu_sulog_dropped_body size must be 24 bytes");
#endif

static inline size_t ksu_sulog_clamped_str(const char *s, size_t max_len)
{
	size_t n = 0U;

	if (!s)
		return 0U;
	while (n < max_len && s[n] != '\0')
		n++;
	return n;
}

static inline int ksu_sulog_encode_event(
	sulog_u16_t event_type, sulog_s32_t retval,
	sulog_u32_t pid, sulog_u32_t tgid, sulog_u32_t ppid,
	sulog_u32_t uid, sulog_u32_t euid, const char *comm,
	const char *filename, const char *argv_text,
	sulog_u64_t seq, sulog_u64_t ts_ns,
	void *dst, size_t dst_cap, size_t *out_len)
{
	struct ksu_sulog_frame_hdr fhdr;
	struct ksu_sulog_event_hdr ehdr;
	sulog_u8_t *buf = (sulog_u8_t *)dst;
	size_t fn_len;
	size_t av_len;
	size_t payload_len;
	size_t total_len;
	size_t comm_len;

	if (!dst || !out_len)
		return -EINVAL;
	if (event_type < KSU_SULOG_EVENT_ROOT_EXECVE ||
	    event_type > KSU_SULOG_EVENT_IOCTL_GRANT)
		return -EINVAL;

	fn_len = ksu_sulog_clamped_str(filename, KSU_SULOG_MAX_FILENAME);
	av_len = ksu_sulog_clamped_str(argv_text, KSU_SULOG_MAX_ARGV);
	payload_len = sizeof(ehdr) + fn_len + av_len;
	total_len = sizeof(fhdr) + payload_len;
	if (total_len > dst_cap)
		return -ENOSPC;

	memset(&fhdr, 0, sizeof(fhdr));
	fhdr.type = event_type;
	fhdr.flags = 0U;
	fhdr.len = (sulog_u32_t)payload_len;
	fhdr.seq = seq;
	fhdr.ts_ns = ts_ns;

	memset(&ehdr, 0, sizeof(ehdr));
	ehdr.version = KSU_SULOG_EVENT_VERSION;
	ehdr.event_type = event_type;
	ehdr.retval = retval;
	ehdr.pid = pid;
	ehdr.tgid = tgid;
	ehdr.ppid = ppid;
	ehdr.uid = uid;
	ehdr.euid = euid;
	comm_len = ksu_sulog_clamped_str(comm, KSU_SULOG_COMM_LEN - 1U);
	if (comm_len > 0U)
		memcpy(ehdr.comm, comm, comm_len);
	ehdr.filename_len = (sulog_u32_t)fn_len;
	ehdr.argv_len = (sulog_u32_t)av_len;

	memcpy(buf, &fhdr, sizeof(fhdr));
	memcpy(buf + sizeof(fhdr), &ehdr, sizeof(ehdr));
	if (fn_len > 0U)
		memcpy(buf + sizeof(fhdr) + sizeof(ehdr), filename, fn_len);
	if (av_len > 0U)
		memcpy(buf + sizeof(fhdr) + sizeof(ehdr) + fn_len,
		       argv_text, av_len);

	*out_len = total_len;
	return 0;
}

static inline int ksu_sulog_encode_dropped(
	sulog_u64_t dropped, sulog_u64_t first_seq, sulog_u64_t last_seq,
	sulog_u64_t seq, sulog_u64_t ts_ns,
	void *dst, size_t dst_cap, size_t *out_len)
{
	struct ksu_sulog_frame_hdr fhdr;
	struct ksu_sulog_dropped_body body;
	sulog_u8_t *buf = (sulog_u8_t *)dst;
	size_t total_len = sizeof(fhdr) + sizeof(body);

	if (!dst || !out_len)
		return -EINVAL;
	if (total_len > dst_cap)
		return -ENOSPC;

	fhdr.type = KSU_SULOG_FRAME_DROPPED_TYPE;
	fhdr.flags = KSU_SULOG_FRAME_DROPPED_FLAG;
	fhdr.len = (sulog_u32_t)sizeof(body);
	fhdr.seq = seq;
	fhdr.ts_ns = ts_ns;

	body.dropped = dropped;
	body.first_seq = first_seq;
	body.last_seq = last_seq;

	memcpy(buf, &fhdr, sizeof(fhdr));
	memcpy(buf + sizeof(fhdr), &body, sizeof(body));
	*out_len = total_len;
	return 0;
}

#ifdef __KERNEL__
int ksu_sulog_init(void);
void ksu_sulog_exit(void);
void ksu_sulog_set_enabled(bool enabled);
bool ksu_sulog_enabled_atomic(void);
void ksu_sulog_emit_uid(u16 event_type, s32 retval, u32 uid, u32 euid,
			const char *filename, const char *argv_text);
void ksu_sulog_emit_current(u16 event_type, s32 retval,
			    const char *filename, const char *argv_text);
int ksu_sulog_get_fd(u32 flags);
#endif

#endif /* _KSU_SULOG_H */
