// SPDX-License-Identifier: GPL-2.0
/*
 * HUAWEI PLU-AL10 KernelSU SULOG 内核环形队列与匿名 FD 实时审计流
 *
 * 设计要点：
 * 1. 固定 64 槽预分配环形缓冲区，入队全程原子无阻塞，兼容 sys_enter 原子上下文；
 * 2. 严格按完整帧输出至 ksud (`read` / `epoll`)，溢出自动生成 0xFFFF 丢包汇总帧；
 * 3. 仅使用真机导出符号（anon_inode_getfd, __init_waitqueue_head, init_wait_entry,
 *    prepare_to_wait_event, finish_wait, __wake_up, add_wait_queue, remove_wait_queue,
 *    default_wake_function, noop_llseek, ktime_get_real_ts64, _raw_spin_*）。
 */

#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/poll.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/wait.h>

#include "ksu_plu_internal.h"
#include "ksu_sulog.h"

#define KSU_SULOG_RING_SLOTS	64U

struct ksu_sulog_slot {
	u16 len;
	u8 data[KSU_SULOG_SLOT_BYTES];
};

static DEFINE_SPINLOCK(ksu_sulog_lock);
static wait_queue_head_t ksu_sulog_wq;
static struct ksu_sulog_slot *ksu_sulog_ring;
static u32 ksu_sulog_head;
static u32 ksu_sulog_tail;
static u32 ksu_sulog_count;
static u64 ksu_sulog_next_seq = 1ULL;
static u64 ksu_sulog_drop_cnt;
static u64 ksu_sulog_drop_first_seq;
static u64 ksu_sulog_drop_last_seq;
static bool ksu_sulog_exiting;
static atomic_t ksu_sulog_fast_enabled = ATOMIC_INIT(0);

static u64 ksu_sulog_now_ns(void)
{
	struct timespec64 ts;

	ktime_get_real_ts64(&ts);
	if (ts.tv_sec < 0)
		return 0ULL;
	return (u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec;
}

static u32 ksu_sulog_current_ppid(void)
{
	struct task_struct *parent;
	u32 ppid = 0U;

	rcu_read_lock();
	parent = rcu_dereference(current->real_parent);
	if (parent)
		ppid = (u32)parent->tgid;
	rcu_read_unlock();
	return ppid;
}

void ksu_sulog_set_enabled(bool enabled)
{
	atomic_set(&ksu_sulog_fast_enabled, enabled ? 1 : 0);
}

bool ksu_sulog_enabled_atomic(void)
{
	return atomic_read(&ksu_sulog_fast_enabled) != 0;
}

static void ksu_sulog_push_frame(const u8 *frame, size_t len, u64 seq)
{
	unsigned long flags;
	struct ksu_sulog_slot *slot;

	if (!frame || len == 0U || len > KSU_SULOG_SLOT_BYTES)
		return;

	spin_lock_irqsave(&ksu_sulog_lock, flags);
	if (!ksu_sulog_ring || ksu_sulog_exiting) {
		spin_unlock_irqrestore(&ksu_sulog_lock, flags);
		return;
	}

	if (ksu_sulog_count >= KSU_SULOG_RING_SLOTS) {
		const struct ksu_sulog_frame_hdr *old_hdr =
			(const struct ksu_sulog_frame_hdr *)
				ksu_sulog_ring[ksu_sulog_head].data;
		u64 old_seq = old_hdr->seq;

		if (ksu_sulog_drop_cnt == 0ULL)
			ksu_sulog_drop_first_seq = old_seq;
		ksu_sulog_drop_last_seq = old_seq;
		ksu_sulog_drop_cnt++;

		ksu_sulog_head = (ksu_sulog_head + 1U) % KSU_SULOG_RING_SLOTS;
		ksu_sulog_count--;
	}

	slot = &ksu_sulog_ring[ksu_sulog_tail];
	slot->len = (u16)len;
	memcpy(slot->data, frame, len);
	ksu_sulog_tail = (ksu_sulog_tail + 1U) % KSU_SULOG_RING_SLOTS;
	ksu_sulog_count++;
	(void)seq;
	spin_unlock_irqrestore(&ksu_sulog_lock, flags);

	wake_up_interruptible(&ksu_sulog_wq);
}

void ksu_sulog_emit_uid(u16 event_type, s32 retval, u32 uid, u32 euid,
			const char *filename, const char *argv_text)
{
	u8 frame[KSU_SULOG_SLOT_BYTES];
	size_t flen = 0U;
	u64 seq;
	u64 ts_ns;
	unsigned long flags;
	u32 pid;
	u32 tgid;
	u32 ppid;

	if (!ksu_sulog_enabled_atomic() || !current)
		return;

	pid = (u32)current->pid;
	tgid = (u32)current->tgid;
	ppid = ksu_sulog_current_ppid();
	ts_ns = ksu_sulog_now_ns();

	spin_lock_irqsave(&ksu_sulog_lock, flags);
	if (!ksu_sulog_ring || ksu_sulog_exiting) {
		spin_unlock_irqrestore(&ksu_sulog_lock, flags);
		return;
	}
	seq = ksu_sulog_next_seq++;
	spin_unlock_irqrestore(&ksu_sulog_lock, flags);

	if (ksu_sulog_encode_event(event_type, retval, pid, tgid, ppid,
				   uid, euid, current->comm,
				   filename, argv_text, seq, ts_ns,
				   frame, sizeof(frame), &flen) == 0) {
		ksu_sulog_push_frame(frame, flen, seq);
	}
}

void ksu_sulog_emit_current(u16 event_type, s32 retval,
			    const char *filename, const char *argv_text)
{
	u32 uid;
	u32 euid;

	if (!ksu_sulog_enabled_atomic() || !current)
		return;

	uid = from_kuid(&init_user_ns, current_uid());
	euid = from_kuid(&init_user_ns, current_euid());
	ksu_sulog_emit_uid(event_type, retval, uid, euid, filename, argv_text);
}

static bool ksu_sulog_has_data_locked(void)
{
	return ksu_sulog_count > 0U || ksu_sulog_drop_cnt > 0ULL;
}

static bool ksu_sulog_can_read(void)
{
	unsigned long flags;
	bool ready;

	spin_lock_irqsave(&ksu_sulog_lock, flags);
	ready = ksu_sulog_has_data_locked() || ksu_sulog_exiting;
	spin_unlock_irqrestore(&ksu_sulog_lock, flags);
	return ready;
}

static ssize_t ksu_sulog_read(struct file *filp, char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	u8 local_frame[KSU_SULOG_SLOT_BYTES];
	size_t copied = 0U;
	int ret = 0;

	(void)ppos;
	if (!ubuf)
		return -EINVAL;
	if (count == 0U)
		return 0;

	for (;;) {
		unsigned long flags;
		size_t frame_len = 0U;
		bool got_drop = false;

		spin_lock_irqsave(&ksu_sulog_lock, flags);
		if (!ksu_sulog_ring || ksu_sulog_exiting) {
			spin_unlock_irqrestore(&ksu_sulog_lock, flags);
			return copied > 0U ? (ssize_t)copied : 0;
		}

		if (ksu_sulog_drop_cnt > 0ULL) {
			u64 d_cnt = ksu_sulog_drop_cnt;
			u64 d_first = ksu_sulog_drop_first_seq;
			u64 d_last = ksu_sulog_drop_last_seq;
			u64 seq = ksu_sulog_next_seq++;

			if (sizeof(struct ksu_sulog_frame_hdr) +
			    sizeof(struct ksu_sulog_dropped_body) >
			    count - copied) {
				spin_unlock_irqrestore(&ksu_sulog_lock, flags);
				return copied > 0U ? (ssize_t)copied : -EINVAL;
			}
			ksu_sulog_drop_cnt = 0ULL;
			ksu_sulog_drop_first_seq = 0ULL;
			ksu_sulog_drop_last_seq = 0ULL;
			spin_unlock_irqrestore(&ksu_sulog_lock, flags);

			if (ksu_sulog_encode_dropped(d_cnt, d_first, d_last,
						     seq, ksu_sulog_now_ns(),
						     local_frame,
						     sizeof(local_frame),
						     &frame_len) == 0) {
				got_drop = true;
			}
		} else if (ksu_sulog_count > 0U) {
			struct ksu_sulog_slot *slot =
				&ksu_sulog_ring[ksu_sulog_head];

			frame_len = slot->len;
			if (frame_len > count - copied) {
				spin_unlock_irqrestore(&ksu_sulog_lock, flags);
				return copied > 0U ? (ssize_t)copied : -EINVAL;
			}
			memcpy(local_frame, slot->data, frame_len);
			ksu_sulog_head =
				(ksu_sulog_head + 1U) % KSU_SULOG_RING_SLOTS;
			ksu_sulog_count--;
			spin_unlock_irqrestore(&ksu_sulog_lock, flags);
		} else {
			spin_unlock_irqrestore(&ksu_sulog_lock, flags);
			if (copied > 0U)
				return (ssize_t)copied;
			if (filp->f_flags & O_NONBLOCK)
				return -EAGAIN;

			ret = wait_event_interruptible(ksu_sulog_wq,
						       ksu_sulog_can_read());
			if (ret != 0)
				return ret;
			continue;
		}

		if (frame_len > 0U) {
			if (copy_to_user(ubuf + copied, local_frame,
					 frame_len)) {
				return copied > 0U ? (ssize_t)copied : -EFAULT;
			}
			copied += frame_len;
			if (got_drop && copied == count)
				return (ssize_t)copied;
		}
	}
}

static __poll_t ksu_sulog_poll(struct file *filp, poll_table *wait)
{
	__poll_t mask = 0;
	unsigned long flags;

	poll_wait(filp, &ksu_sulog_wq, wait);

	spin_lock_irqsave(&ksu_sulog_lock, flags);
	if (ksu_sulog_exiting)
		mask |= EPOLLHUP;
	else if (ksu_sulog_has_data_locked())
		mask |= EPOLLIN | EPOLLRDNORM;
	spin_unlock_irqrestore(&ksu_sulog_lock, flags);

	return mask;
}

static int ksu_sulog_release(struct inode *inode, struct file *filp)
{
	(void)inode;
	(void)filp;
	return 0;
}

static const struct file_operations ksu_sulog_fops = {
	.owner		= THIS_MODULE,
	.llseek		= noop_llseek,
	.read		= ksu_sulog_read,
	.poll		= ksu_sulog_poll,
	.release	= ksu_sulog_release,
};

int ksu_sulog_get_fd(u32 flags)
{
	if (flags != 0U)
		return -EINVAL;

	return anon_inode_getfd("[ksu_sulog]", &ksu_sulog_fops, NULL,
				O_RDONLY | O_CLOEXEC);
}

int ksu_sulog_init(void)
{
	struct ksu_sulog_slot *buf;

	init_waitqueue_head(&ksu_sulog_wq);
	buf = kzalloc(sizeof(*buf) * KSU_SULOG_RING_SLOTS, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	spin_lock_irq(&ksu_sulog_lock);
	ksu_sulog_ring = buf;
	ksu_sulog_head = 0U;
	ksu_sulog_tail = 0U;
	ksu_sulog_count = 0U;
	ksu_sulog_next_seq = 1ULL;
	ksu_sulog_drop_cnt = 0ULL;
	ksu_sulog_drop_first_seq = 0ULL;
	ksu_sulog_drop_last_seq = 0ULL;
	ksu_sulog_exiting = false;
	spin_unlock_irq(&ksu_sulog_lock);
	return 0;
}

void ksu_sulog_exit(void)
{
	struct ksu_sulog_slot *old = NULL;
	unsigned long flags;

	spin_lock_irqsave(&ksu_sulog_lock, flags);
	ksu_sulog_exiting = true;
	old = ksu_sulog_ring;
	ksu_sulog_ring = NULL;
	ksu_sulog_count = 0U;
	spin_unlock_irqrestore(&ksu_sulog_lock, flags);

	wake_up_interruptible(&ksu_sulog_wq);
	kfree(old);
}
