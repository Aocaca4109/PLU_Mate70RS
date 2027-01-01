// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/cred.h>
static_assert(offsetof(struct task_struct, tasks) == 0x868, "tasks");
static_assert(offsetof(struct task_struct, pid) == 0x978, "pid");
static_assert(offsetof(struct task_struct, real_cred) == 0xb50, "real_cred");
static_assert(offsetof(struct task_struct, cred) == 0xb58, "cred");
static_assert(offsetof(struct task_struct, comm) == 0xb68, "comm");
static_assert(offsetof(struct task_struct, pi_lock) == 0xc48, "pi_lock");
static_assert(offsetof(struct task_struct, pi_blocked_on) == 0xc88, "pi_blocked_on");
static int __init plu_probe_init(void){ pr_info("plu_probe: loaded ok comm=%s pid=%d\n", current->comm, task_pid_nr(current)); return 0; }
static void __exit plu_probe_exit(void){ pr_info("plu_probe: unloaded\n"); }
module_init(plu_probe_init); module_exit(plu_probe_exit);
MODULE_LICENSE("GPL"); MODULE_DESCRIPTION("PLU module load probe");
