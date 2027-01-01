/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HUAWEI PLU-AL10 kernelsu.ko 模块内部共享声明
 */

#ifndef _KSU_PLU_INTERNAL_H
#define _KSU_PLU_INTERNAL_H

#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/mutex.h>
#include <linux/types.h>

#include "ksu_plu_uapi.h"

/* 内部白名单与持久化存储扩容至 256 项，/dev/ksu_plu 私有 ioctl 仍沿用 KSU_PLU_MAX_ALLOW_UIDS(64) */
#define KSU_PLU_STORE_MAX_UIDS	256U

extern struct mutex ksu_allow_lock;
extern u32 ksu_allow_uids[KSU_PLU_STORE_MAX_UIDS];
extern u32 ksu_allow_count;

bool ksu_uid_allowed_locked(u32 uid);
bool ksu_uid_allowed_atomic(u32 uid);
int ksu_add_uid_locked(u32 uid);
int ksu_del_uid_locked(u32 uid);
void ksu_replace_allowlist_from_store(const u32 *uids, u32 count);
void ksu_sync_fast_allowlist_locked(void);
bool ksu_task_is_adb_shell(struct task_struct *tsk);
int ksu_grant_current_root(void);
int ksu_grant_current_root_ctx(const char *ctx_override);

int ksu_uapi_v6_get_driver_fd(u32 flags);
int ksu_uapi_v6_prepare_driver_fd(u32 flags, struct file **out_file);
const struct file_operations *ksu_uapi_v6_get_driver_fops(void);

void ksu_v6_set_manager_appid(u32 uid);
bool ksu_v6_try_bind_manager_appid(u32 uid);
bool ksu_v6_try_bind_manager_appid_ex(u32 uid, bool is_finasu);
bool ksu_v6_is_manager_uid_atomic(u32 uid);
void ksu_v6_notify_uid_policy_changed(void);
u32 ksu_v6_get_manager_appid(void);
u32 ksu_v6_get_manager_appid_atomic(void);
bool ksu_v6_is_privileged_uid(u32 uid);
bool ksu_v6_caller_is_admin(void);
bool ksu_v6_su_compat_enabled_atomic(void);
bool ksu_v6_shell_su_adb_only_atomic(void);
bool ksu_v6_escape_disabled_atomic(void);

struct ksu_root_profile;
bool ksu_v6_lookup_root_profile_by_uid(u32 uid, struct ksu_root_profile *out);

int ksu_v6_handle_get_app_profile_user(void __user *uarg);
int ksu_v6_handle_set_app_profile_user(void __user *uarg);

bool ksu_v6_get_su_enabled(void);
void ksu_v6_set_su_enabled(bool enabled);
bool ksu_v6_uid_should_umount(u32 uid);
u32 ksu_v6_copy_allow_uids(u32 *buf, u32 max_cnt);
u32 ksu_v6_copy_deny_uids(u32 *buf, u32 max_cnt);
u32 ksu_v6_export_profiles_locked(void *dst, u32 max_cnt);
void ksu_v6_import_profiles(const void *src, u32 count);

int ksu_allowlist_store_init(void);
int ksu_allowlist_store_load(void);
void ksu_allowlist_store_schedule_save(void);
void ksu_allowlist_store_exit(void);

int ksu_prctl_hook_init(void);
void ksu_prctl_hook_exit(void);

int ksu_selinux_convergence_init(void);
void ksu_selinux_convergence_exit(void);
void ksu_selinux_apply_cred(struct cred *new_cred, u32 caller_uid);
int ksu_selinux_apply_cred_ctx(struct cred *new_cred, u32 caller_uid,
			       const char *ctx_override);
int ksu_selinux_apply_cred_with_fallback(struct cred *new_cred, u32 caller_uid,
					 const char *ctx_override,
					 const char *profile_domain);
void ksu_selinux_fill_audit_info(struct ksu_plu_audit_info *out);

#endif /* _KSU_PLU_INTERNAL_H */
