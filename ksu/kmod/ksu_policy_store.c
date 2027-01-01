// SPDX-License-Identifier: GPL-2.0
/*
 * PLU-AL10 kernelsu.ko — 内核托管的 permissive 策略副本（ksu_policy_store）
 *
 * 背景（2026-12-07 真机实证）：
 *   过去这份 0x278 字节的 struct selinux_policy 副本由载荷 plu-root 放在
 *   “停放子进程”持有的 order-3 临时缓冲页里（页内 +0x1180）。该物理页生命周期
 *   不受内核对象管理：一旦被回收或以 __GFP_ZERO 复用，整页归零 →
 *   policy->sidtab == NULL → 任何 SELinux 查询解引用 0x20 立即多核 panic。
 *
 * 策略持久托管加固设计：
 *   1. 副本、快照与 permissive_map 位图均由内核模块自身 kzalloc 管理；
 *   2. 默认将 permissive_map 收敛为仅对 permissive_domains 指定最小 4 域
 *      （默认 u:r:init:s0,u:r:toolbox:s0,u:r:zygote:s0,u:r:system_server:s0）
 *      置位，其余普通应用（untrusted_app 等）严格锁定在原厂 Enforcing 判定；
 *      保留 permissive_mode=1 作为全 1 兜底开关，经 --policy-rebind 0x0 即可 RCU 热切换；
 *   3. 自管 selinux_state.avc (+0x60) 恢复至内核原生 selinux_avc，不再依赖载荷
 *      @plu-rw 通道执行 priv avcback；
 *   4. 任何重装或自愈切换均新建副本与位图节点、校验逐字节一致性，再持 policy_mutex
 *      以 smp_store_release 原子发布并 synchronize_rcu() 后释放旧对象；
 *   5. 卸载时故意保留活跃数据不写回潜在失效的旧指针。
 */

#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ksu_plu_internal.h"
#include "ksu_policy_bitmap.h"
#include "ksu_policy_store.h"

/* selinux_state 内的字段偏移（真机反汇编实测，2026-12） */
#define KSPS_STATE_AVC_OFF	0x60UL
#define KSPS_STATE_POLICY_OFF	0x68UL
#define KSPS_STATE_MUTEX_OFF	0x70UL

/* struct selinux_policy 内真机校验偏移（2026-12-07 实测不变量） */
#define KSPS_SIZE		0x278UL
#define KSPS_OFF_SIDTAB		0x00UL
#define KSPS_OFF_HDR_U32S	0x08UL	/* policydb 首部两个 u32 (1..0x10000) */
#define KSPS_OFF_SYMTAB_0	0x18UL	/* symtab[0] 表头内核指针 */
#define KSPS_OFF_SYMTAB_1	0x60UL	/* symtab[1] 表头内核指针 */
#define KSPS_OFF_PERM_MAP	0x238UL	/* policydb.permissive_map (struct ebitmap) */
#define KSPS_OFF_LATEST_GRANT	0x270UL	/* latest_granting (1..1024) */

static_assert(KSPS_OFF_HDR_U32S + sizeof(u32) * 2U <= KSPS_SIZE,
	      "policydb 首部字段偏移越界");
static_assert(KSPS_OFF_SYMTAB_1 + sizeof(unsigned long) <= KSPS_SIZE,
	      "symtab 偏移越界");
static_assert(KSPS_OFF_LATEST_GRANT + sizeof(u32) <= KSPS_SIZE,
	      "latest_granting 偏移越界");
static_assert(KSPS_OFF_PERM_MAP + sizeof(struct ksps_ebitmap) <= KSPS_SIZE,
	      "permissive_map 超出 selinux_policy 结构");

static DEFINE_MUTEX(ksps_store_lock);

static void **ksps_avc_slot;		/* &selinux_state.avc */
static void *ksps_real_avc;		/* &selinux_avc */
static void **ksps_policy_slot;		/* &selinux_state.policy */
static struct mutex *ksps_policy_mtx;	/* &selinux_state.policy_mutex */
static void *ksps_clone;		/* 当前发布出去的放宽副本（模块内存） */
static void *ksps_restored;		/* 回滚时模块自建的 Enforcing 持久页 */
static void *ksps_real;			/* 经验证未放宽的原厂策略指针 */
static void *ksps_snapshot;		/* 纯原厂基准快照（模块内存，空 permissive_map） */
static struct ksps_ebitmap_node *ksps_nodes;

static char ksps_state[24] = "off";
static unsigned long ksps_addr;
static unsigned long ksps_clone_addr;
static u32 ksps_refresh_cnt;
static u32 ksps_reinstall_cnt;
static u32 ksps_anomaly_cnt;
static u32 ksps_sidtab_ok;
static u32 ksps_avc_ok;
static u32 ksps_avc_restore_cnt;
static unsigned int ksps_perm_mode;	/* 0 = 最小域精准位图, 1 = 全 1 兜底 */
static char ksps_perm_domains[256] =
	"u:r:init:s0,u:r:toolbox:s0,u:r:zygote:s0,u:r:system_server:s0";
static char ksps_perm_types[128] = "none";
static u32 ksps_perm_all_active;
static u32 ksps_perm_cnt_active;

module_param_string(policy_store, ksps_state, sizeof(ksps_state), 0400);
MODULE_PARM_DESC(policy_store, "off/active/restored/nostate/noanon/nomem: 策略副本托管状态");
module_param(ksps_addr, ulong, 0400);
MODULE_PARM_DESC(ksps_addr, "policy 指针字段的内核地址（0 = 未托管）");
module_param(ksps_clone_addr, ulong, 0400);
MODULE_PARM_DESC(ksps_clone_addr, "当前活跃策略副本的内核地址（0 = 未就绪）");
module_param(ksps_refresh_cnt, uint, 0400);
MODULE_PARM_DESC(ksps_refresh_cnt, "refresh 次数");
module_param(ksps_reinstall_cnt, uint, 0400);
MODULE_PARM_DESC(ksps_reinstall_cnt, "策略被内核替换或重锚定次数");
module_param(ksps_anomaly_cnt, uint, 0400);
MODULE_PARM_DESC(ksps_anomaly_cnt, "自检发现字段异常的累计次数");
module_param(ksps_sidtab_ok, uint, 0400);
MODULE_PARM_DESC(ksps_sidtab_ok, "1 = 副本与快照逐字一致且 sidtab 位于规范内核区间");
module_param(ksps_avc_ok, uint, 0400);
MODULE_PARM_DESC(ksps_avc_ok, "1 = selinux_state.avc 指向内核原生 selinux_avc");
module_param(ksps_avc_restore_cnt, uint, 0400);
MODULE_PARM_DESC(ksps_avc_restore_cnt, "模块自管恢复真实 AVC 次数");
module_param_named(permissive_mode, ksps_perm_mode, uint, 0600);
MODULE_PARM_DESC(permissive_mode, "0=仅放宽permissive_domains指定域, 1=全6144位放宽兜底");
module_param_string(permissive_domains, ksps_perm_domains, sizeof(ksps_perm_domains), 0600);
MODULE_PARM_DESC(permissive_domains, "逗号分隔的放宽域列表（默认最小 4 域: init,toolbox,zygote,system_server）");
module_param_string(ksps_perm_types, ksps_perm_types, sizeof(ksps_perm_types), 0400);
MODULE_PARM_DESC(ksps_perm_types, "当前放宽位图生效的 SELinux type 编号集合");

static __always_inline struct ksps_ebitmap *ksps_perm_map(void *policy)
{
	return (struct ksps_ebitmap *)((u8 *)policy + KSPS_OFF_PERM_MAP);
}

static void ksps_clear_perm_map(void *policy)
{
	struct ksps_ebitmap *pm = ksps_perm_map(policy);

	pm->node = NULL;
	pm->highbit = 0U;
#ifdef CONFIG_HKIP_SELINUX_PROT
	pm->protectable = false;
#endif
}

static void ksps_apply_perm_map_nodes(void *policy,
				      struct ksps_ebitmap_node *nodes,
				      u32 highbit)
{
	struct ksps_ebitmap *pm = ksps_perm_map(policy);

	pm->node = nodes;
	pm->highbit = highbit;
#ifdef CONFIG_HKIP_SELINUX_PROT
	/* 对齐原厂 policydb_init 中 ebitmap_init(&p->permissive_map, false) */
	pm->protectable = false;
#endif
}

/* 更新并按需恢复 selinux_state.avc -> &selinux_avc，调用方须持有 ksps_store_lock */
static void ksps_ensure_real_avc_locked(bool restore_if_mismatch)
{
	void *cur_avc;

	if (!ksps_avc_slot || !ksps_real_avc) {
		ksps_avc_ok = 0U;
		return;
	}

	cur_avc = smp_load_acquire(ksps_avc_slot);
	if (cur_avc != ksps_real_avc) {
		if (restore_if_mismatch) {
			smp_store_release(ksps_avc_slot, ksps_real_avc);
			ksps_avc_restore_cnt++;
			ksps_avc_ok = 1U;
			pr_info("kernelsu: policy_store: 已自管恢复真实 AVC (%px -> %px, cnt=%u)\n",
				cur_avc, ksps_real_avc, ksps_avc_restore_cnt);
		} else {
			ksps_avc_ok = 0U;
		}
	} else {
		ksps_avc_ok = 1U;
	}
}

/*
 * 校验策略头与关键表结构是否合理：
 *   +0x00 sidtab、+0x18/+0x60 symtab 必须为规范内核指针；
 *   +0x08 两个首部 u32 位于 1..0x10000；+0x270 latest_granting 位于 1..1024；
 *   +0x238 permissive_map 须为空或合法位图头（require_empty_perm=true 时须严格为空）。
 */
static bool ksps_offset_looks_sane(const void *policy, bool require_empty_perm)
{
	const struct ksps_ebitmap *m;
	const u32 *hdr_u32;
	unsigned long sid;
	unsigned long sym0;
	unsigned long sym1;
	u32 latest_grant;

	if (!ksps_ptr_is_valid(policy))
		return false;

	sid = *(const unsigned long *)((const u8 *)policy + KSPS_OFF_SIDTAB);
	if (!ksps_ptr_is_valid((const void *)sid))
		return false;

	hdr_u32 = (const u32 *)((const u8 *)policy + KSPS_OFF_HDR_U32S);
	if (hdr_u32[0] < 1U || hdr_u32[0] > 0x10000U ||
	    hdr_u32[1] < 1U || hdr_u32[1] > 0x10000U)
		return false;

	sym0 = *(const unsigned long *)((const u8 *)policy + KSPS_OFF_SYMTAB_0);
	sym1 = *(const unsigned long *)((const u8 *)policy + KSPS_OFF_SYMTAB_1);
	if (!ksps_ptr_is_valid((const void *)sym0) ||
	    !ksps_ptr_is_valid((const void *)sym1))
		return false;

	latest_grant = *(const u32 *)((const u8 *)policy + KSPS_OFF_LATEST_GRANT);
	if (latest_grant < 1U || latest_grant > 1024U)
		return false;

	m = (const struct ksps_ebitmap *)((const u8 *)policy + KSPS_OFF_PERM_MAP);
	if (m->node == NULL)
		return m->highbit == 0U;
	if (require_empty_perm)
		return false;
	if (ksps_ptr_is_valid(m->node) && m->highbit < (1U << 20))
		return true;
	return false;
}

/* 校验目标副本除 permissive_map(+0x238..+0x247) 外与参考快照逐字节一致 */
static bool ksps_clone_matches_snapshot(const void *clone, const void *snap)
{
	unsigned long sid;
	size_t tail_off = KSPS_OFF_PERM_MAP + sizeof(struct ksps_ebitmap);

	if (!clone || !snap)
		return false;

	sid = *(const unsigned long *)((const u8 *)clone + KSPS_OFF_SIDTAB);
	if (!ksps_ptr_is_valid((const void *)sid))
		return false;

	if (memcmp(clone, snap, KSPS_OFF_PERM_MAP) != 0)
		return false;

	if (tail_off < KSPS_SIZE &&
	    memcmp((const u8 *)clone + tail_off,
		   (const u8 *)snap + tail_off,
		   KSPS_SIZE - tail_off) != 0)
		return false;

	return true;
}

/* 锁外预先将配置域列表转为 SECID 数组，避免持 policy_mutex 时调用 LSM API */
static u32 ksps_resolve_configured_sids(unsigned int *out_mode,
					char *out_csv,
					size_t csv_sz,
					u32 *out_sids,
					u32 max_sids)
{
	char domains[KSPS_MAX_PERM_DOMAINS][KSPS_PERM_DOMAIN_LEN];
	u32 dom_cnt;
	u32 sid_cnt = 0U;
	size_t i;

	*out_mode = READ_ONCE(ksps_perm_mode);
	for (i = 0U; i < csv_sz - 1U; i++) {
		char ch = READ_ONCE(ksps_perm_domains[i]);

		out_csv[i] = ch;
		if (ch == '\0')
			break;
	}
	out_csv[csv_sz - 1U] = '\0';

	if (*out_mode != 0U)
		return 0U;

	dom_cnt = ksps_parse_domain_list(out_csv, domains, KSPS_MAX_PERM_DOMAINS);
	for (i = 0U; i < dom_cnt && sid_cnt < max_sids; i++) {
		u32 sid = 0U;
		size_t dlen = strlen(domains[i]);
		int rc;

		rc = security_secctx_to_secid(domains[i], (u32)dlen, &sid);
		if (rc == 0 && sid != 0U)
			out_sids[sid_cnt++] = sid;
		else
			pr_warn("kernelsu: policy_store: 域 '%s' 解析 SECID 失败 (rc=%d)\n",
				domains[i], rc);
	}
	return sid_cnt;
}

static void ksps_format_types_str(char *buf, size_t buf_sz,
				  const u32 *types, u32 cnt)
{
	size_t pos = 0U;
	u32 i;

	if (!buf || buf_sz == 0U)
		return;
	if (!types || cnt == 0U) {
		strscpy(buf, "none", buf_sz);
		return;
	}

	buf[0] = '\0';
	for (i = 0U; i < cnt && pos + 1U < buf_sz; i++) {
		int n = scnprintf(buf + pos, buf_sz - pos,
				  (i == 0U) ? "%u" : ",%u", types[i]);
		if (n <= 0)
			break;
		pos += (size_t)n;
	}
}

/*
 * 基于 source 新分配一份完全独立的 0x278 策略副本与 16 节点 permissive_map，
 * 更新快照并以 RCU 安全方式发布。调用方必须持有 ksps_store_lock。
 */
static int ksps_publish_from_source_locked(void *source, bool update_real)
{
	unsigned int req_mode = 0U;
	char csv_snap[sizeof(ksps_perm_domains)];
	u32 sids[KSPS_MAX_PERM_DOMAINS];
	u32 sid_cnt;
	u32 types[KSPS_MAX_PERM_DOMAINS];
	u32 type_cnt = 0U;
	u32 highbit = KSPS_BITS;
	bool fallback_to_all = false;
	u32 effective_all = 0U;
	char types_buf[sizeof(ksps_perm_types)];
	void *new_clone;
	void *new_snap;
	struct ksps_ebitmap_node *new_nodes;
	struct ksps_ebitmap_node *old_nodes;
	void *old_clone;
	void *old_restored;
	void *cur;
	const void *sidtab;
	u32 i;

	if (!ksps_policy_slot || !ksps_policy_mtx)
		return -ENODEV;

	sid_cnt = ksps_resolve_configured_sids(&req_mode, csv_snap,
					       sizeof(csv_snap), sids,
					       KSPS_MAX_PERM_DOMAINS);

	new_clone = kzalloc(KSPS_SIZE, GFP_KERNEL);
	new_snap = kzalloc(KSPS_SIZE, GFP_KERNEL);
	new_nodes = kzalloc(sizeof(*new_nodes) * KSPS_NODES, GFP_KERNEL);
	if (!new_clone || !new_snap || !new_nodes) {
		kfree(new_clone);
		kfree(new_snap);
		kfree(new_nodes);
		return -ENOMEM;
	}

	mutex_lock(ksps_policy_mtx);
	if (!source)
		source = smp_load_acquire(ksps_policy_slot);

	if (!ksps_offset_looks_sane(source, false)) {
		mutex_unlock(ksps_policy_mtx);
		kfree(new_clone);
		kfree(new_snap);
		kfree(new_nodes);
		pr_warn("kernelsu: policy_store: source=%px 校验失败，拒绝发布\n",
			source);
		return -EINVAL;
	}

	/* 从策略 sidtab 离线遍历查询目标 SECID 对应的 type 编号（零未导出函数调用） */
	sidtab = *(void *const *)((const u8 *)source + KSPS_OFF_SIDTAB);
	if (req_mode == 0U && sid_cnt > 0U) {
		for (i = 0U; i < sid_cnt; i++) {
			u32 t = 0U;
			u32 j;
			bool dup = false;

			if (ksps_sidtab_lookup_type(sidtab, sids[i], &t) != 0)
				continue;
			for (j = 0U; j < type_cnt; j++) {
				if (types[j] == t) {
					dup = true;
					break;
				}
			}
			if (!dup && type_cnt < KSPS_MAX_PERM_DOMAINS)
				types[type_cnt++] = t;
		}
	}

	if (req_mode == 0U && type_cnt > 0U) {
		ksps_fill_ebitmap_for_types(new_nodes, KSPS_NODES, types,
					    type_cnt, &highbit);
		effective_all = 0U;
		ksps_format_types_str(types_buf, sizeof(types_buf),
				      types, type_cnt);
	} else {
		ksps_fill_ebitmap_all(new_nodes, KSPS_NODES, &highbit);
		effective_all = 1U;
		strscpy(types_buf, "all(6144)", sizeof(types_buf));
		if (req_mode == 0U)
			fallback_to_all = true;
	}

	/* 快照固定保留纯原厂 Enforcing 状态（permissive_map 清零），副本挂载新位图 */
	memcpy(new_snap, source, KSPS_SIZE);
	ksps_clear_perm_map(new_snap);
	memcpy(new_clone, new_snap, KSPS_SIZE);
	ksps_apply_perm_map_nodes(new_clone, new_nodes, highbit);

	if (!ksps_clone_matches_snapshot(new_clone, new_snap)) {
		mutex_unlock(ksps_policy_mtx);
		kfree(new_clone);
		kfree(new_snap);
		kfree(new_nodes);
		return -EFAULT;
	}

	cur = smp_load_acquire(ksps_policy_slot);
	if (update_real && source != ksps_snapshot && source != ksps_clone &&
	    source != ksps_restored && ksps_offset_looks_sane(source, true)) {
		ksps_real = source;
	} else if (!ksps_real && cur != ksps_clone && cur != ksps_snapshot &&
		   cur != ksps_restored && ksps_offset_looks_sane(cur, true)) {
		ksps_real = cur;
	}

	old_clone = ksps_clone;
	old_nodes = ksps_nodes;
	old_restored = ksps_restored;
	ksps_restored = NULL;

	if (!ksps_snapshot) {
		ksps_snapshot = new_snap;
	} else {
		memcpy(ksps_snapshot, new_snap, KSPS_SIZE);
		kfree(new_snap);
	}

	ksps_nodes = new_nodes;
	ksps_clone = new_clone;
	ksps_clone_addr = (unsigned long)new_clone;
	ksps_perm_all_active = effective_all;
	ksps_perm_cnt_active = (effective_all == 0U) ? type_cnt : 0U;
	strscpy(ksps_perm_types, types_buf, sizeof(ksps_perm_types));

	smp_store_release(ksps_policy_slot, new_clone);
	ksps_ensure_real_avc_locked(true);
	ksps_reinstall_cnt++;
	ksps_sidtab_ok = 1U;
	strscpy(ksps_state, "active", sizeof(ksps_state));
	mutex_unlock(ksps_policy_mtx);

	if (fallback_to_all)
		pr_warn("kernelsu: policy_store: domains='%s' 未解析出有效 type，安全降级为全 6144 位兜底\n",
			csv_snap);

	synchronize_rcu();
	if (old_clone && old_clone != new_clone)
		kfree(old_clone);
	if (old_nodes && old_nodes != new_nodes)
		kfree(old_nodes);
	if (old_restored && old_restored != new_clone)
		kfree(old_restored);

	pr_info("kernelsu: policy_store: 发布副本 clone=%px real=%px mode=%s types=[%s] avc_ok=%u (reinstall=%u)\n",
		ksps_clone, ksps_real, effective_all ? "all" : "minimal",
		ksps_perm_types, ksps_avc_ok, ksps_reinstall_cnt);
	return 0;
}

int ksu_policy_store_init(void)
{
	unsigned long state;
	unsigned long avc;
	int rc;

	mutex_lock(&ksps_store_lock);
	state = kallsyms_lookup_name("selinux_state");
	if (!state) {
		pr_warn("kernelsu: policy_store: 找不到 selinux_state，跳过策略托管\n");
		strscpy(ksps_state, "nostate", sizeof(ksps_state));
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}

	avc = kallsyms_lookup_name("selinux_avc");
	ksps_real_avc = (void *)avc;
	ksps_avc_slot = (void **)(state + KSPS_STATE_AVC_OFF);
	if (!avc)
		pr_warn("kernelsu: policy_store: 未找到 selinux_avc，跳过 AVC 自管\n");

	ksps_policy_slot = (void **)(state + KSPS_STATE_POLICY_OFF);
	ksps_policy_mtx = (struct mutex *)(state + KSPS_STATE_MUTEX_OFF);
	ksps_addr = state + KSPS_STATE_POLICY_OFF;

	rc = ksps_publish_from_source_locked(NULL, true);
	if (rc) {
		kfree(ksps_snapshot);
		kfree(ksps_nodes);
		ksps_snapshot = NULL;
		ksps_nodes = NULL;
		ksps_clone = NULL;
		ksps_clone_addr = 0;
		ksps_sidtab_ok = 0U;
		ksps_perm_all_active = 0U;
		ksps_perm_cnt_active = 0U;
		strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
		strscpy(ksps_state, (rc == -ENOMEM) ? "nomem" : "noanon", sizeof(ksps_state));
		mutex_unlock(&ksps_store_lock);
		return rc;
	}

	mutex_unlock(&ksps_store_lock);
	pr_info("kernelsu: policy_store: 内核托管副本就绪 (clone=%px, mode=%s, types=[%s])\n",
		ksps_clone, ksps_perm_all_active ? "all" : "minimal",
		ksps_perm_types);
	return 0;
}

void ksu_policy_store_refresh(void)
{
	void *cur;
	bool healthy;

	mutex_lock(&ksps_store_lock);
	ksps_ensure_real_avc_locked(true);
	if (!ksps_policy_slot || !ksps_clone) {
		mutex_unlock(&ksps_store_lock);
		return;
	}

	cur = smp_load_acquire(ksps_policy_slot);
	if (cur != ksps_clone) {
		/* 内核切换过策略或外部改变过指针：重新基于当前策略建立新副本 */
		(void)ksps_publish_from_source_locked(cur, true);
		mutex_unlock(&ksps_store_lock);
		return;
	}

	ksps_refresh_cnt++;
	healthy = ksps_clone_matches_snapshot(ksps_clone, ksps_snapshot);
	ksps_sidtab_ok = healthy ? 1U : 0U;
	if (!healthy && ksps_snapshot) {
		ksps_anomaly_cnt++;
		/* 分配全新副本后再发布切换，避免原地改写并发 RCU 读者正在使用的对象 */
		if (ksps_publish_from_source_locked(ksps_snapshot, false) == 0)
			ksps_sidtab_ok = 1U;
	}
	mutex_unlock(&ksps_store_lock);
}

int ksu_policy_store_rebind_orig(unsigned long orig_addr)
{
	int rc;

	if (orig_addr != 0UL && !ksps_ptr_is_valid((const void *)orig_addr))
		return -EINVAL;

	mutex_lock(&ksps_store_lock);
	if (!ksps_policy_slot || !ksps_policy_mtx) {
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}

	if (orig_addr == 0UL) {
		/* orig_addr=0：安全地从模块内已有健康基准快照重建并切回 active 放宽副本 */
		if (!ksps_snapshot || !ksps_offset_looks_sane(ksps_snapshot, true)) {
			mutex_unlock(&ksps_store_lock);
			return -ENOENT;
		}
		rc = ksps_publish_from_source_locked(ksps_snapshot, false);
		mutex_unlock(&ksps_store_lock);
		return rc;
	}

	if ((void *)orig_addr == ksps_clone ||
	    (void *)orig_addr == ksps_snapshot ||
	    (void *)orig_addr == ksps_restored) {
		mutex_unlock(&ksps_store_lock);
		return -EINVAL;
	}

	rc = ksps_publish_from_source_locked((void *)orig_addr, true);
	mutex_unlock(&ksps_store_lock);
	return rc;
}

int ksu_policy_store_restore(void)
{
	void *cur;
	void *real_ptr;
	void *old_clone = NULL;
	struct ksps_ebitmap_node *old_nodes = NULL;
	void *old_restored = NULL;
	void *new_restored = NULL;
	bool reuse_real;

	mutex_lock(&ksps_store_lock);
	if (!ksps_policy_slot || !ksps_policy_mtx) {
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}

	cur = smp_load_acquire(ksps_policy_slot);
	if (!ksps_clone || cur != ksps_clone) {
		ksps_ensure_real_avc_locked(true);
		strscpy(ksps_state, "restored", sizeof(ksps_state));
		mutex_unlock(&ksps_store_lock);
		pr_info("kernelsu: policy_store: 当前 policy(%px) 非活跃放宽副本，维持非托管态\n", cur);
		return 0;
	}

	real_ptr = ksps_real;
	reuse_real = (real_ptr &&
		      ksps_offset_looks_sane(real_ptr, true) &&
		      ksps_snapshot &&
		      ksps_clone_matches_snapshot(real_ptr, ksps_snapshot));

	if (reuse_real) {
		mutex_lock(ksps_policy_mtx);
		if (smp_load_acquire(ksps_policy_slot) == ksps_clone)
			smp_store_release(ksps_policy_slot, real_ptr);
		ksps_ensure_real_avc_locked(true);
		mutex_unlock(ksps_policy_mtx);

		old_clone = ksps_clone;
		old_nodes = ksps_nodes;
		ksps_clone = NULL;
		ksps_nodes = NULL;
		ksps_clone_addr = 0;
		ksps_sidtab_ok = 0U;
		ksps_perm_all_active = 0U;
		ksps_perm_cnt_active = 0U;
		strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
		strscpy(ksps_state, "restored", sizeof(ksps_state));
		mutex_unlock(&ksps_store_lock);

		synchronize_rcu();
		kfree(old_clone);
		kfree(old_nodes);
		pr_info("kernelsu: policy_store: 已安全退回原厂策略指针 %px\n", real_ptr);
		return 0;
	}

	/* ksps_real 已被回收或未验证通过时，严禁写回潜在野指针；改为模块持久页发布纯 Enforcing 快照 */
	if (!ksps_snapshot || !ksps_offset_looks_sane(ksps_snapshot, true)) {
		mutex_unlock(&ksps_store_lock);
		pr_warn("kernelsu: policy_store: real=%px 不可用且无健康快照，保留当前副本\n",
			real_ptr);
		return -EINVAL;
	}

	new_restored = kzalloc(KSPS_SIZE, GFP_KERNEL);
	if (!new_restored) {
		mutex_unlock(&ksps_store_lock);
		return -ENOMEM;
	}
	memcpy(new_restored, ksps_snapshot, KSPS_SIZE);
	ksps_clear_perm_map(new_restored);

	mutex_lock(ksps_policy_mtx);
	if (smp_load_acquire(ksps_policy_slot) == ksps_clone)
		smp_store_release(ksps_policy_slot, new_restored);
	ksps_ensure_real_avc_locked(true);
	mutex_unlock(ksps_policy_mtx);

	old_clone = ksps_clone;
	old_nodes = ksps_nodes;
	old_restored = ksps_restored;
	ksps_restored = new_restored;
	ksps_clone = NULL;
	ksps_nodes = NULL;
	ksps_clone_addr = 0;
	ksps_real = NULL;
	ksps_sidtab_ok = 0U;
	ksps_perm_all_active = 0U;
	ksps_perm_cnt_active = 0U;
	strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
	strscpy(ksps_state, "restored", sizeof(ksps_state));
	mutex_unlock(&ksps_store_lock);

	synchronize_rcu();
	kfree(old_clone);
	kfree(old_nodes);
	kfree(old_restored);
	pr_info("kernelsu: policy_store: 原指针(%px)不可复用，已发布模块 Enforcing 还原页 %px\n",
		real_ptr, new_restored);
	return 0;
}

int ksu_policy_store_avcback(void)
{
	mutex_lock(&ksps_store_lock);
	if (!ksps_avc_slot || !ksps_real_avc) {
		ksps_avc_ok = 0U;
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}
	ksps_ensure_real_avc_locked(true);
	mutex_unlock(&ksps_store_lock);
	return 0;
}

bool ksu_policy_store_active(void)
{
	bool active;

	mutex_lock(&ksps_store_lock);
	active = (ksps_policy_slot && ksps_clone &&
		  smp_load_acquire(ksps_policy_slot) == ksps_clone);
	mutex_unlock(&ksps_store_lock);
	return active;
}

void ksu_policy_store_get_status(struct ksu_plu_policy_req *out)
{
	void *cur = NULL;
	u32 flags = 0U;
	bool is_active;

	if (!out)
		return;

	mutex_lock(&ksps_store_lock);
	ksps_ensure_real_avc_locked(false);
	if (ksps_policy_slot)
		cur = smp_load_acquire(ksps_policy_slot);

	is_active = (ksps_clone && cur == ksps_clone);
	if (ksps_avc_ok)
		flags |= KSU_POLICY_FLAG_AVC_OK;
	if (is_active) {
		if (ksps_perm_all_active)
			flags |= KSU_POLICY_FLAG_PERM_ALL;
		flags |= ((ksps_perm_cnt_active & 0xFFU) << KSU_POLICY_FLAG_PERM_CNT_SHIFT);
	}

	out->flags = flags;
	out->clone_addr = (uint64_t)(unsigned long)ksps_clone;
	out->real_addr = (uint64_t)(unsigned long)ksps_real;
	out->orig_addr = (uint64_t)(unsigned long)cur;
	out->sidtab_ok = ksps_sidtab_ok;
	out->reinstall_cnt = ksps_reinstall_cnt;
	out->anomaly_cnt = ksps_anomaly_cnt;
	out->active = is_active ? 1U : 0U;
	mutex_unlock(&ksps_store_lock);
}

/*
 * 卸载：故意保留活跃副本、快照与位图数据，不写回旧指针，防止把临时旧对象
 * 重新发布给内核读者导致空指针重启。
 */
void ksu_policy_store_exit(void)
{
	void *cur = NULL;

	mutex_lock(&ksps_store_lock);
	if (ksps_policy_slot)
		cur = smp_load_acquire(ksps_policy_slot);

	if (ksps_clone && cur == ksps_clone) {
		pr_warn("kernelsu: policy_store: 卸载时保留活跃放宽副本（不写回旧指针，防止悬空解引用）\n");
	} else {
		kfree(ksps_clone);
		kfree(ksps_nodes);
	}
	if (ksps_restored && cur == ksps_restored) {
		pr_warn("kernelsu: policy_store: 卸载时保留活跃 Enforcing 还原页\n");
	} else {
		kfree(ksps_restored);
	}
	kfree(ksps_snapshot);

	ksps_avc_slot = NULL;
	ksps_real_avc = NULL;
	ksps_policy_slot = NULL;
	ksps_policy_mtx = NULL;
	ksps_clone = NULL;
	ksps_restored = NULL;
	ksps_real = NULL;
	ksps_snapshot = NULL;
	ksps_nodes = NULL;
	strscpy(ksps_state, "off", sizeof(ksps_state));
	ksps_addr = 0;
	ksps_clone_addr = 0;
	ksps_sidtab_ok = 0U;
	ksps_avc_ok = 0U;
	ksps_perm_all_active = 0U;
	ksps_perm_cnt_active = 0U;
	strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
	mutex_unlock(&ksps_store_lock);
}
