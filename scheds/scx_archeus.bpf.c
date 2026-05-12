/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scx_archeus.bpf.c — Archeus Week 2 v0 sched_ext scheduler.
 *
 * Forked from scx_simple (sched-ext/scx, last shipped at commit d1810e62^).
 * The structural skeleton is unchanged — single shared DSQ, weighted-vtime
 * scheduling, FIFO debug fallback. The novel part is the four-band trust
 * policy keyed off trust_scoreboard[pid]:
 *
 *     score >= 800 : normal weight (100), default slice           (5 ms)
 *     score in [300, 800) : weight interpolated 100 -> 30          (5 ms)
 *     score in [100, 300) : weight 10, slice = SLICE_DFL / 5       (1 ms) — throttled
 *     score <  100 : weight 1, slice = SCX_SLICE_MIN               (~1 ms) — quarantined
 *
 * Quarantine CPU pinning (per brief §3.2) is a Week 8 hardening step;
 * v0 just shrinks weight + slice maximally so the task crawls.
 *
 * Ops.dispatch always falls back to draining SHARED_DSQ -> local (brief §7.3:
 * if dispatch does nothing, the CPU goes idle).
 *
 * The trust_scoreboard map is *pinned by name* and shared with xdp_flow.bpf.c
 * and (later) detector.bpf.c. archeusd is responsible for pinning.
 */
#include <scx/common.bpf.h>
#include "archeus.h"

/* scx>=v7.x ships SCX_SLICE_DFL and SCX_DSQ_LOCAL as `const volatile u64 __weak`
 * runtime-initialized globals (see external/scx/scheds/include/scx/enums.autogen.bpf.h).
 * The userspace loader is supposed to populate them from kernel BTF before
 * load. archeusd v0 doesn't yet, so they read as 0 → kernel ejects the
 * scheduler ("DSQ ID 0x0 already had FIFO-enqueued tasks"). Hardcode known
 * kernel values; safe because both have been stable since sched_ext landed
 * in 6.12. TODO: replace with proper rodata init once archeusd has BTF
 * lookup support. */
#undef  SCX_SLICE_DFL
#define SCX_SLICE_DFL 20000000ULL          /* 20 ms — `enum scx_public_consts` */
#undef  SCX_DSQ_LOCAL
#define SCX_DSQ_LOCAL (1ULL << 63)         /* `enum scx_dsq_id_flags` */

char _license[] SEC("license") = "GPL";

/* trust_scoreboard pinned-by-name. Defined locally because we don't pull in
 * maps.bpf.h here — that header includes vmlinux.h-derived types, but
 * scx/common.bpf.h pulls vmlinux.h itself with its own conventions. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, struct task_trust);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} trust_scoreboard SEC(".maps");

/* sched_ringbuf — emit decision events for the TUI. Pinned by name. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} sched_ringbuf SEC(".maps");

/* watchdog_map — key=0, value=last-heartbeat CLOCK_MONOTONIC ns.
 * archeusd sched writes this every second; if stale > timeout_ns the
 * scheduler self-disables so the kernel falls back to CFS. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} watchdog_map SEC(".maps");

/* archeus_cfg — single-entry array; userspace writes thresholds + timeout. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct archeus_config);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} archeus_cfg SEC(".maps");

/* Stats: [normal, throttled, quarantined, fifo_dispatched] */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u64));
	__uint(max_entries, 4);
} stats SEC(".maps");

#define SHARED_DSQ 0

#define BAND_NORMAL      0
#define BAND_THROTTLED   1
#define BAND_QUARANTINED 2

const volatile bool fifo_sched;
static u64 vtime_now;
UEI_DEFINE(uei);

struct sched_event {
	__u64 ts_ns;
	__u32 pid;
	__u32 score;
	__u32 archeus_weight;   /* effective weight applied (1..100) */
	__u64 slice_ns;
	__u8  band;
	__u8  reserved[7];
};

static __always_inline void stat_inc(__u32 idx)
{
	__u64 *cnt = bpf_map_lookup_elem(&stats, &idx);
	if (cnt)
		(*cnt)++;
}

/* Map a 0..1000 trust score to (band, archeus_weight, slice_ns).
 * archeus_weight is later combined with the task's nice-derived weight in
 * stopping() to slow throttled tasks. */
static __always_inline void score_to_policy(u32 score, u8 *band,
					    u32 *archeus_weight, u64 *slice_ns)
{
	if (score >= 800) {
		*band = BAND_NORMAL;
		*archeus_weight = 100;
		*slice_ns = SCX_SLICE_DFL;
	} else if (score >= 300) {
		/* Linear from 100 down to 30 across [300, 800). */
		u32 span = 800 - 300;          /* 500 */
		u32 above = score - 300;        /* 0..499 */
		/* aw = 30 + (above * 70 / span) ; integer math */
		*archeus_weight = 30 + (above * 70) / span;
		*band = BAND_NORMAL;            /* still in NORMAL band, just lighter */
		*slice_ns = SCX_SLICE_DFL;
	} else if (score >= 100) {
		*band = BAND_THROTTLED;
		*archeus_weight = 10;
		*slice_ns = SCX_SLICE_DFL / 5;
	} else {
		*band = BAND_QUARANTINED;
		*archeus_weight = 1;
		*slice_ns = SCX_SLICE_DFL / 10;
		/* TODO Week 8: pin to config.quarantine_cpu_mask via per-CPU DSQ */
	}
}

static __always_inline u32 lookup_score(u32 pid)
{
	struct task_trust *t = bpf_map_lookup_elem(&trust_scoreboard, &pid);
	if (!t)
		return ARCHEUS_SCORE_DEFAULT;
	return t->score;
}

static __always_inline void emit_sched_event(u32 pid, u32 score, u32 aw,
					     u64 slice, u8 band)
{
	struct sched_event *e = bpf_ringbuf_reserve(&sched_ringbuf, sizeof(*e), 0);
	if (!e)
		return;
	e->ts_ns = bpf_ktime_get_ns();
	e->pid = pid;
	e->score = score;
	e->archeus_weight = aw;
	e->slice_ns = slice;
	e->band = band;
	__builtin_memset(e->reserved, 0, sizeof(e->reserved));
	bpf_ringbuf_submit(e, 0);
}

s32 BPF_STRUCT_OPS(archeus_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
	bool is_idle = false;
	s32 cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);

	if (is_idle) {
		/* Same fast-path as scx_simple: if a CPU is idle, dispatch
		 * locally to skip the shared DSQ entirely. We still apply
		 * trust slice for consistency. */
		u32 pid = p->pid;
		u8 band; u32 aw; u64 slice;
		score_to_policy(lookup_score(pid), &band, &aw, &slice);
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, slice, 0);
	}
	return cpu;
}

void BPF_STRUCT_OPS(archeus_enqueue, struct task_struct *p, u64 enq_flags)
{
	u32 pid = p->pid;
	u32 score = lookup_score(pid);
	u8  band; u32 aw; u64 slice;
	score_to_policy(score, &band, &aw, &slice);

	if (band == BAND_THROTTLED)
		stat_inc(BAND_THROTTLED);
	else if (band == BAND_QUARANTINED)
		stat_inc(BAND_QUARANTINED);
	else
		stat_inc(BAND_NORMAL);

	emit_sched_event(pid, score, aw, slice, band);

	if (fifo_sched) {
		stat_inc(3);
		scx_bpf_dsq_insert(p, SHARED_DSQ, slice, enq_flags);
		return;
	}

	u64 vtime = p->scx.dsq_vtime;

	/* Cap accumulated budget at one slice — same as scx_simple. */
	if (time_before(vtime, vtime_now - SCX_SLICE_DFL))
		vtime = vtime_now - SCX_SLICE_DFL;

	scx_bpf_dsq_insert_vtime(p, SHARED_DSQ, slice, vtime, enq_flags);
}

void BPF_STRUCT_OPS(archeus_dispatch, s32 cpu, struct task_struct *prev)
{
	/* Watchdog: self-disable if archeusd has stopped sending heartbeats. */
	__u32 zero = 0;
	__u64 *last_hb = bpf_map_lookup_elem(&watchdog_map, &zero);
	if (last_hb && *last_hb != 0) {
		__u64 now = bpf_ktime_get_ns();
		__u64 timeout_ns = 5000000000ULL;   /* 5 s default */
		struct archeus_config *cfg = bpf_map_lookup_elem(&archeus_cfg, &zero);
		if (cfg && cfg->watchdog_timeout_ns != 0)
			timeout_ns = cfg->watchdog_timeout_ns;
		if (now - *last_hb > timeout_ns)
			scx_bpf_error("archeus: watchdog timeout — archeusd heartbeat lost");
	}

	/* Always drain SHARED_DSQ — never leave the CPU idle (brief §7.3). */
	scx_bpf_dsq_move_to_local(SHARED_DSQ, 0);
}

void BPF_STRUCT_OPS(archeus_running, struct task_struct *p)
{
	if (fifo_sched)
		return;
	if (time_before(vtime_now, p->scx.dsq_vtime))
		vtime_now = p->scx.dsq_vtime;
}

void BPF_STRUCT_OPS(archeus_stopping, struct task_struct *p, bool runnable)
{
	if (fifo_sched)
		return;

	/* scx_simple charges:
	 *     vtime += (DFL - remaining) * 100 / weight
	 * We additionally divide by archeus_weight/100 so a low-trust task's
	 * vtime advances faster (ages out of the queue more aggressively →
	 * less CPU). */
	u32 pid = p->pid;
	u32 score = lookup_score(pid);
	u8 band; u32 aw; u64 slice;
	score_to_policy(score, &band, &aw, &slice);
	if (aw == 0)
		aw = 1;   /* never divide by zero (brief §7.1) */

	u64 used = SCX_SLICE_DFL > p->scx.slice ? SCX_SLICE_DFL - p->scx.slice : 0;
	u64 weight = p->scx.weight ? p->scx.weight : 1;
	p->scx.dsq_vtime += (used * 100 / weight) * 100 / aw;
}

void BPF_STRUCT_OPS(archeus_enable, struct task_struct *p)
{
	p->scx.dsq_vtime = vtime_now;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(archeus_init)
{
	return scx_bpf_create_dsq(SHARED_DSQ, -1);
}

void BPF_STRUCT_OPS(archeus_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(archeus_ops,
	       .select_cpu = (void *)archeus_select_cpu,
	       .enqueue    = (void *)archeus_enqueue,
	       .dispatch   = (void *)archeus_dispatch,
	       .running    = (void *)archeus_running,
	       .stopping   = (void *)archeus_stopping,
	       .enable     = (void *)archeus_enable,
	       .init       = (void *)archeus_init,
	       .exit       = (void *)archeus_exit,
	       .name       = "archeus");
