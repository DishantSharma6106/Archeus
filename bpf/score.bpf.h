/* SPDX-License-Identifier: GPL-2.0 */
/*
 * score.bpf.h — atomic helpers for trust_scoreboard updates.
 *
 * Every detector that wants to ding a PID's trust score should go through
 * `score_dec(pid, amount, reason)`. The helper:
 *   - Inserts a default-trust entry if none exists for the pid.
 *   - Performs a bounded cmpxchg loop to atomically subtract `amount` with
 *     a clamp at 0 (no underflow).
 *   - Updates `last_event_ns` and emits an event_ringbuf record so the TUI
 *     can surface "why was X throttled".
 *
 * Include order:
 *     #include "vmlinux.h"
 *     #include <bpf/bpf_helpers.h>
 *     #include "archeus.h"
 *     #include "maps.bpf.h"
 *     #include "score.bpf.h"
 */
#ifndef __ARCHEUS_SCORE_BPF_H__
#define __ARCHEUS_SCORE_BPF_H__

/* Reason codes embedded in event_ringbuf records.
 * Mirrored in archeus-types Rust enum DetectionReason. */
#define DET_FORK_BOMB        1   /* clone rate threshold */
#define DET_EXEC_TMP         2   /* execve from /tmp, /dev/shm, /run */
#define DET_OPEN_SHADOW      3   /* open /etc/shadow or /etc/sudoers */
#define DET_PTRACE_ATTACH    4   /* ptrace ATTACH on non-self */
#define DET_MPROTECT_RWX     5   /* mprotect to RW+X */
#define DET_PORT_SCAN        6   /* tcp_connect rate threshold */
#define DET_BLOCKLIST_HIT    7   /* outbound to known-bad CIDR (XDP/tc) */
#define DET_SYN_SCAN         8   /* raw-socket SYN scan (nmap -sS / tc-egress) */

struct detect_event {
	__u64 ts_ns;
	__u32 pid;          /* tgid */
	__u32 tid;          /* thread id */
	__u32 reason;       /* DET_* */
	__s32 delta;        /* signed score change applied */
	__u32 new_score;    /* score after update */
	__u32 reserved;
	__u8  comm[16];     /* process name */
};

static __always_inline void emit_detect(__u32 pid, __u32 tid, __u32 reason,
					__s32 delta, __u32 new_score)
{
	struct detect_event *e = bpf_ringbuf_reserve(&event_ringbuf, sizeof(*e), 0);
	if (!e)
		return;
	e->ts_ns = bpf_ktime_get_ns();
	e->pid = pid;
	e->tid = tid;
	e->reason = reason;
	e->delta = delta;
	e->new_score = new_score;
	e->reserved = 0;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
}

static __always_inline void score_dec(__u32 pid, __u32 amount, __u32 reason)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__u64 now = bpf_ktime_get_ns();
	__u32 final_score = 0;

	struct task_trust *t = bpf_map_lookup_elem(&trust_scoreboard, &pid);
	if (!t) {
		__u32 base = ARCHEUS_SCORE_DEFAULT;
		__u32 new_score = (amount > base) ? 0 : base - amount;
		struct task_trust nv = {
			.score = new_score,
			.last_event_ns = now,
			.flag_bits = ARCHEUS_FLAG_BEH_ANOMALY,
			.decay_class = ARCHEUS_DECAY_FAST,
		};
		bpf_map_update_elem(&trust_scoreboard, &pid, &nv, BPF_ANY);
		final_score = new_score;
		emit_detect(pid, tid, reason, -(__s32)amount, final_score);
		return;
	}

	/* Bounded cmpxchg loop — clamp at 0. Verifier accepts unrolled loops. */
	#pragma unroll
	for (int i = 0; i < 8; i++) {
		__u32 prev = t->score;
		__u32 new_score = (amount > prev) ? 0 : prev - amount;
		if (__sync_val_compare_and_swap(&t->score, prev, new_score) == prev) {
			final_score = new_score;
			break;
		}
	}
	t->last_event_ns = now;
	t->flag_bits |= ARCHEUS_FLAG_BEH_ANOMALY;
	emit_detect(pid, tid, reason, -(__s32)amount, final_score);
}

/* True if the prefix of @kpath equals @needle. Uses bpf_probe_read_kernel_str
 * to copy at most LEN bytes into a stack buf. Returns 1 on prefix match.
 *
 * @len must be a compile-time constant.
 */
#define PATH_PREFIX_MATCH(kpath, needle, len) ({                          \
	char __buf[len + 1];                                              \
	int __rc = bpf_probe_read_kernel_str(__buf, sizeof(__buf), kpath); \
	int __ok = 0;                                                     \
	if (__rc > 0) {                                                   \
		const char __nd[] = needle;                               \
		__ok = 1;                                                 \
		_Pragma("unroll")                                         \
		for (int __i = 0; __i < (int)sizeof(__nd) - 1; __i++) {   \
			if (__buf[__i] != __nd[__i]) { __ok = 0; break; } \
		}                                                         \
	}                                                                 \
	__ok;                                                             \
})

#endif /* __ARCHEUS_SCORE_BPF_H__ */
