/* SPDX-License-Identifier: GPL-2.0 */
/*
 * detector.bpf.c — Archeus Week 3-4 v0 behavioral detector layer.
 *
 * Per project brief §11 (north star): one file, one rule table, one read.
 *
 * RULES (v0 — behavioral half of brief §3.2):
 *
 *   ID  Hook                                  Trigger                          Δscore  False-positive workload
 *   --  ----------------------------------    -----------------------------    ------  ----------------------------------
 *    1  tracepoint:sched/sched_process_fork   clone() rate > 50/s per tgid       -50   make -j$(nproc), benchmarks like sysbench
 *    2  lsm/bprm_check_security               execve from /tmp /dev/shm /run     -80   pip install (compiles in /tmp), package builds
 *    3  lsm/file_open                         open of /etc/shadow or /etc/sudoers -300  PAM, sudo, login (but they run as root and aren't typically scored)
 *    4  lsm/ptrace_access_check               PTRACE_ATTACH on a non-self target -150  gdb attach, strace -p
 *    5  lsm/file_mprotect                     mprotect new prot has WRITE + EXEC  -90   JIT runtimes (Java HotSpot, V8, .NET, lua-jit)
 *
 * Score floor is 0; recovery (idle reward) is implemented in archeusd userspace,
 * not here. All detectors emit to event_ringbuf via score_dec().
 *
 * Verifier discipline:
 *   - Bounded cmpxchg loops (`#pragma unroll`, max 8 spins) in score_dec.
 *   - Stack path buffers are <= 64 bytes; reads via bpf_probe_read_kernel_str.
 *   - No divisions; no unbounded iteration.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "archeus.h"
#include "maps.bpf.h"
#include "score.bpf.h"

#ifndef PROT_WRITE
#define PROT_WRITE 0x2
#endif
#ifndef PROT_EXEC
#define PROT_EXEC  0x4
#endif

#ifndef PTRACE_MODE_ATTACH
#define PTRACE_MODE_ATTACH 0x02
#endif

#define FORK_RATE_THRESHOLD 50           /* per second */

/* ---------------------------------------------------------------------- *
 * Rule 1: clone()/fork() rate per parent tgid.
 * ---------------------------------------------------------------------- */
SEC("tracepoint/sched/sched_process_fork")
int archeus_tp_fork(struct trace_event_raw_sched_process_fork *ctx)
{
	__u32 parent = (__u32)ctx->parent_pid;
	__u64 now = bpf_ktime_get_ns();

	struct rate_state *rs = bpf_map_lookup_elem(&fork_rate, &parent);
	if (!rs) {
		struct rate_state nv = {
			.window_start_ns = now,
			.count = 1,
			.flagged = 0,
		};
		bpf_map_update_elem(&fork_rate, &parent, &nv, BPF_ANY);
		return 0;
	}

	if (now - rs->window_start_ns > ONE_SECOND_NS) {
		rs->window_start_ns = now;
		rs->count = 1;
		rs->flagged = 0;
		return 0;
	}

	__sync_fetch_and_add(&rs->count, 1);
	if (rs->count > FORK_RATE_THRESHOLD && !rs->flagged) {
		rs->flagged = 1;
		score_dec(parent, 50, DET_FORK_BOMB);
	}
	return 0;
}

/* ---------------------------------------------------------------------- *
 * Rule 2: execve from /tmp, /dev/shm, /run.
 * ---------------------------------------------------------------------- */
SEC("lsm/bprm_check_security")
int BPF_PROG(archeus_bprm, struct linux_binprm *bprm, int ret)
{
	if (ret != 0)
		return ret;

	const char *fname = BPF_CORE_READ(bprm, filename);
	if (!fname)
		return 0;

	char buf[16];
	int rc = bpf_probe_read_kernel_str(buf, sizeof(buf), fname);
	if (rc <= 0)
		return 0;

	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);

	int hit = 0;
	if (buf[0] == '/' && buf[1] == 't' && buf[2] == 'm' && buf[3] == 'p' && buf[4] == '/')
		hit = 1;
	else if (buf[0] == '/' && buf[1] == 'd' && buf[2] == 'e' && buf[3] == 'v' &&
		 buf[4] == '/' && buf[5] == 's' && buf[6] == 'h' && buf[7] == 'm' && buf[8] == '/')
		hit = 1;
	else if (buf[0] == '/' && buf[1] == 'r' && buf[2] == 'u' && buf[3] == 'n' && buf[4] == '/')
		hit = 1;

	if (hit)
		score_dec(tgid, 80, DET_EXEC_TMP);
	return 0;
}

/* ---------------------------------------------------------------------- *
 * Rule 3: open of /etc/shadow or /etc/sudoers.
 *
 * Allowlist: legitimate auth components (sudo, su, login, sshd, polkitd,
 * unix_chkpwd, systemd-userworker, getent, passwd, accounts-daemon) open
 * these files all the time. Comm-based allowlist is cheap and stops the
 * obvious noise; a determined attacker can rename their binary, but for v0
 * this is enough to make the demo readable.
 * ---------------------------------------------------------------------- */
static __always_inline int comm_starts_with(const char *comm, const char *prefix, int n)
{
	#pragma unroll
	for (int i = 0; i < 16; i++) {
		if (i >= n) return 1;
		if (comm[i] != prefix[i]) return 0;
	}
	return 1;
}

static __always_inline int is_auth_helper(void)
{
	char comm[16] = {};
	bpf_get_current_comm(comm, sizeof(comm));

	if (comm_starts_with(comm, "sudo", 4)) return 1;
	if (comm_starts_with(comm, "su\0",  3)) return 1;
	if (comm_starts_with(comm, "login", 5)) return 1;
	if (comm_starts_with(comm, "sshd",  4)) return 1;
	if (comm_starts_with(comm, "polkitd", 7)) return 1;
	if (comm_starts_with(comm, "unix_chkpwd", 11)) return 1;
	if (comm_starts_with(comm, "systemd-", 8)) return 1;
	if (comm_starts_with(comm, "getent", 6)) return 1;
	if (comm_starts_with(comm, "passwd", 6)) return 1;
	if (comm_starts_with(comm, "accounts-", 9)) return 1;
	if (comm_starts_with(comm, "agetty", 6)) return 1;
	if (comm_starts_with(comm, "vlock", 5)) return 1;
	return 0;
}

SEC("lsm/file_open")
int BPF_PROG(archeus_file_open, struct file *file)
{
	struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
	if (!d)
		return 0;

	char name[16];
	const unsigned char *dname = BPF_CORE_READ(d, d_name.name);
	if (!dname)
		return 0;
	int rc = bpf_probe_read_kernel_str(name, sizeof(name), dname);
	if (rc <= 0)
		return 0;

	int hit = 0;
	/* "shadow\0" prefix */
	if (name[0] == 's' && name[1] == 'h' && name[2] == 'a' &&
	    name[3] == 'd' && name[4] == 'o' && name[5] == 'w' && name[6] == '\0')
		hit = 1;
	/* "sudoers\0" prefix */
	else if (name[0] == 's' && name[1] == 'u' && name[2] == 'd' &&
		 name[3] == 'o' && name[4] == 'e' && name[5] == 'r' &&
		 name[6] == 's' && name[7] == '\0')
		hit = 1;

	if (!hit)
		return 0;
	if (is_auth_helper())
		return 0;

	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	score_dec(tgid, 300, DET_OPEN_SHADOW);
	return 0;
}

/* ---------------------------------------------------------------------- *
 * Rule 4: PTRACE_ATTACH on a non-self target.
 *
 * The brief targets "non-child" attaches; we approximate with "non-self"
 * for v0 (gdb on its own children would trigger but is rare in production).
 * ---------------------------------------------------------------------- */
SEC("lsm/ptrace_access_check")
int BPF_PROG(archeus_ptrace, struct task_struct *child, unsigned int mode)
{
	if (!(mode & PTRACE_MODE_ATTACH))
		return 0;

	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__u32 child_tgid = BPF_CORE_READ(child, tgid);
	if (tgid == child_tgid)
		return 0;   /* attaching to ourselves */

	score_dec(tgid, 150, DET_PTRACE_ATTACH);
	return 0;
}

/* ---------------------------------------------------------------------- *
 * Rule 5: mprotect to RW+X.
 *
 * Catches the standard exploitation move of marking shellcode pages
 * executable. JIT runtimes also do this and will be flagged — accepted v0
 * limitation; suppressing them needs a userspace allowlist.
 * ---------------------------------------------------------------------- */
SEC("lsm/file_mprotect")
int BPF_PROG(archeus_mprotect, struct vm_area_struct *vma,
	     unsigned long reqprot, unsigned long prot)
{
	if (!(prot & PROT_EXEC) || !(prot & PROT_WRITE))
		return 0;
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	score_dec(tgid, 90, DET_MPROTECT_RWX);
	return 0;
}

/* ---------------------------------------------------------------------- *
 * Rule 6: tcp_connect rate per tgid (port-scan via TCP-connect path).
 *
 * Catches nmap -sT, masscan with --connect-scan, and any tool that opens
 * many TCP connections quickly. Does NOT catch nmap -sS (raw-socket SYN
 * scans bypass tcp_connect) — that needs tc-egress + sk_lookup, deferred.
 * ---------------------------------------------------------------------- */
#define CONNECT_RATE_THRESHOLD 30   /* per second per tgid */

static __always_inline void connect_rate_tick(__u32 tgid)
{
	__u64 now = bpf_ktime_get_ns();

	struct rate_state *rs = bpf_map_lookup_elem(&connect_rate, &tgid);
	if (!rs) {
		struct rate_state nv = {
			.window_start_ns = now,
			.count = 1,
			.flagged = 0,
		};
		bpf_map_update_elem(&connect_rate, &tgid, &nv, BPF_ANY);
		return;
	}
	if (now - rs->window_start_ns > ONE_SECOND_NS) {
		rs->window_start_ns = now;
		rs->count = 1;
		rs->flagged = 0;
		return;
	}
	__sync_fetch_and_add(&rs->count, 1);
	if (rs->count > CONNECT_RATE_THRESHOLD && !rs->flagged) {
		rs->flagged = 1;
		score_dec(tgid, 100, DET_PORT_SCAN);
	}
}

/* Check destination IPv4 against ip_blocklist LPM trie. */
static __always_inline void check_blocklist_v4(__u32 tgid, __be32 daddr)
{
	struct ip_lpm_key k = {
		.prefixlen = 32,
		.addr = (__u32)daddr,
	};
	__u32 *hit = bpf_map_lookup_elem(&ip_blocklist, &k);
	if (hit)
		score_dec(tgid, 200, DET_BLOCKLIST_HIT);
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(archeus_kp_connect_v4, struct sock *sk)
{
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	connect_rate_tick(tgid);
	__be32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
	check_blocklist_v4(tgid, daddr);
	return 0;
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(archeus_kp_connect_v6, struct sock *sk)
{
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	connect_rate_tick(tgid);
	/* IPv4-mapped v6 addresses: check last 4 bytes against blocklist */
	struct in6_addr daddr6;
	BPF_CORE_READ_INTO(&daddr6, sk, __sk_common.skc_v6_daddr);
	/* If it's an IPv4-mapped address (::ffff:a.b.c.d), check the v4 part */
	if (daddr6.in6_u.u6_addr32[0] == 0 &&
	    daddr6.in6_u.u6_addr32[1] == 0 &&
	    daddr6.in6_u.u6_addr32[2] == bpf_htonl(0x0000ffff)) {
		check_blocklist_v4(tgid, daddr6.in6_u.u6_addr32[3]);
	}
	return 0;
}

/* ---------------------------------------------------------------------- *
 * Cleanup: drop trust_scoreboard entry on process exit (brief §7.5 PID-reuse).
 * ---------------------------------------------------------------------- */
SEC("tracepoint/sched/sched_process_exit")
int archeus_tp_exit(struct trace_event_raw_sched_process_template *ctx)
{
	__u32 pid_in_ctx = (__u32)ctx->pid;
	/* Only act on thread-group leaders to avoid thrashing the map on
	 * normal thread exits; tgid == leader's pid. */
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	if (pid_in_ctx != tgid)
		return 0;
	bpf_map_delete_elem(&trust_scoreboard, &tgid);
	bpf_map_delete_elem(&fork_rate, &tgid);
	bpf_map_delete_elem(&connect_rate, &tgid);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
