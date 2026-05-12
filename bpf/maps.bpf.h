/* SPDX-License-Identifier: GPL-2.0 */
/*
 * maps.bpf.h — canonical Archeus map declarations (BPF side).
 *
 * Every map is pinned by name under ARCHEUS_PIN_DIR so multiple BPF objects
 * (xdp_flow, scx_archeus, future detector.bpf.c) can share state. Userspace
 * (archeusd) is responsible for ensuring the pin directory exists and calling
 * bpf_object__pin_maps() after load.
 *
 * NOTE: every BPF C file that includes this header gets its own definition of
 * the maps. The pin-by-name behavior makes libbpf reuse the existing pinned
 * map instead of creating a duplicate, so the *first* loader wins on map
 * attributes; later loaders that disagree on key/value/size will fail to load.
 * If you change a map shape, bump the schema and re-pin from clean.
 */
#ifndef __ARCHEUS_MAPS_BPF_H__
#define __ARCHEUS_MAPS_BPF_H__

/* trust_scoreboard — central per-PID trust map */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, struct task_trust);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} trust_scoreboard SEC(".maps");

/* flow_stats — per-5tuple+pid LRU counters */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, struct flow_key);
	__type(value, struct flow_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} flow_stats SEC(".maps");

/* flow_ringbuf — per-event records from XDP/tc parsers */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);  /* 1 MiB — see brief §7.10 */
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} flow_ringbuf SEC(".maps");

/* event_ringbuf — detection events from behavioral detectors */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} event_ringbuf SEC(".maps");

/* sched_ringbuf — scheduler decision events for the TUI */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} sched_ringbuf SEC(".maps");

/* connect_rate — per-tgid rolling-window counter for tcp_connect rate.
 * Used by detector.bpf.c's kprobe on tcp_v4_connect/tcp_v6_connect to detect
 * port scanners (nmap -sT, connect-spam tools). Same shape as fork_rate. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, struct rate_state);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} connect_rate SEC(".maps");

/* fork_rate — per-PID rolling-window counter for clone()/fork() rate.
 * Used by detector.bpf.c's sched_process_fork tracepoint to detect fork
 * bombs. Key is parent's tgid. Eviction is LRU. */
/* Forward-declared further up to allow the connect_rate definition above to
 * reference it; struct definition below for clarity. */
struct rate_state {
	__u64 window_start_ns;   /* start of the current 1 s window */
	__u32 count;             /* events seen this window */
	__u32 flagged;           /* 1 = already deducted score this window */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, struct rate_state);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fork_rate SEC(".maps");

/* syn_rate — per-tgid rolling-window counter for outgoing TCP SYN rate.
 * Used by tc_egress.bpf.c to detect raw-socket SYN scans (nmap -sS). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, struct rate_state);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} syn_rate SEC(".maps");

/* ip_blocklist — LPM trie of known-bad IPv4 CIDRs.
 * Loaded by archeus-ctl blocklist add/del; checked in tc_egress + detector. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__type(key, struct ip_lpm_key);
	__type(value, __u32);              /* 1 = blocked */
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} ip_blocklist SEC(".maps");

/* watchdog_map — single u64 last-heartbeat timestamp (CLOCK_MONOTONIC ns).
 * archeusd sched subcommand writes this every second; scx_archeus.bpf.c
 * reads it in dispatch() and calls scx_bpf_error() if stale. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} watchdog_map SEC(".maps");

/* archeus_cfg — single-entry array; userspace writes, BPF reads.
 * (Named "archeus_cfg" instead of "config" because vmlinux.h pulls in a
 *  kernel typedef named `config`.) */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct archeus_config);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} archeus_cfg SEC(".maps");

#endif /* __ARCHEUS_MAPS_BPF_H__ */
