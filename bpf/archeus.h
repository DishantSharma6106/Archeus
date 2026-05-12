/* SPDX-License-Identifier: Apache-2.0 */
/*
 * archeus.h — shared types for BPF programs in the Archeus project.
 *
 * Per project brief §3.1: these are the canonical map value types. Userspace
 * mirrors these layouts manually (Rust archeus-types) — keep them stable.
 *
 * Include order (BPF side):
 *     #include "vmlinux.h"
 *     #include <bpf/bpf_helpers.h>
 *     #include "archeus.h"
 *     #include "maps.bpf.h"
 *
 * vmlinux.h must come first; it provides __u8/__u16/__u32/__u64/__be16/__be32
 * and the kernel struct definitions used elsewhere.
 */
#ifndef __ARCHEUS_H__
#define __ARCHEUS_H__

#define ARCHEUS_PIN_DIR "/sys/fs/bpf/archeus"

/* trust_scoreboard: §3.1 task_trust */
#define ARCHEUS_SCORE_MAX        1000
#define ARCHEUS_SCORE_DEFAULT     800
#define ARCHEUS_THROTTLE_DEFAULT  300
#define ARCHEUS_QUARANTINE_DEFAULT 100

#define ONE_SECOND_NS  1000000000ULL

#define ARCHEUS_FLAG_QUARANTINE   (1u << 0)
#define ARCHEUS_FLAG_THROTTLED    (1u << 1)
#define ARCHEUS_FLAG_NET_ANOMALY  (1u << 2)
#define ARCHEUS_FLAG_BEH_ANOMALY  (1u << 3)

#define ARCHEUS_DECAY_FAST        0
#define ARCHEUS_DECAY_SLOW        1
#define ARCHEUS_DECAY_MANUAL      2

struct task_trust {
	__u32 score;
	__u64 last_event_ns;
	__u32 flag_bits;
	__u8  decay_class;
	__u8  reserved[3];
};

/* flow_stats: §3.1 flow_key/flow_val */
struct flow_key {
	__u8  family;     /* 4 or 6 */
	__u8  proto;      /* IPPROTO_TCP=6, UDP=17, ICMP=1, ICMPv6=58 */
	__u16 sport;      /* network byte order */
	__u16 dport;      /* network byte order */
	__u8  saddr[16];  /* IPv4 right-aligned (last 4 bytes) */
	__u8  daddr[16];
	__u32 pid;        /* 0 in v1 (path-2 attribution: filled by userspace) */
} __attribute__((packed));

#define FLOW_FLAG_SYN  (1u << 0)
#define FLOW_FLAG_FIN  (1u << 1)
#define FLOW_FLAG_RST  (1u << 2)
#define FLOW_FLAG_ACK  (1u << 3)

struct flow_val {
	__u64 packets;
	__u64 bytes;
	__u64 first_seen_ns;
	__u64 last_seen_ns;
	__u32 flags;
	__u32 dns_questions;
};

/* flow_ringbuf payload — events emitted by xdp_flow.bpf.c */
#define FLOW_EVENT_NEW       1   /* first packet of a flow */
#define FLOW_EVENT_TCP_SYN   2   /* SYN seen (no ACK) — for scan heuristics */
#define FLOW_EVENT_TCP_RST   3   /* RST seen — for blocked-scanner heuristic */

struct flow_event {
	__u64 ts_ns;
	struct flow_key key;
	__u32 bytes;       /* this packet's bytes */
	__u16 kind;        /* FLOW_EVENT_* */
	__u16 reserved;
};

/* ip_blocklist: LPM trie key for known-bad CIDRs */
struct ip_lpm_key {
	__u32 prefixlen;    /* 0–32 (IPv4) */
	__u32 addr;         /* network byte order */
};

/* config: §3.1 archeus_config — live-tunable knobs */
#define ARCHEUS_N_RULES 32

struct archeus_config {
	__s32 weight[ARCHEUS_N_RULES];
	__u32 throttle_threshold;
	__u32 quarantine_threshold;
	__u32 quarantine_cpu_mask;
	__u32 watchdog_timeout_ns;
};

#endif /* __ARCHEUS_H__ */
