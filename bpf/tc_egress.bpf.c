/* SPDX-License-Identifier: GPL-2.0 */
/*
 * tc_egress.bpf.c — Archeus Week 7 tc-egress hook.
 *
 * Rule 7: Detects raw-socket outgoing TCP SYN scans (nmap -sS, masscan).
 * nmap -sS crafts IP+TCP headers via SOCK_RAW and submits them through
 * dev_queue_xmit, never calling tcp_v4_connect — so Rule 6 in detector.bpf.c
 * misses them entirely.  A tc-egress hook sees every outgoing frame.
 *
 * SYN_RATE_THRESHOLD: 30 SYN-only packets/second per tgid → -100 score,
 * same as the connect-rate threshold so both scan styles get equal treatment.
 *
 * Additionally checks the destination IP against ip_blocklist (LPM trie)
 * and fires DET_BLOCKLIST_HIT (-200) if matched.
 *
 * Attribution: bpf_get_current_pid_tgid() is valid in tc-egress for
 * synchronous raw-socket sends (the sendto() call is in process context;
 * dev_queue_xmit fires before the kernel returns to userspace).  If tgid==0
 * (deferred xmit / softirq), the event is silently skipped.
 *
 * Attach (archeusd tc --iface <dev> handles this via netlink + libbpf):
 *   tc qdisc add dev <dev> clsact 2>/dev/null || true
 *   tc filter add dev <dev> egress bpf direct-action obj tc_egress.bpf.o sec tc/egress
 *
 * Data layout: for BPF_PROG_TYPE_SCHED_CLS on a standard Ethernet device,
 * skb->data starts at the L2 (Ethernet) header.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "archeus.h"
#include "maps.bpf.h"
#include "score.bpf.h"

#define ETH_HLEN    14
#define ETH_P_IP    0x0800

#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif

#define TC_ACT_OK   0

#define SYN_RATE_THRESHOLD 30   /* SYN-only packets per second per tgid */

/* TCP flags byte (offset 13 from TCP header start):
 *   bit 1 = SYN (0x02), bit 4 = ACK (0x10) */
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_ACK 0x10

SEC("tc/egress")
int archeus_tc_egress(struct __sk_buff *skb)
{
	void *data     = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	/* ── L2: Ethernet ──────────────────────────────────────────────── */
	if (data + ETH_HLEN > data_end)
		return TC_ACT_OK;

	__u16 eth_proto = *(__u16 *)(data + 12);   /* h_proto in network order */
	if (eth_proto != bpf_htons(ETH_P_IP))
		return TC_ACT_OK;

	/* ── L3: IPv4 ───────────────────────────────────────────────────── */
	struct iphdr *ip = data + ETH_HLEN;
	if ((void *)(ip + 1) > data_end)
		return TC_ACT_OK;
	if (ip->protocol != IPPROTO_TCP)
		return TC_ACT_OK;

	__u32 ihl = (ip->ihl & 0xf) * 4;
	if (ihl < 20)
		return TC_ACT_OK;

	/* ── L4: TCP flags byte ─────────────────────────────────────────── */
	__u8 *flags_ptr = ((__u8 *)ip) + ihl + 13;
	if ((void *)(flags_ptr + 1) > data_end)
		return TC_ACT_OK;

	__u8 flags = *flags_ptr;
	/* Interested only in SYN-only (not SYN-ACK from our own TCP stack) */
	if (!(flags & TCP_FLAG_SYN) || (flags & TCP_FLAG_ACK))
		return TC_ACT_OK;

	/* ── Attribution ────────────────────────────────────────────────── */
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	if (tgid == 0)
		return TC_ACT_OK;   /* not in process context; skip */

	/* ── Rate-limit SYN scan ────────────────────────────────────────── */
	__u64 now = bpf_ktime_get_ns();

	struct rate_state *rs = bpf_map_lookup_elem(&syn_rate, &tgid);
	if (!rs) {
		struct rate_state nv = {
			.window_start_ns = now,
			.count = 1,
			.flagged = 0,
		};
		bpf_map_update_elem(&syn_rate, &tgid, &nv, BPF_ANY);
		goto check_blocklist;
	}
	if (now - rs->window_start_ns > ONE_SECOND_NS) {
		rs->window_start_ns = now;
		rs->count = 1;
		rs->flagged = 0;
		goto check_blocklist;
	}
	__sync_fetch_and_add(&rs->count, 1);
	if (rs->count > SYN_RATE_THRESHOLD && !rs->flagged) {
		rs->flagged = 1;
		score_dec(tgid, 100, DET_SYN_SCAN);
	}

check_blocklist:
	/* ── Egress IP blocklist check ──────────────────────────────────── */
	{
		struct ip_lpm_key blk = {
			.prefixlen = 32,
			.addr = ip->daddr,
		};
		__u32 *hit = bpf_map_lookup_elem(&ip_blocklist, &blk);
		if (hit)
			score_dec(tgid, 200, DET_BLOCKLIST_HIT);
	}

	return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
