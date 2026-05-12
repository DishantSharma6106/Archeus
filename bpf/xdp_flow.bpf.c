/* SPDX-License-Identifier: GPL-2.0 */
/*
 * xdp_flow.bpf.c — Archeus Week 1 v0 network analyzer.
 *
 * Parses Ethernet → IPv4/IPv6 → TCP/UDP/ICMP at the XDP layer, updates a
 * per-5-tuple LRU counter map (flow_stats), and emits per-event records to
 * flow_ringbuf. PID attribution is left to userspace (path 2 of brief §3.3).
 *
 * v0 limitations (deliberate; later weeks):
 *   - No IPv6 extension-header walk (just nexthdr).
 *   - No DNS/TLS L7 inspection.
 *   - Loopback skipped at the loader (XDP can't see lo anyway, brief §7.8).
 *   - No XDP_DROP — observability only (brief §6 non-goal for v1).
 *
 * Verifier discipline: every pointer dereference is bounded against data_end;
 * no loops (yet); no division.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "archeus.h"
#include "maps.bpf.h"

#ifndef ETH_P_IP
#define ETH_P_IP   0x0800
#endif
#ifndef ETH_P_IPV6
#define ETH_P_IPV6 0x86DD
#endif

#ifndef IPPROTO_TCP
#define IPPROTO_TCP    6
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP   17
#endif
#ifndef IPPROTO_ICMP
#define IPPROTO_ICMP   1
#endif
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif

/* TCP flag bits (network byte order positions in struct tcphdr bitfield are
 * unstable across kernel versions — use explicit masks against the 13th byte
 * of the TCP header). */
#define TCP_FLAG_FIN 0x01
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_ACK 0x10

static __always_inline void emit_flow_event(__u16 kind, const struct flow_key *k,
					    __u32 bytes, __u64 ts)
{
	struct flow_event *e = bpf_ringbuf_reserve(&flow_ringbuf, sizeof(*e), 0);
	if (!e)
		return;
	e->ts_ns = ts;
	e->key = *k;
	e->bytes = bytes;
	e->kind = kind;
	e->reserved = 0;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int parse_l4(void *l4, void *data_end, __u8 proto,
				    struct flow_key *key, __u8 *tcp_flags)
{
	*tcp_flags = 0;
	if (proto == IPPROTO_TCP) {
		struct tcphdr *th = l4;
		if ((void *)(th + 1) > data_end)
			return -1;
		key->sport = th->source;
		key->dport = th->dest;
		/* th->ack/syn/fin/rst are bitfields; read the flags byte
		 * directly from the wire (offset 13 of TCP header). */
		__u8 *flags_byte = (__u8 *)th + 13;
		if ((void *)(flags_byte + 1) > data_end)
			return -1;
		*tcp_flags = *flags_byte;
		return 0;
	}
	if (proto == IPPROTO_UDP) {
		struct udphdr *uh = l4;
		if ((void *)(uh + 1) > data_end)
			return -1;
		key->sport = uh->source;
		key->dport = uh->dest;
		return 0;
	}
	/* ICMP/ICMPv6: no ports; leave sport/dport zero. */
	return 0;
}

SEC("xdp")
int archeus_xdp_flow(struct xdp_md *ctx)
{
	void *data     = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;

	struct flow_key key = {};
	__u8  tcp_flags = 0;
	void *l3 = (void *)(eth + 1);

	if (eth->h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = l3;
		if ((void *)(iph + 1) > data_end)
			return XDP_PASS;
		if (iph->ihl < 5)
			return XDP_PASS;
		__u32 ihl_bytes = (__u32)iph->ihl * 4;
		void *l4 = (void *)iph + ihl_bytes;
		if (l4 > data_end)
			return XDP_PASS;

		key.family = 4;
		key.proto  = iph->protocol;
		__builtin_memcpy(&key.saddr[12], &iph->saddr, 4);
		__builtin_memcpy(&key.daddr[12], &iph->daddr, 4);

		if (parse_l4(l4, data_end, iph->protocol, &key, &tcp_flags) < 0)
			return XDP_PASS;
	} else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = l3;
		if ((void *)(ip6 + 1) > data_end)
			return XDP_PASS;
		void *l4 = (void *)(ip6 + 1);

		key.family = 6;
		key.proto  = ip6->nexthdr;  /* TODO: ext-header walk */
		__builtin_memcpy(&key.saddr, &ip6->saddr, 16);
		__builtin_memcpy(&key.daddr, &ip6->daddr, 16);

		if (parse_l4(l4, data_end, ip6->nexthdr, &key, &tcp_flags) < 0)
			return XDP_PASS;
	} else {
		return XDP_PASS;
	}

	__u64 now = bpf_ktime_get_ns();
	__u32 pkt_len = (__u32)((__u64)data_end - (__u64)data);

	__u32 fl = 0;
	if (tcp_flags & TCP_FLAG_SYN) fl |= FLOW_FLAG_SYN;
	if (tcp_flags & TCP_FLAG_FIN) fl |= FLOW_FLAG_FIN;
	if (tcp_flags & TCP_FLAG_RST) fl |= FLOW_FLAG_RST;
	if (tcp_flags & TCP_FLAG_ACK) fl |= FLOW_FLAG_ACK;

	struct flow_val *val = bpf_map_lookup_elem(&flow_stats, &key);
	if (val) {
		__sync_fetch_and_add(&val->packets, 1);
		__sync_fetch_and_add(&val->bytes, pkt_len);
		val->last_seen_ns = now;
		if (fl)
			__sync_fetch_and_or(&val->flags, fl);

		/* Notable mid-flow events: emit but rate-limit by checking
		 * whether this is the *first* time we see SYN/RST. We use a
		 * cmpxchg-style trick: only emit if the bit was newly set. */
		if (tcp_flags & TCP_FLAG_SYN) {
			__u32 prev = __sync_fetch_and_or(&val->flags, FLOW_FLAG_SYN);
			if (!(prev & FLOW_FLAG_SYN))
				emit_flow_event(FLOW_EVENT_TCP_SYN, &key, pkt_len, now);
		}
		if (tcp_flags & TCP_FLAG_RST) {
			__u32 prev = __sync_fetch_and_or(&val->flags, FLOW_FLAG_RST);
			if (!(prev & FLOW_FLAG_RST))
				emit_flow_event(FLOW_EVENT_TCP_RST, &key, pkt_len, now);
		}
	} else {
		struct flow_val nv = {
			.packets       = 1,
			.bytes         = pkt_len,
			.first_seen_ns = now,
			.last_seen_ns  = now,
			.flags         = fl,
			.dns_questions = 0,
		};
		bpf_map_update_elem(&flow_stats, &key, &nv, BPF_ANY);
		emit_flow_event(FLOW_EVENT_NEW, &key, pkt_len, now);
	}

	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
