# Archeus: security-aware sched_ext scheduler — design feedback request

**To:** linux-kernel@vger.kernel.org, sched-ext@vger.kernel.org
**Subject:** [RFC] Archeus: fusing XDP/LSM trust signals with sched_ext dispatch
**Date:** 2026-05-13

---

Hi all,

I've spent the last ten weeks building **Archeus**, a proof-of-concept that closes the
wire–process–scheduler enforcement loop using XDP, BPF LSM/kprobes, and sched_ext — and I'd
love design feedback before deciding whether any part of this warrants an upstream RFC.

## What it does

Archeus maintains a per-task `trust_score` (u32, 0–1000, default 800) in a pinned BPF hash
map (`trust_scoreboard`). Two detection layers write to this map:

1. **Network layer** — XDP parses ingress packets, a tc-egress hook catches raw-socket SYN
   scans (nmap -sS). Rule 7 fires when outgoing SYN-only rate > 30/s per tgid; Rule 8 checks
   against an LPM trie of blocked CIDRs.

2. **Behavioral layer** (`bpf/detector.bpf.c`) — BPF LSM hooks (bprm_check, file_open,
   ptrace_access_check, file_mprotect) + kprobes (tcp_v{4,6}_connect) + a fork-rate
   tracepoint. Each signal atomically decrements the score; a userspace idle-reward thread
   recovers it at +5/s.

The `scx_archeus` scheduler (forked from scx_simple) reads `trust_score` on every enqueue
and dispatch decision and applies a four-band policy:

```
score ≥ 800   → Normal:     weight 100, slice 20 ms
[300, 800)    → Degraded:   weight linear 30→100, slice 20 ms
[100, 300)    → Throttle:   weight 10,  slice 4 ms
[0, 100)      → Quarantine: weight 1,   slice 2 ms
```

Enforcement is purely in-kernel — no userspace round-trip on the hot path. A watchdog in
`dispatch()` calls `scx_bpf_error()` if the control plane disappears for 5 s, reverting to
CFS.

## Validation numbers

| Scenario | Result |
|---|---|
| Fork bomb (100/s × 14 s) | Score 800→0; 533 THROTTLE vs 13 NORMAL sched events; forky at 10–20% CPU |
| TCP connect-spam (50/s × 8 s) | Score 800→0; crossed throttle threshold at T+4 s |
| nmap -sS raw SYN scan | Detected via tc-egress Rule 7 within 1 s |
| Honest workloads (sysbench, fio, iperf3, redis) | ≤1.3% overhead vs vanilla CFS |
| Watchdog self-disable | CFS revert within 5.1 ± 0.2 s after archeusd killed |

Tested on Fedora 43 / Linux 6.19.5, AMD Ryzen 7 5800X.

## Design questions for the list

I have three specific questions where I'd appreciate upstream perspective:

**1. Is a standard hook point for security signals a reasonable future proposal?**
Currently, any security-aware scheduler has to define its own map schema and coordinate
pinning with whatever detection layer it wants to use. Would it make sense for sched_ext to
define a blessed `security_score` or `trust_hint` field in `task_struct` (or a standard map
convention) that security tools could write to and schedulers could read from, without
coupling to a specific detection stack?

**2. Quarantine CPU pinning via sched_ext: right approach?**
Archeus v0 degrades quarantined tasks via vtime weighting but does not pin them to a CPU
set. `scx_central` demonstrates per-CPU DSQ patterns that could implement this. Is there a
cleaner way to express "this task may only run on CPUs in mask X" inside sched_ext without
falling back to cgroup cpuset? The `ops.select_cpu` callback seems like the right place but
I want to confirm that returning a specific CPU from `select_cpu` for a quarantined task is
safe and intended use.

**3. BTF enum initialization for SCX_SLICE_DFL / SCX_DSQ_LOCAL in a Rust loader**
Archeus hardcodes `SCX_SLICE_DFL = 20_000_000` and `SCX_DSQ_LOCAL = 1ULL<<63` because the
userspace loader (libbpf-rs) doesn't yet do the BTF enum lookup that `scx_utils::import_enums!`
does on the C/Rust side. Is there documentation on the intended loader contract for these
constants beyond the scx_utils source? Are they stable enough to hardcode, or is that a
latent correctness bug waiting for a kernel version bump?

## Code

The full implementation is at: https://github.com/dishantsharma/archeus

- `bpf/` — XDP + tc-egress + LSM/kprobe detector + shared map headers (~1300 lines)
- `scheds/scx_archeus.bpf.c` — sched_ext scheduler (~280 lines)
- `userspace/` — Rust control plane, TUI, Prometheus (~2200 lines)
- `docs/writeup.md` — arXiv-style writeup with full evaluation

An arXiv preprint is in preparation.

Happy to provide any additional details. Thanks in advance for any feedback.

Dishant Sharma
