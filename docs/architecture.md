# Archeus Architecture

## Overview

Archeus is a kernel-resident security platform that fuses three Linux subsystems — XDP (eXpress Data Path), BPF LSM/tracepoints, and sched_ext (SCX) — into a single unified signal: a per-task **trust score** (0–1000).  Every suspicious action subtracts from the score; idle time earns it back.  Suspicious tasks are throttled or quarantined at the scheduler level, with no userspace round-trip on the hot path.

```
               ┌─────────────┐     ┌───────────────────┐
 Network ──────►  xdp_flow   │     │  detector.bpf.c   │  ← LSM/kprobes/tracepoints
               │  .bpf.c     │     │  Rules 1–8        │
               └──────┬──────┘     └────────┬──────────┘
                      │                     │
                      │  score_dec(pid, Δ)  │
                      ▼                     ▼
               ┌──────────────────────────────────────┐
               │     trust_scoreboard (BPF HASH map)  │  ← pinned /sys/fs/bpf/archeus/
               └──────────────────┬───────────────────┘
                                  │  read on every enqueue
                                  ▼
               ┌──────────────────────────────────────┐
               │     scx_archeus (sched_ext ops)       │  ← 4-band scheduling policy
               │  score≥800: normal  300-800: linear  │
               │  100-300: throttle  0-100: quarantine│
               └──────────────────────────────────────┘
```

## Data flow

### Ingress path (XDP)

`bpf/xdp_flow.bpf.c` attaches at XDP_DRV level.  For each incoming packet it:

1. Parses Ethernet → IPv4/v6 → TCP/UDP/ICMP headers.
2. Updates `flow_stats` (LRU HASH keyed by 5-tuple + pid; pid=0 in v0 — path-2 attribution is a Week 8 TODO).
3. Emits `flow_event` records to `flow_ringbuf` for the `archeusd flow` command and TUI.
4. Emits `FLOW_EVENT_TCP_SYN` for SYN-without-ACK packets (scan heuristic input).

### Egress path (tc-egress)

`bpf/tc_egress.bpf.c` attaches as a `tc` classifier on the egress hook.

1. Parses Ethernet → IPv4 → TCP.
2. Identifies SYN-only (SYN=1, ACK=0) packets — characteristic of raw-socket SYN scans (`nmap -sS`).
3. Maintains per-tgid rolling-window rate counter (`syn_rate` LRU HASH).
4. If rate > 30/s: calls `score_dec(tgid, 100, DET_SYN_SCAN)`.
5. Checks destination IP against `ip_blocklist` LPM trie; on hit: `score_dec(tgid, 200, DET_BLOCKLIST_HIT)`.

### Behavioral detection (LSM + kprobes + tracepoints)

`bpf/detector.bpf.c` implements 8 rules:

| ID | Hook | Trigger | Δscore |
|----|------|---------|--------|
| 1 | `tracepoint:sched/sched_process_fork` | clone() rate > 50/s per tgid | -50 |
| 2 | `lsm/bprm_check_security` | execve from /tmp, /dev/shm, /run | -80 |
| 3 | `lsm/file_open` | open /etc/shadow or /etc/sudoers (allowlisted) | -300 |
| 4 | `lsm/ptrace_access_check` | PTRACE_ATTACH on non-self | -150 |
| 5 | `lsm/file_mprotect` | mprotect new prot has WRITE+EXEC | -90 |
| 6 | `kprobe:tcp_v{4,6}_connect` | TCP-connect rate > 30/s + blocklist hit | -100 / -200 |
| 7 | `tc/egress` | Raw-socket SYN rate > 30/s | -100 |
| 8 | `kprobe:tcp_v4_connect` + LPM | Destination IP in blocklist | -200 |

All rules share `score_dec()` in `bpf/score.bpf.h`, which:
- Performs a bounded cmpxchg loop (8 iterations, clamps at 0) for atomic update.
- Updates `last_event_ns` timestamp (used by decay loop).
- Emits a `detect_event` record to `event_ringbuf`.

### Trust score → scheduling policy

`scheds/scx_archeus.bpf.c` reads `trust_scoreboard[p->pid]` in `enqueue()` and applies:

| Score | Band | Weight | Slice |
|-------|------|--------|-------|
| ≥ 800 | NORMAL | 100 | 20 ms |
| [300, 800) | NORMAL | linear 30→100 | 20 ms |
| [100, 300) | THROTTLE | 10 | 4 ms |
| [0, 100) | QUARANTINE | 1 | 2 ms |

The vtime clock advances faster for lower-weight tasks (`stopping()` charges extra vtime), producing natural CPU starvation without kernel modifications.

### Watchdog

`scx_archeus.bpf.c dispatch()` reads `watchdog_map[0]` (last heartbeat timestamp) and calls `scx_bpf_error()` if the heartbeat is stale by more than `archeus_cfg.watchdog_timeout_ns` (default 5 s).  `archeusd sched` writes the current `CLOCK_MONOTONIC` nanoseconds to `watchdog_map` every 1 s.  If `archeusd` crashes, the scheduler automatically self-disables and the kernel reverts to CFS within 5 s.

## Map topology

All maps are pinned under `/sys/fs/bpf/archeus/` with `LIBBPF_PIN_BY_NAME`.  The first loader to pin a map wins; subsequent loaders reuse it.

```
/sys/fs/bpf/archeus/
├── trust_scoreboard  (HASH, pid → task_trust)          rw: detector, sched; rw: archeus-ctl
├── flow_stats        (LRU_HASH, 5tuple+pid → flow_val) w: xdp_flow
├── flow_ringbuf      (RINGBUF)                          w: xdp_flow; r: archeusd flow / monitor
├── event_ringbuf     (RINGBUF)                          w: detector; r: archeusd detect / monitor
├── sched_ringbuf     (RINGBUF)                          w: scheduler; r: archeusd sched / monitor
├── archeus_cfg       (ARRAY[1], archeus_config)         w: archeusd config; r: sched, detector
├── fork_rate         (LRU_HASH, tgid → rate_state)     rw: detector rule 1
├── connect_rate      (LRU_HASH, tgid → rate_state)     rw: detector rule 6
├── syn_rate          (LRU_HASH, tgid → rate_state)     rw: tc_egress rule 7
├── ip_blocklist      (LPM_TRIE, ip_lpm_key → u32)      w: archeus-ctl blocklist; r: tc_egress, detector
└── watchdog_map      (ARRAY[1], u64)                    w: archeusd sched; r: scx_archeus
```

## Userspace components

### archeusd

Multi-subcommand daemon.  Key subcommands:

- `init` — creates the pin directory.
- `flow --iface <dev>` — loads `xdp_flow.bpf.o`, attaches XDP, drains `flow_ringbuf`.
- `sched` — loads `scx_archeus.bpf.o`, attaches struct_ops, runs watchdog heartbeat thread, drains `sched_ringbuf`.
- `detect` — loads `detector.bpf.o`, attaches all programs, runs idle-decay thread + quarantine starvation guard, drains `event_ringbuf`.
- `tc --iface <dev>` — loads `tc_egress.bpf.o`, attaches tc-egress via libbpf.
- `config [--watch] <path>` — parses `archeus.toml`, writes `archeus_cfg` map; optionally hot-reloads on file change.
- `monitor [--prometheus <addr>]` — full-screen ratatui TUI (4 panes) + Prometheus endpoint.
- `cleanup` — removes pinned maps.

### archeus-ctl

Operator CLI.  Key subcommands: `set-score`, `get-score`, `del`, `dump`, `blocklist add/del/list`.

## Security model (v0 limitations)

- Rule 3 (OPEN_SHADOW) uses a comm-based allowlist.  A renamed attacker binary bypasses it.  Production fix: uid/cred check.
- Rule 7 (tc-egress SYN scan) uses `bpf_get_current_pid_tgid()` which may return 0 for deferred xmit; such events are silently dropped.
- Quarantine CPU pinning (per brief §3.2) is not yet implemented; quarantined tasks can still run on any CPU, just very slowly.
- `ip_blocklist` is IPv4-only in v0; IPv6 CIDRs need a separate `ip6_blocklist` LPM trie with a 128-bit key.

## Key gotchas (see Journal §2026-05-09 for full list)

1. `SCX_SLICE_DFL` and `SCX_DSQ_LOCAL` are `const volatile u64 __weak` rodata globals that default to 0 unless the loader initialises them from kernel BTF.  We hardcode `20_000_000 ns` / `1ULL<<63` directly to avoid kernel ejection.
2. struct_ops attach is on the **map** (`MapType::StructOps`), not individual programs.
3. `LIBBPF_PIN_BY_NAME` defaults to bpffs root unless `ObjectBuilder::pin_root_path()` is set before `open_file()`.
4. The `config` map name clashes with `typedef struct config_s config` in vmlinux.h; use `archeus_cfg`.
