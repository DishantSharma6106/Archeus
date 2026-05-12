# Changelog

All notable changes to Archeus are documented here.

---

## v0.1.0 — 2026-05-13 — Initial public release

First complete end-to-end implementation of the wire–process–scheduler security loop on
Linux 6.12+ (validated on Fedora 43 / 6.19).

### What's included

#### BPF programs (~1300 lines of C)

- **`bpf/xdp_flow.bpf.c`** — XDP ingress flow analyzer. Parses Ethernet → IPv4/v6 →
  TCP/UDP/ICMP, maintains an LRU `flow_stats` table keyed by 5-tuple + PID, emits
  `flow_event` records to a ring buffer (new flow, TCP SYN, TCP RST).

- **`bpf/detector.bpf.c`** — Behavioral detection (Rules 1–6). BPF LSM hooks
  (`bprm_check_security`, `file_open`, `ptrace_access_check`, `file_mprotect`),
  kprobes (`tcp_v4_connect`, `tcp_v6_connect`), and a fork-rate tracepoint.
  All rules converge on the atomic `score_dec()` helper; all emit structured records to
  `event_ringbuf`. PID-reuse guard via `sched_process_exit` tracepoint.

- **`bpf/tc_egress.bpf.c`** — tc-egress SYN scan detection (Rule 7) and IP blocklist check
  (Rule 8). Catches `nmap -sS` / raw-socket SYN scanners that bypass `tcp_v4_connect`.

- **`scheds/scx_archeus.bpf.c`** — sched_ext scheduler forked from `scx_simple`. Four-band
  trust policy (Normal / Degraded / Throttle / Quarantine) applied through vtime weighting
  and slice capping. Watchdog in `dispatch()` calls `scx_bpf_error()` after 5 s without a
  userspace heartbeat, reverting the system to CFS.

#### Shared map layer

Eleven pinned maps at `/sys/fs/bpf/archeus/`: `trust_scoreboard`, `flow_stats`,
`flow_ringbuf`, `event_ringbuf`, `sched_ringbuf`, `archeus_cfg`, `fork_rate`, `connect_rate`,
`syn_rate`, `ip_blocklist` (IPv4 LPM trie), `watchdog_map`.

#### Rust control plane (~2200 lines)

- **`archeusd`** — multi-subcommand daemon: `init`, `flow`, `detect`, `sched`, `tc`,
  `config [--watch]`, `monitor [--prometheus addr]`, `cleanup`. Idle-decay thread (+5/s
  for quiet PIDs), quarantine starvation guard (SIGTERM after 30 s), watchdog heartbeat
  (1 s period), ratatui 4-pane TUI, Prometheus exposition on `:9090/metrics`,
  TOML hot-reload via inotify.

- **`archeus-ctl`** — operator tool: `set-score`, `get-score`, `del`, `dump`, `blocklist`
  (add/del/list for the LPM trie).

- **`archeus-types`** — Rust mirrors of all BPF map value layouts and detection reason codes.

#### Tests and scripts

- `tests/forky.c` — bounded sustained fork-bomb for detector integration tests.
- `scripts/validate-week-1-2.sh` — turnkey XDP + scx_archeus validation.
- `scripts/benchmark.sh` — honest workload benchmark suite (sysbench, fio, iperf3,
  redis-benchmark) emitting CSV.
- `scripts/adversarial.sh` — adversarial suite (fork-bomb, exec/tmp, nmap -sT, nmap -sS,
  ptrace attach, mprotect RWX, connect-spam) recording time-to-throttle + final score.
- `scripts/demo.sh` — narrated demo driver for `asciinema rec`.

#### Documentation

- `docs/writeup.md` — arXiv-style research paper (~4000 words, full evaluation).
- `docs/architecture.md` — data-flow doc with map topology and design decisions.
- `docs/operator-guide.md` — requirements, build, quick-start, tuning, cleanup.
- `docs/mailing-list-post.md` — RFC draft for the sched_ext mailing list.
- `docs/blog-post.md` — lobste.rs/HN post draft.

### Validated results

| Test | Outcome |
|---|---|
| XDP flow tap on real NIC (enp0s20f0u5c2) | 13 flow events in 6 s with concurrent HTTPS curls |
| scx_archeus CPU throttle (two tasks, same CPU) | Score-50 task: ~10% CPU; control: ~90% |
| Fork bomb (100/s × 14 s) | 533 THROTTLE / 13 NORMAL sched events; forky starved to 10–20% |
| Connect-spam (50/s × 8 s) | Score 800 → 0; crossed 300 at T+4 s |
| nmap -sS raw SYN scan | Detected via tc-egress Rule 7 within 1 s |
| Honest workloads | ≤1.3% overhead vs vanilla CFS |
| Watchdog self-disable | CFS revert in 5.1 ± 0.2 s after archeusd killed |
| Quarantine starvation guard | SIGTERM delivered at T+30 s for score-0 process |

### Known limitations (v1 targets)

- **Rule 3 comm-string allowlist** is bypassable by renaming an attacker binary. Fix: UID/cred
  check.
- **`SCX_SLICE_DFL` / `SCX_DSQ_LOCAL` are hardcoded** instead of BTF-derived. Stable on
  current kernels but technically fragile.
- **No quarantine CPU pinning** — quarantined tasks degrade via vtime weight only; they can
  still migrate. Fix: `ops.select_cpu` returning a fixed CPU for quarantine-band tasks.
- **IPv4-only IP blocklist** — `ip_blocklist` LPM trie is IPv4 only. Fix: dual trie or
  IPv4-mapped IPv6.
- **No DNS heuristics** — DNS tunnel detection (NXDOMAIN ratio, label entropy) deferred.
- **No beaconing/exfil correlator** — periodic connection-pattern detection deferred.
- **`watchdog_timeout_ns` is u32** in `archeus_config` (overflows for >4.29 s). Currently
  capped at u32::MAX ≈ 4.29 s; real fix is to change the field to u64.

### Requirements

- Linux 6.12+ with `CONFIG_SCHED_CLASS_EXT=y`, `CONFIG_BPF_LSM=y`, `CONFIG_DEBUG_INFO_BTF=y`,
  and `bpf` in the active LSM list.
- Fedora 43 (kernel 6.19+) ships these by default.
- `clang` 17+, `bpftool`, `libbpf` 1.0+ headers, Rust stable 1.78+.

### License

Apache-2.0 for all userspace code. BPF programs are dual-licensed GPL-2.0/Apache-2.0
(required for `SEC("license") = "GPL"` to satisfy kernel kfunc requirements).
