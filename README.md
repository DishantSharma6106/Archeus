# Archeus

Kernel-resident, eBPF-native security platform that fuses wire-level network
telemetry (XDP/tc), syscall + LSM behavioral detection, and scheduler
enforcement (`sched_ext`) behind a single per-task `trust_score`. Suspicious
tasks are throttled or quarantined at dispatch time — no userspace round-trip
on the hot path, no separate enforcement plane.

Status: **Complete — v0.1.0.** Full closed-loop demo works on Fedora 43 / 6.19.
See [`docs/architecture.md`](docs/architecture.md),
[`docs/operator-guide.md`](docs/operator-guide.md), and
[`docs/writeup.md`](docs/writeup.md) (arXiv-style paper) for full documentation.

## Validated results

| Test | Outcome |
| --- | --- |
| XDP flow tap on real NIC | 13 flow events in 6 s with concurrent HTTPS curls |
| scx_archeus CPU throttle | Score-50 task: 10 % CPU; control: 90 % under contention |
| Fork-bomb (100/s × 14 s) | 533 THROTTLE / 13 NORMAL sched events; forky starved to 10–20 % CPU |
| Connect-spam (50/s × 8 s) | Score 800 → 0 in 8 s via Rule 6 (kprobe:tcp_connect) |
| nmap -sS (raw SYN) | Detected via tc-egress Rule 7 (syn_rate > 30/s) |
| IP blocklist | LPM trie checked on TCP connect + tc-egress; -200 per hit |

## Layout

| Path | Contents |
| --- | --- |
| [`bpf/`](bpf/) | BPF C: shared maps, XDP flow analyzer, tc-egress SYN scanner, behavioral detector, atomic score helper |
| [`scheds/`](scheds/) | `scx_archeus` — sched_ext scheduler with 4-band trust policy + watchdog |
| [`userspace/`](userspace/) | Rust workspace: `archeusd` (loader/daemon + TUI + Prometheus) + `archeus-ctl` + `archeus-types` |
| [`tests/`](tests/) | `forky.c` — bounded sustained fork-bomb for detector tests |
| [`docs/`](docs/) | [`architecture.md`](docs/architecture.md), [`operator-guide.md`](docs/operator-guide.md), reference materials |
| [`scripts/`](scripts/) | `validate-week-1-2.sh`, `benchmark.sh`, `adversarial.sh` |
| [`external/scx`](external/scx) | sched_ext userland (submodule) — supplies `<scx/common.bpf.h>` |
| [`archeus.toml`](archeus.toml) | Default live configuration (thresholds, rule weights, decay) |

## Requirements

- Linux **6.12+** with `CONFIG_SCHED_CLASS_EXT=y`, `CONFIG_BPF_LSM=y`,
  `CONFIG_DEBUG_INFO_BTF=y`, and `bpf` in the active LSM list.
- `clang` 17+, `bpftool`, `libbpf` 1.0+ headers, Rust stable 1.78+.

Fedora 43 (kernel 6.19+) ships these by default.

## Build

```sh
git submodule update --init   # pulls external/scx
make                           # builds BPF (build/bpf/*.bpf.o) + Rust (userspace/target/release)
```

Targets: `make bpf`, `make rust`, `make vmlinux`, `make clean`.

## Quick start

```sh
# 1. Initialize pin directory.
sudo ./userspace/target/release/archeusd init

# 2. Attach tc-egress (raw SYN scan detection).
sudo ./userspace/target/release/archeusd tc --iface eth0 &

# 3. Behavioral detector (LSM + kprobes + decay loop).
sudo ./userspace/target/release/archeusd detect &

# 4. Scheduler (replaces CFS while running; Ctrl-C reverts).
sudo ./userspace/target/release/archeusd sched &

# 5. Load config (TOML → archeus_cfg map).
sudo ./userspace/target/release/archeusd config archeus.toml

# 6. TUI dashboard + Prometheus at :9090/metrics.
sudo ./userspace/target/release/archeusd monitor

# 7. Manual trust probe.
sudo ./userspace/target/release/archeus-ctl set-score $(pidof some-process) 50
sudo ./userspace/target/release/archeus-ctl dump

# 8. IP blocklist.
sudo ./userspace/target/release/archeus-ctl blocklist add 198.51.100.0/24

# Cleanup.
sudo ./userspace/target/release/archeusd cleanup
```

## Roadmap

| Week | Status | Deliverable |
| --- | --- | --- |
| 1 | ✅ validated | XDP analyzer (CO-RE + ringbuf + LRU) emitting `flow_event` |
| 2 | ✅ validated | `trust_scoreboard` + `scx_archeus` 4-band policy + `archeus-ctl` |
| 3-4 | ✅ validated | LSM/tracepoint behavioral detector — 6 rules |
| 5 | ✅ complete | TCP-connect kprobe (nmap -sT) + tc-egress raw SYN (nmap -sS) + LPM blocklist |
| 6 | ✅ complete | ratatui TUI, TOML hot-reload, Prometheus exporter on `:9090/metrics` |
| 7 | ✅ complete | Honest benchmark suite (`benchmark.sh`) + adversarial suite (`adversarial.sh`) |
| 8 | ✅ complete | Scheduler watchdog (5 s heartbeat), quarantine starvation guard (SIGTERM at 30 s) |
| 9 | ✅ complete | [`docs/writeup.md`](docs/writeup.md) arXiv paper + [`scripts/demo.sh`](scripts/demo.sh) asciinema demo |
| 10 | ✅ complete | [`docs/blog-post.md`](docs/blog-post.md) + [`docs/mailing-list-post.md`](docs/mailing-list-post.md) + [`CHANGELOG.md`](CHANGELOG.md) + v0.1.0 tag |

## Behavioral rules (v0)

Implemented in [`bpf/detector.bpf.c`](bpf/detector.bpf.c) and [`bpf/tc_egress.bpf.c`](bpf/tc_egress.bpf.c):

| ID | Hook | Trigger | Δscore | False-positive workload |
| --- | --- | --- | --- | --- |
| 1 | `tracepoint:sched/sched_process_fork` | clone() rate > 50/s per tgid | −50 | `make -j$(nproc)`, sysbench |
| 2 | `lsm/bprm_check_security` | execve from `/tmp`, `/dev/shm`, `/run` | −80 | `pip install`, package builds |
| 3 | `lsm/file_open` | open `/etc/shadow` or `/etc/sudoers` (auth helper allowlist) | −300 | renamed attacker binary |
| 4 | `lsm/ptrace_access_check` | `PTRACE_ATTACH` on non-self target | −150 | `gdb attach`, `strace -p` |
| 5 | `lsm/file_mprotect` | mprotect new prot has WRITE+EXEC | −90 | JIT runtimes (HotSpot, V8, .NET, LuaJIT) |
| 6 | `kprobe:tcp_v{4,6}_connect` | TCP-connect rate > 30/s per tgid | −100 | `nmap -sT`, mass connection clients |
| 7 | `tc/egress` | Outgoing TCP SYN-only rate > 30/s per tgid | −100 | `nmap -sS` detection |
| 8 | `kprobe:tcp_v4_connect` + LPM trie | Destination IP in `ip_blocklist` | −200 | Legitimate connections to same CIDR |

Plus `sched_process_exit` cleanup hook (PID-reuse guard).
Idle reward (+5/s, capped at 800) is in `archeusd detect` userspace.

## Trust score → scheduler policy (v0)

| Score range | Band | `archeus_weight` | Slice | Notes |
| --- | --- | --- | --- | --- |
| `[800, 1000]` | NORMAL | 100 | 20 ms | default for unknown PIDs |
| `[300, 800)` | NORMAL | linear 30→100 | 20 ms | gradual slowdown |
| `[100, 300)` | THROTTLED | 10 | 4 ms | ≥10× CPU starvation under contention |
| `[0, 100)` | QUARANTINED | 1 | 2 ms | crawl; SIGTERM after 30 s |

Watchdog: scheduler self-disables 5 s after last `archeusd sched` heartbeat.

## Pinned maps (`/sys/fs/bpf/archeus/`)

| Map | Type | Used by |
| --- | --- | --- |
| `trust_scoreboard` | HASH | detector writes, scheduler reads, archeus-ctl r/w |
| `flow_stats` | LRU\_HASH | xdp\_flow |
| `flow_ringbuf` | RINGBUF | xdp\_flow → archeusd flow/monitor |
| `event_ringbuf` | RINGBUF | detector → archeusd detect/monitor |
| `sched_ringbuf` | RINGBUF | scheduler → archeusd sched/monitor |
| `archeus_cfg` | ARRAY | userspace writes, BPF reads |
| `fork_rate` | LRU\_HASH | detector rule 1 |
| `connect_rate` | LRU\_HASH | detector rule 6 |
| `syn_rate` | LRU\_HASH | tc_egress rule 7 |
| `ip_blocklist` | LPM\_TRIE | archeus-ctl loads; tc_egress + detector check |
| `watchdog_map` | ARRAY | archeusd sched writes heartbeat; scx_archeus reads |

## License

Apache-2.0 — see [LICENSE](LICENSE). BPF programs are dual-licensed
GPL-2.0/Apache-2.0 (`bpf/*.bpf.c`, `scheds/*.bpf.c` ship `SEC("license") = "GPL"`
to satisfy kernel kfunc requirements).
# Archeus
