# Archeus

Kernel-resident, eBPF-native security platform that fuses wire-level network
telemetry (XDP/tc), syscall + LSM behavioral detection, and scheduler
enforcement (`sched_ext`) behind a single per-task `trust_score`. Suspicious
tasks are throttled or quarantined at dispatch time — no userspace round-trip
on the hot path, no separate enforcement plane.

Status: **scoping** (Week 1 of 10). Not yet usable.

## Layout

| Path | Contents |
| --- | --- |
| `bpf/` | BPF C programs (network parsers, behavioral detectors, shared maps) |
| `scheds/` | `scx_archeus` — `sched_ext` scheduler that reads `trust_score` |
| `userspace/` | Rust control plane: `archeusd` (libbpf-rs) + `archeus-tui` (ratatui) |
| `tests/` | bats E2E, pytest adversarial suite, criterion micro-benches |
| `docs/` | Architecture, operator guide, per-rule reference |
| `scripts/` | Build, demo, benchmark drivers |

## Requirements

- Linux **6.12+** with `CONFIG_SCHED_CLASS_EXT=y`, `CONFIG_BPF_LSM=y`,
  `CONFIG_DEBUG_INFO_BTF=y`, and `bpf` in the active LSM list.
- clang 17+, `bpftool`, `libbpf` headers, Rust stable.

Fedora 43 (kernel 6.19+) ships these by default.

## License

Apache-2.0 — see [LICENSE](LICENSE).
