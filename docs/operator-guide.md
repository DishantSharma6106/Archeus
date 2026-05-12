# Archeus Operator Guide

## Requirements

- Linux **6.12+** with `CONFIG_SCHED_CLASS_EXT=y`, `CONFIG_BPF_LSM=y`, `CONFIG_DEBUG_INFO_BTF=y`.
- `bpf` in the active LSM list (`/sys/kernel/security/lsm` must contain `bpf`).
- `clang` 17+, `bpftool`, `libbpf` 1.0+ headers, Rust 1.78+ stable.
- `git submodule update --init` (pulls `external/scx`).

Fedora 43 (kernel 6.19+) satisfies all of these by default.

## Build

```sh
git submodule update --init
make                        # builds BPF objects + Rust binaries (release)
```

Partial targets: `make bpf`, `make rust`, `make vmlinux` (regenerate vmlinux.h).

Binaries land at `userspace/target/release/{archeusd,archeus-ctl}`.

## Permissions

All commands need `CAP_BPF + CAP_NET_ADMIN + CAP_SYS_ADMIN`.  Running as `root` (or with a sudoers entry) is the easiest option.  The pin directory `/sys/fs/bpf/archeus/` is mode 700 on Fedora — use `bpftool map list` (root) to introspect maps, not `ls`.

## First run (all components)

```sh
# 1. Initialize pin directory (run once after boot).
sudo ./userspace/target/release/archeusd init

# 2. Wire-tap outgoing traffic (tc-egress for nmap -sS detection).
sudo ./userspace/target/release/archeusd tc --iface eth0 &

# 3. Attach behavioral detector (LSM + kprobes + decay loop).
sudo ./userspace/target/release/archeusd detect &

# 4. Attach scheduler (replaces CFS system-wide while running).
sudo ./userspace/target/release/archeusd sched &

# 5. Load config (optional — uses compile-time defaults otherwise).
sudo ./userspace/target/release/archeusd config archeus.toml

# 6. Open the TUI dashboard + Prometheus endpoint.
sudo ./userspace/target/release/archeusd monitor

# --- in another terminal ---
# Probe a process manually.
sudo ./userspace/target/release/archeus-ctl get-score $(pidof firefox)

# Artificially throttle a process.
sudo ./userspace/target/release/archeus-ctl set-score $(pidof firefox) 50

# Cleanup (Ctrl-C all archeusd processes first).
sudo ./userspace/target/release/archeusd cleanup
```

## archeus.toml configuration

```toml
[thresholds]
throttle      = 300    # score below → THROTTLE band
quarantine    = 100    # score below → QUARANTINE band
watchdog_secs = 5      # seconds before scheduler self-disables on lost heartbeat

[rules]
fork_bomb     = -50
exec_tmp      = -80
open_shadow   = -300
ptrace_attach = -150
mprotect_rwx  = -90
port_scan     = -100
blocklist_hit = -200
syn_scan      = -100

[decay]
per_sec = 5      # idle reward per second
idle_ms = 1000   # milliseconds without events to be considered idle
```

Apply:      `sudo archeusd config archeus.toml`
Hot-reload: `sudo archeusd config --watch archeus.toml`

## IP blocklist

Add known-bad CIDRs to the LPM trie; any TCP connection to these IPs will trigger
`DET_BLOCKLIST_HIT` (-200):

```sh
sudo ./userspace/target/release/archeus-ctl blocklist add 10.0.0.0/8
sudo ./userspace/target/release/archeus-ctl blocklist add 198.51.100.0/24
sudo ./userspace/target/release/archeus-ctl blocklist list
sudo ./userspace/target/release/archeus-ctl blocklist del 10.0.0.0/8
```

## TUI keyboard shortcuts

| Key | Action |
|-----|--------|
| `q` | Quit |
| `Ctrl-C` | Quit |

## Prometheus metrics

Default endpoint: `http://localhost:9090/metrics`

```
archeus_tasks_total               # tasks in scoreboard
archeus_tasks_by_band{band=...}   # per-band task counts (normal/throttle/quarantine)
archeus_min_trust_score           # lowest current score (most suspicious task)
archeus_detections_total{reason}  # cumulative detection events per rule
archeus_flow_events_total         # cumulative XDP flow events
```

Override address: `sudo archeusd monitor --prometheus 0.0.0.0:8080`
Disable: `sudo archeusd monitor --no-prometheus`

## Validation scripts

```sh
# Week 1+2 regression: XDP + scheduler + archeus-ctl probe.
sudo ./scripts/validate-week-1-2.sh

# Week 7 honest benchmark (CFS vs scx_archeus overhead).
sudo ./scripts/benchmark.sh

# Week 7 adversarial suite (fork bomb, nmap scans, ptrace, mprotect RWX, etc.).
sudo ./scripts/adversarial.sh
```

## Tuning tips

**Too many false positives on Rule 3 (OPEN_SHADOW)?**
The allowlist in `bpf/detector.bpf.c::is_auth_helper()` covers common PAM/auth
binaries.  Add your custom binary comm names there and rebuild.

**JIT runtimes triggering Rule 5 (MPROTECT_RWX)?**
Java, Node.js, and .NET all JIT-compile to executable memory.  Add them to
an allowlist in `archeus_bprm` or raise the rule weight in `archeus.toml` to `0`
to disable it: `mprotect_rwx = 0`.

**Scheduler overhead noticeable on a lightly loaded machine?**
Single-CPU-bound tasks never contend, so the weight policy has no visible effect.
Overhead only matters under contention.  The benchmark suite measures this
properly.

**scx_archeus ejects immediately with "DSQ ID 0x0 already had FIFO-enqueued tasks"?**
`SCX_SLICE_DFL` or `SCX_DSQ_LOCAL` read as 0.  The `#undef` + `#define` in
`scheds/scx_archeus.bpf.c` should prevent this; check that the BPF object was
compiled from the current source (`make bpf`).

**Watchdog fires unexpectedly?**
Either `archeusd sched` crashed, the system was suspended (CLOCK_MONOTONIC
pauses during suspend), or the heartbeat interval and watchdog timeout are
misconfigured.  Increase `watchdog_secs` in `archeus.toml` to 30 for
suspend-tolerant operation.

## Cleanup after a crash

If `archeusd` crashes mid-run, stale pinned maps may prevent re-loading:

```sh
sudo ./userspace/target/release/archeusd cleanup
# If cleanup itself fails, remove manually:
sudo rm -rf /sys/fs/bpf/archeus
sudo umount -l /sys/fs/bpf 2>/dev/null; sudo mount -t bpf bpf /sys/fs/bpf
sudo ./userspace/target/release/archeusd init
```
