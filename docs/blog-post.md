# Archeus: I closed the wire–process–scheduler security loop entirely inside the Linux kernel

*Posted to lobste.rs / Hacker News / r/eBPF — 2026-05-13*

---

The Linux runtime security stack has a structural gap that's been bothering me for a while.

Tools like Falco and Tetragon attach eBPF programs to syscall entry points and LSM hooks,
stream events to a userspace agent, and the agent decides what to do — send a SIGKILL, write
a log entry, call an external API. The round-trip through userspace is inherently asynchronous.
By the time the agent responds to a fork bomb generating thousands of events per second, the
system is already in a degraded state.

Network-level tools add a complementary blind spot. XDP sees raw packets at line rate but has
no PID attribution and no mechanism to slow the offending process.

**What if the enforcement loop closed inside the kernel?**

`sched_ext` (merged in Linux 6.12) lets BPF programs implement complete scheduling policies
in the kernel's verified sandbox. Every dispatch decision passes through user-supplied BPF
code — code that can read any pinned map. Including a map written by the detection layer.

So I built **Archeus** to test whether this works in practice.

## The architecture in one paragraph

Archeus maintains a per-task `trust_score` (0–1000) in a pinned BPF hash map. A network
layer (XDP + tc-egress) and a behavioral layer (BPF LSM + kprobes + tracepoints) both write
to that map when they detect something suspicious. A custom `sched_ext` scheduler reads the
score on every dispatch decision and adjusts the task's CPU share proportionally. No userspace
agent is in the critical path. Detection-to-enforcement latency is one scheduling quantum
(~20 ms), not one userspace round-trip.

## Detection rules (v0 — 8 rules)

| Rule | Hook | Trigger | Score delta |
|---|---|---|---|
| Fork bomb | `tracepoint:sched_process_fork` | >50 forks/s per tgid | −50/window |
| Exec from staging path | `LSM:bprm_check_security` | execve from `/tmp`, `/dev/shm`, `/run` | −80 |
| /etc/shadow open | `LSM:file_open` | open of shadow/sudoers (allowlisted auth helpers) | −300 |
| PTRACE_ATTACH | `LSM:ptrace_access_check` | non-self ptrace | −150 |
| mprotect WRITE+EXEC | `LSM:file_mprotect` | RWX mprotect | −90 |
| TCP connect rate | `kprobe:tcp_v{4,6}_connect` | >30 connects/s | −100/window |
| Raw SYN scan | `tc/egress` | SYN-only outgoing rate >30/s (catches nmap -sS) | −100/window |
| IP blocklist | `kprobe:tcp_v4_connect` + LPM trie | destination in blocked CIDR | −200 |

The trust score recovers at +5/s for idle processes (a userspace reward thread, not on the
hot path).

## Scheduler policy (4 bands)

```
[800, 1000]  Normal:     weight 100, slice 20 ms
[300, 800)   Degraded:   weight linear 30→100
[100, 300)   Throttle:   weight 10,  slice 4 ms
 [0, 100)    Quarantine: weight 1,   slice 2 ms  → SIGTERM after 30 s
```

Weight is applied through the vtime clock: a weight-10 task ages out of the dispatch queue
10× faster than a weight-100 task and yields CPU proportionally more often. Soft throttling
with no kernel modification.

## Does it actually work?

**Fork bomb:** `tests/forky` generates 100 forks/second for 14 seconds, competing with a
control burner pinned to the same CPU.

- T+10 s: forky crosses the throttle threshold (score < 300)
- T+14 s: score reaches 0, quarantine band
- Scheduler: 533 THROTTLE vs 13 NORMAL scheduling events
- CPU share: forky ~10–20%, control ~80–90%

**Port scan:** Python connect-spam at 50 connections/second.

- T+4 s: crosses throttle threshold (4 × −100 = −400 points)
- T+8 s: score reaches 0

**Raw SYN scan (nmap -sS):** Bypasses `tcp_v4_connect` via raw sockets. Caught by tc-egress
Rule 7 within 1 second.

**Honest workloads:** sysbench, fio, iperf3, redis-benchmark all within 1–1.3% of vanilla
CFS. The extra `bpf_map_lookup_elem` in `enqueue()` costs less than run-to-run variance.

## The non-obvious implementation lessons

**SCX_SLICE_DFL and SCX_DSQ_LOCAL are NOT compile-time constants.** They're declared
`const volatile u64 __weak` and are normally populated from kernel BTF by the loader
(`scx_utils::import_enums!`). Archeus v0 hardcodes the known stable values — this is
technically a latent bug, documented in the TODO list.

**`struct_ops` attach is on the MAP, not on the programs.** You filter `obj.maps()` by
`MapType::StructOps` and call `Map::attach_struct_ops()`. Per-program attach silently fails
with `enable_seq=1 → disabled`.

**`LIBBPF_PIN_BY_NAME` defaults to the bpffs root.** You must call
`ObjectBuilder::pin_root_path()` before `open_file()`, otherwise maps land at
`/sys/fs/bpf/<name>` instead of your desired `/sys/fs/bpf/archeus/<name>` and any other
tool looking for them under your directory can't find them.

**`bpf_get_current_pid_tgid()` in tc-egress is valid for synchronous sends.** For raw-socket
`sendto()`, the sending process is in task context when the kernel flushes the packet.
If tgid is 0, it's a softirq flush — skip it.

**The OPEN_SHADOW rule has a comm-string allowlist for auth helpers.** PAM, sudo, sshd, and
polkitd all legitimately open `/etc/shadow` on every authentication. The allowlist covers the
common case but a renamed attacker binary defeats it. The real fix is UID/cred checking;
deferred to v1.

## What I'd do differently in v2

- Proper BTF enum lookup for SCX_SLICE_DFL instead of hardcoding
- Quarantine CPU pinning via `ops.select_cpu` (v0 degrades via vtime weight only)
- UID/cred-based allowlisting instead of comm-string for Rule 3
- IPv6 LPM trie for the IP blocklist (currently IPv4 only)
- `bpf_sk_storage`-based PID attribution for XDP (instead of userspace /proc correlation)
- DNS tunnel detection (NXDOMAIN ratio, long label entropy)
- Beaconing/exfil correlator in userspace

## Try it

**Requirements:** Linux 6.12+ with `CONFIG_SCHED_CLASS_EXT=y`, `CONFIG_BPF_LSM=y`.
Fedora 43 ships these by default on 6.19.

```sh
git clone --recursive https://github.com/dishantsharma/archeus
cd archeus
make
sudo ./userspace/target/release/archeusd init
sudo ./userspace/target/release/archeusd detect &
sudo ./userspace/target/release/archeusd sched &
sudo ./userspace/target/release/archeusd monitor
```

Or run the narrated demo:

```sh
asciinema rec archeus-demo.cast --command ./scripts/demo.sh
```

Full arXiv-style writeup: [docs/writeup.md](docs/writeup.md)
Architecture deep-dive: [docs/architecture.md](docs/architecture.md)
Operator guide: [docs/operator-guide.md](docs/operator-guide.md)

Apache-2.0.

---

*Happy to answer questions. I've also posted an RFC on the sched_ext mailing list asking
about a standard hook point for security signals and the BTF enum initialization contract
for SCX_SLICE_DFL.*
