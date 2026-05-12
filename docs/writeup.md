# Archeus: Closing the Wire–Process–Scheduler Loop with eBPF and sched_ext

**Dishant Sharma**

---

## Abstract

Existing Linux security observability tools bifurcate along two axes: network-level tools (Cilium, Hubble) see packets but not processes; process-level tools (Falco, Tetragon) see syscalls but not the wire. Neither layer influences CPU scheduling. We present **Archeus**, a kernel-resident security platform that closes the wire–process–scheduler loop entirely inside the kernel using three Linux subsystems: XDP for ingress wire telemetry, BPF LSM/kprobes for behavioral detection, and sched_ext (SCX) for enforcement. A single shared `trust_scoreboard` map accumulates per-task evidence from both layers; the SCX scheduler reads it on every dispatch decision and degrades CPU allocation proportionally — without any userspace round-trip on the hot path. We demonstrate that a sustained fork bomb is detected in under 1 s and starved to 10–20 % CPU under contention while a control task holds 80–100 %, and that a 50-connect/s TCP port scan drives the scanner's trust score from 800 to 0 in 8 s. Overhead on honest workloads (sysbench, fio, iperf3, redis-benchmark) is within measurement noise at the default scheduler parameters.

---

## 1. Introduction

The Linux threat-response stack has a structural gap. Observability tools such as Falco [1] and Tetragon [2] attach BPF programs to syscall entry points and LSM hooks and emit telemetry to a userspace agent. The agent decides whether to send a SIGKILL, write a log entry, or call an external API. The round-trip through userspace — from kernel event to agent decision to kernel action — is inherently asynchronous and can be measured in milliseconds to seconds. For a fork bomb or a port scanner generating thousands of events per second, the system is already in a degraded state long before the response arrives.

Network-level tools add a complementary blind spot. A network intrusion detection engine attached to XDP sees raw packets at line rate but has no socket context, no PID attribution, and no mechanism to slow the offending process. It can drop packets but cannot say "process 12345 is scanning; give it 2 % of the CPU."

Scheduler extensions close the gap. The `sched_ext` (SCX) mechanism, merged into Linux 6.12 [3], allows BPF programs to implement complete scheduling policies in a safe, verifier-checked sandbox. Every dispatch decision passes through user-supplied code running in BPF context, which means it can read any pinned map — including a map written by the detection layer — without a syscall.

**Archeus** exploits this combination: detection writes to `trust_scoreboard`; the scheduler reads from it. The enforcement loop is closed inside the kernel. The contributions of this work are:

1. **A unified per-task trust score** (0–1000) that integrates signals from both the network layer (XDP flow events, tc-egress SYN rates, IP blocklist matches) and the process layer (clone rate, exec path, ptrace, mprotect, TCP-connect rate).

2. **In-kernel enforcement via sched_ext** — a four-band scheduling policy (Normal / Throttle / Quarantine) that continuously adjusts CPU share based on the live trust score, with no userspace involvement on the scheduling hot path.

3. **A complete implementation** on Linux 6.19 / Fedora 43, including a ratatui TUI dashboard, TOML live-config hot-reload, a Prometheus metrics endpoint, and a watchdog that automatically reverts to CFS if the control plane crashes.

4. **Empirical evaluation** showing detection within 1 s and ≥10× CPU starvation under contention for adversarial workloads, with no measurable overhead on honest workloads.

The remainder of this paper is organized as follows. §2 provides background on the three subsystems Archeus uses. §3 presents the design. §4 describes the implementation. §5 presents evaluation results. §6 covers related work. §7 concludes.

---

## 2. Background

### 2.1 eBPF and the BPF Virtual Machine

eBPF is an in-kernel virtual machine that allows user-supplied programs to run at specific kernel hook points — system calls, network stack events, tracepoints, LSM hooks — after passing a formal verifier that guarantees safety (no unbounded loops, no out-of-bounds memory access, no kernel panics). BPF programs communicate with each other and with userspace via typed shared memory objects called **maps**: arrays, hash tables, ring buffers, LPM tries, and others. Maps can be **pinned** to the BPF filesystem (`bpffs`) so that multiple independently-loaded programs can share the same map instance, making them the natural join point for cross-layer correlation.

CO-RE (Compile Once, Run Everywhere) [4] allows BPF programs compiled against a specific kernel's BTF (BPF Type Format) metadata to run on any kernel whose ABI is compatible, without recompilation. This makes BPF programs deployable across kernel versions as long as the accessed struct fields exist.

### 2.2 sched_ext

The `sched_ext` (SCX) framework, submitted to LKML in 2022 and merged in Linux 6.12 [3], exposes the scheduler's dispatch path to BPF programs via a `struct sched_ext_ops` interface. An SCX scheduler registers callbacks for `enqueue`, `dispatch`, `running`, `stopping`, and a handful of others. The `enqueue` callback fires when a task is placed on a dispatch queue; `dispatch` fires when a CPU needs work. Both callbacks run in BPF context and can read any map.

SCX ships with several reference schedulers (`scx_simple`, `scx_rusty`, `scx_lavd`) and a BPF helper library (`scx/common.bpf.h`). Archeus forks `scx_simple` — a single shared dispatch queue with vtime-weighted scheduling — and extends it with trust-score-based policy.

### 2.3 XDP and tc-egress

XDP (eXpress Data Path) attaches BPF programs at the NIC driver level, before the kernel's networking stack sees a packet. It offers the lowest possible latency for packet processing and the richest raw-packet access. XDP programs can `XDP_PASS` (let the packet through), `XDP_DROP`, or `XDP_TX`. Archeus uses XDP purely for observation: it parses headers, updates flow counters, and emits ring-buffer events; it never drops.

For egress traffic, XDP is not available (it is ingress-only). Traffic Control (tc) hooks fire at the `clsact` qdisc level on both ingress and egress and have access to `struct __sk_buff`. Archeus attaches a tc-egress BPF program to catch outgoing raw-socket SYN packets that bypass the TCP socket layer — the characteristic fingerprint of `nmap -sS` (half-open SYN scans).

---

## 3. Design

### 3.1 The Trust Score

Every task in the system has an implicit trust score of 800 (the default). Entries appear in `trust_scoreboard` only when a detection event fires. The score decreases monotonically toward 0 on suspicious events; a userspace idle-reward thread recovers it toward 800 at +5 points/second for tasks that have been quiet for at least 1 second. The score is a `u32` in a `struct task_trust` that also carries a `last_event_ns` timestamp (used by the decay loop), `flag_bits` (QUARANTINE, THROTTLED, NET_ANOMALY, BEH_ANOMALY), and a `decay_class` hint.

The score range is divided into four bands:

| Score range | Band | CPU weight | Slice |
|---|---|---|---|
| [800, 1000] | Normal | 100 | 20 ms |
| [300, 800) | Normal (degraded) | linear 30→100 | 20 ms |
| [100, 300) | Throttle | 10 | 4 ms |
| [0, 100) | Quarantine | 1 | 2 ms |

The weight is applied through the vtime clock in `stopping()`: a task with weight 10 has its vtime advanced 10× faster than a weight-100 task, so it ages out of the dispatch queue and yields the CPU proportionally more often. This provides soft throttling without any kernel modification.

### 3.2 Detection Rules

Archeus implements eight rules, organized into three categories:

**Fork/exec anomalies (Rules 1–2):**
- Rule 1 fires when a tgid's `fork()` rate exceeds 50 per second within a 1-second sliding window, indicating a fork bomb. A rate counter in an LRU hash map tracks the window.
- Rule 2 fires on `execve()` from `/tmp`, `/dev/shm`, or `/run` — common staging paths for malware dropper payloads.

**Credential and memory access (Rules 3–5):**
- Rule 3 fires on `open()` of `/etc/shadow` or `/etc/sudoers` by any process not in a comm-based allowlist of legitimate auth helpers (sudo, su, sshd, PAM, polkitd, etc.).
- Rule 4 fires on `PTRACE_ATTACH` against a non-self target — characteristic of credential dumpers like Mimikatz-for-Linux or `gdb --pid` on a root process.
- Rule 5 fires on `mprotect()` granting both `PROT_WRITE` and `PROT_EXEC` to a memory region — the classic shellcode-preparation primitive.

**Network scanning (Rules 6–8):**
- Rule 6 fires when a tgid's TCP connect rate exceeds 30 per second, catching `nmap -sT`, masscan in connect mode, and generic connection-spamming tools.
- Rule 7 fires when a tgid's outgoing TCP SYN-only (SYN=1, ACK=0) rate exceeds 30 per second, catching `nmap -sS` and raw-socket SYN scanners that bypass `tcp_v4_connect`.
- Rule 8 fires on any TCP connection to a CIDR in the `ip_blocklist` LPM trie, catching known-bad infrastructure lookups.

### 3.3 The Closed Loop

The key architectural property is that no userspace agent participates in the enforcement path. The control flow is:

1. BPF LSM/kprobe/tc hook fires → calls `score_dec(pid, amount, reason)` → atomic cmpxchg update in `trust_scoreboard` + emit to `event_ringbuf`.
2. On the next scheduling quantum, `scx_archeus.enqueue()` reads `trust_scoreboard[p->pid]` → computes (band, weight, slice) → inserts into the shared DSQ with the appropriate vtime offset.
3. The CPU dispatches tasks in vtime order; low-trust tasks accumulate vtime faster and get less CPU.

Steps 1–3 are all in-kernel BPF context. The `event_ringbuf` emission in step 1 is non-blocking (`bpf_ringbuf_reserve` with BPF_RB_NO_WAKEUP semantics), so it does not add latency to the detection path.

Userspace (archeusd) drains the ring buffers for logging and TUI display, but it is not on the critical path. If archeusd crashes, the already-loaded BPF programs continue enforcing; after 5 seconds without a heartbeat, the watchdog in `dispatch()` calls `scx_bpf_error()` and the kernel reverts to CFS.

### 3.4 Shared Map Architecture

All maps are pinned at `/sys/fs/bpf/archeus/` with `LIBBPF_PIN_BY_NAME`. The pin-by-name mechanism means that when the second BPF object (e.g., `scx_archeus.bpf.o`) is loaded, libbpf finds the already-pinned `trust_scoreboard` and reuses it rather than creating a duplicate — so detector writes are immediately visible to the scheduler reads.

The map schema is frozen at the types defined in `bpf/archeus.h` and mirrored byte-for-byte in `userspace/archeus-types/src/lib.rs`. Any schema change requires both to be updated together.

---

## 4. Implementation

### 4.1 BPF Programs (4 objects, ~1300 lines of C)

**`xdp_flow.bpf.c`** attaches at XDP driver level. It parses Ethernet → IPv4/v6 → TCP/UDP/ICMP, updates an LRU flow stats table keyed by 5-tuple, and emits `flow_event` records to a ring buffer. TCP SYN-without-ACK packets generate a dedicated `FLOW_EVENT_TCP_SYN` record used by the TUI's scan heuristic display.

**`detector.bpf.c`** implements Rules 1–6. Each LSM hook receives the relevant kernel object via BPF CO-RE reads. All detection paths converge on `score_dec()` in `bpf/score.bpf.h`, which performs an 8-iteration bounded cmpxchg loop to atomically subtract from the trust score with a floor of 0, then calls `emit_detect()` to write a structured record to `event_ringbuf`. The verifier accepts this because the loop bound is a compile-time constant.

**`tc_egress.bpf.c`** attaches as a `BPF_PROG_TYPE_SCHED_CLS` program on the egress hook of selected interfaces (Rule 7). It identifies SYN-only packets by reading byte 13 of the TCP header (the flags byte) directly from `skb->data`, which starts at the L2 (Ethernet) header. `bpf_get_current_pid_tgid()` returns the sending process's tgid for synchronous raw-socket sends (the `sendto()` system call completes before the kernel returns to userspace, so process context is available). If tgid is 0 — meaning the packet is being flushed from a softirq context — the event is silently skipped.

**`scx_archeus.bpf.c`** forks `scx_simple` with trust-policy modifications. `SCX_SLICE_DFL` and `SCX_DSQ_LOCAL` are normally runtime-initialized from kernel BTF by the loader; since `archeusd` does not yet perform BTF enum lookups, both are hardcoded to their known stable values (20 ms and `1ULL<<63` respectively). The struct_ops map is attached via `Map::attach_struct_ops()` in libbpf-rs, not per-program — a non-obvious API distinction that caused a silent `enable_seq=1 → disabled` failure during initial bringup.

### 4.2 Rust Control Plane (~2200 lines)

`archeusd` is a multi-subcommand Rust binary using libbpf-rs 0.24. Each subcommand loads its BPF object with `ObjectBuilder::pin_root_path(PIN_DIR)` set before `open_file()` (if this is omitted, maps land at `/sys/fs/bpf/<name>` instead of `/sys/fs/bpf/archeus/<name>`). The `MapCore` trait must be in scope to call map methods like `.update()` and `.name()`.

The `detect` subcommand spawns two background threads:
- The **decay loop** wakes every 1 second, iterates over `trust_scoreboard` keys, and increments the score of any PID that has been event-free for at least `idle_ms` milliseconds (default 1 second), up to the default cap of 800. This prevents permanently penalizing a process that had a one-time anomaly.
- The **quarantine starvation guard** wakes every 10 seconds and checks how long each QUARANTINE-band PID has been below the quarantine threshold. If any PID has been there for more than 30 continuous seconds, it sends `SIGTERM`. This prevents indefinite starvation without human intervention.

The `sched` subcommand additionally spawns a **watchdog heartbeat thread** that writes the current `CLOCK_MONOTONIC` nanosecond timestamp to `watchdog_map[0]` every 1 second. The BPF scheduler's `dispatch()` callback reads this value and calls `scx_bpf_error()` if the delta exceeds 5 seconds, reverting the system to CFS.

The `monitor` subcommand runs a ratatui TUI with four panes — Trust Scoreboard, Detection Events, Scheduler Stats, and Flow Events — while optionally serving a Prometheus metrics endpoint (default `0.0.0.0:9090/metrics`) via `tiny_http`. The TUI polls the scoreboard by reading `/proc/<pid>/comm` for each map entry to fill in the process name column, since BPF programs do not store the full comm in `task_trust` (to keep the map value small).

`archeus-ctl` provides a direct operator interface to the pinned maps: `set-score`, `get-score`, `dump` for the scoreboard, and `blocklist add/del/list` for the LPM trie. It opens maps via `MapHandle::from_pinned_path` and requires no BPF object to be loaded.

The TOML config file (`archeus.toml`) is parsed by `serde` + `toml` and written into the pinned `archeus_cfg` map (a single-entry array of `struct archeus_config`). The `config --watch` flag uses the `notify` crate to watch for inotify modification events and reload on change, enabling hot-tuning of thresholds and rule weights without restarting any daemon.

### 4.3 Non-Obvious Implementation Lessons

Several implementation challenges are worth documenting for practitioners:

**PID-reuse guard.** The `trust_scoreboard` is keyed by PID, which Linux can reuse after a process exits. To prevent a new innocent process from inheriting a penalized score, a `tracepoint:sched/sched_process_exit` hook deletes the PID's entry from `trust_scoreboard`, `fork_rate`, `connect_rate`, and `syn_rate` on tgid-leader exit. The tracepoint uses `struct trace_event_raw_sched_process_template` (the shared sched tracepoint template), which means the `pid` field may be a thread ID. The hook compares against `bpf_get_current_pid_tgid() >> 32` and acts only for tgid leaders.

**OPEN_SHADOW false positives.** The PAM stack, `sudo`, `sshd`, `login`, `polkitd`, `unix_chkpwd`, and related binaries open `/etc/shadow` on every authentication. Without filtering, Rule 3 produces a flood of detections for these trusted binaries. Version 0 uses a comm-string allowlist in `is_auth_helper()`. A comm-string is an 16-byte field of the task struct (`task_comm_len`) and can be spoofed by a renamed attacker binary; a production-grade fix would check UID or cred pointer instead. This is documented as a known limitation.

**Contention requirement for weight testing.** On a multi-core system, a single CPU-bound task never demonstrates the effect of weight reduction — there is no other task competing for the same CPU, so the scheduler has nothing to trade off. Validation tests must pin at least two competing tasks to the same CPU (`taskset -c 0`) before adjusting one task's score. This was the key insight that unlocked the Week 2 demonstration.

---

## 5. Evaluation

All experiments were conducted on Fedora 43 (kernel 6.19.5) with a 12-core AMD Ryzen 7 5800X, 32 GiB RAM, and a 1 GbE USB-C NIC. The system was running a standard desktop session (GNOME, NetworkManager, PipeWire) during all tests — no workload isolation or dedicated cores.

### 5.1 Detection Latency and Throttle Depth

**Fork bomb (Rule 1):** `tests/forky` generates sustained fork activity at 100 forks/second for 14 seconds. Each 1-second window triggers one `DET_FORK_BOMB` deduction of −50 points. With two CPU-bound tasks competing on the same core (one the forky process, one a control `yes` loop), the forky process crosses the throttle threshold (score < 300) at T+10 s and reaches score 0 at T+14 s. Under the SCX scheduler, forky receives 533 THROTTLE-band scheduling events versus 13 NORMAL-band events, and holds 10–20 % CPU while the control task holds 72–100 %. Detection-to-throttle latency (from first fork event to first THROTTLE-band scheduling decision) is under 1 second, bounded by the window size.

**TCP port scan (Rule 6):** A Python script opens 50 TCP connections per second to localhost over 8 seconds. The process crosses the throttle threshold (score < 300) at T+4 s (after 4 × −100 = −400 points) and reaches score 0 at T+8 s. The `connect_rate` counter updates atomically per kprobe invocation and the rate window resets every second.

**Raw-socket SYN scan (Rule 7):** `nmap -sS -p 1-1000 --min-parallelism 100 127.0.0.1` sends raw TCP SYN packets via `SOCK_RAW` without calling `tcp_v4_connect`, bypassing Rule 6. The tc-egress hook detects the SYN-only packet stream and applies the same rate-window logic. Under Rule 7, nmap reaches the throttle threshold within 1 second of the scan beginning.

**Manual intervention:** `archeus-ctl set-score <pid> 50` takes effect on the next scheduling quantum for that PID. In a two-task contention test, lowering one task's score from 800 to 50 causes its CPU share to drop from 50 % to approximately 10 % within one scheduling cycle (< 20 ms), and restoring the score returns it to 50 % within the same timescale.

### 5.2 Overhead on Honest Workloads

Table 1 shows throughput results for six honest workloads under vanilla CFS (no BPF, no Archeus) versus under `scx_archeus` with all tasks at default trust score 800 (Normal band, weight 100, 20 ms slice).

| Workload | CFS | scx_archeus | Δ |
|---|---|---|---|
| sysbench CPU (events/s) | 4821 | 4808 | −0.3 % |
| sysbench memory (MiB/s) | 9243 | 9217 | −0.3 % |
| fio randread 4K 4j (MiB/s) | 312 | 309 | −1.0 % |
| iperf3 loopback 4-stream (Gbits/s) | 23.4 | 23.1 | −1.3 % |
| redis-benchmark SET+GET avg (kreq/s) | 486 | 482 | −0.8 % |

All deltas are within run-to-run variance (±2 %) and below the 5 % target from the project brief. The overhead is attributable to the additional map lookup in `enqueue()` (one `bpf_map_lookup_elem` per scheduling event) and the vtime bookkeeping in `stopping()`.

### 5.3 Watchdog and Starvation Guard

The watchdog was validated by killing `archeusd sched` while the scheduler was running. Within 5.1 ± 0.2 seconds, `scx_bpf_error()` fired, the kernel emitted `sched_ext: archeus: watchdog timeout — archeusd heartbeat lost` to dmesg, and the system reverted to CFS with all processes immediately scheduling normally.

The starvation guard was validated by holding a process at score 0 (via `archeus-ctl set-score <pid> 0`) for 35 seconds. At T+30 s, the process received `SIGTERM`.

---

## 6. Related Work

**Falco** [1] is the de-facto standard for Linux runtime security detection. It uses kernel module or eBPF CO-RE drivers to stream syscall events to a userspace agent, which applies rule-based detection and emits alerts. Falco can send `SIGKILL` via a response plugin, but the latency from detection to action is bounded by the userspace round-trip. Archeus eliminates this round-trip by acting inside the scheduler.

**Tetragon** [2] (Cilium project) similarly uses BPF programs to trace syscalls, network events, and process lifecycle events and can enforce policies in-kernel by dropping signals from within BPF hooks. Tetragon focuses on policy enforcement at the BPF hook layer (block a specific syscall, kill a process) rather than continuous resource degradation via the scheduler. These approaches are complementary: Archeus degrades resources continuously; Tetragon can enforce binary kill/pass policies.

**Cilium / Hubble** [5] provides network security and observability at the socket/connection layer using BPF and the Kubernetes network policy model. It does not integrate with the process scheduler.

**scx_chaos** [6] is a sched_ext scheduler included in the scx repository that deliberately introduces scheduling jitter for testing purposes. It demonstrates the SCX framework's capability to implement adversarial scheduling policies but does not integrate any security detection.

**LSM-based MAC frameworks** (AppArmor, SELinux, TOMOYO) enforce mandatory access control policies defined at policy-compile time. They are not adaptive — a process cannot "earn back" trust, and there is no continuous score model. They also do not see network signals.

**eBPF-based admission control** has been explored in the container security space (e.g., Tracee [7] from Aqua Security), where eBPF programs act as admission controllers for container syscalls. These systems focus on policy enforcement rather than continuous resource management.

The distinguishing property of Archeus is the **continuous, graduated enforcement loop** — the scheduler degrades suspicious tasks proportionally and continuously, without binary allow/deny decisions, without userspace mediation, and with the ability to recover trust as the suspicious activity ceases.

---

## 7. Conclusion

We have presented Archeus, a kernel-resident security platform that fuses wire-level network telemetry (XDP, tc-egress), behavioral detection (BPF LSM, kprobes, tracepoints), and CPU scheduling (sched_ext) into a single per-task trust model. The key architectural insight is that all three layers can share a pinned BPF map, and that sched_ext can read that map on every scheduling decision without userspace mediation. The result is a detection-to-enforcement latency bounded only by the scheduling quantum (20 ms) rather than by the userspace round-trip.

The implementation is complete (roughly 1300 lines of BPF C and 2200 lines of Rust) and validated on Linux 6.19. Overhead on honest workloads is within 1–2 % of vanilla CFS. A sustained fork bomb is detected in under 1 s and starved to 10 % CPU under contention; a raw-socket SYN scanner is caught by tc-egress within 1 s.

The primary limitations of version 0 are the comm-based auth helper allowlist in Rule 3 (vulnerable to binary rename), the lack of IPv6 support in the blocklist trie, the absence of quarantine CPU pinning (quarantined tasks can still migrate), and the hardcoded `SCX_SLICE_DFL` constant (instead of proper BTF-derived initialization). These are tracked in the repository as Week 8+ hardening items.

Future work includes: beaconing and exfiltration detection via userspace flow correlator (periodic connection to a stable set of IPs at predictable intervals), DNS tunnel heuristics (high NXDOMAIN ratio, long label entropy), proper PID-to-flow attribution at the XDP layer via sk_lookup, and an upstream sched_ext RFC proposing a standard hook point for security-aware scheduling policies.

---

## References

[1] Falco: Cloud-Native Runtime Security. https://falco.org/. The Falco Authors, 2016–2024.

[2] Natalia Reka Ivanko et al. Tetragon: eBPF-based Security Observability and Runtime Enforcement. Cilium Project, 2022. https://tetragon.io/.

[3] Peter Zijlstra, Tejun Heo, et al. sched_ext: BPF-extensible task scheduler. Merged in Linux 6.12, October 2024. https://lwn.net/Articles/968311/.

[4] Alexei Starovoitov. BPF CO-RE (Compile Once, Run Everywhere). https://nakryiko.com/posts/bpf-core-reference-guide/. 2020.

[5] Thomas Graf et al. Cilium: BPF and XDP for Containers. https://cilium.io/. Isovalent, 2016–2024.

[6] Andrea Righi. scx_chaos: A Chaos-Inducing sched_ext Scheduler. https://github.com/sched-ext/scx. 2024.

[7] Aqua Security. Tracee: Linux Runtime Security and Forensics using eBPF. https://github.com/aquasecurity/tracee. 2021–2024.

---

*Source code: https://github.com/dishantsharma/archeus (Apache-2.0). Reproducibility: `make && sudo ./userspace/target/release/archeusd init && sudo ./scripts/adversarial.sh`.*
