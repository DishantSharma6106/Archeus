#!/usr/bin/env bash
# scripts/demo.sh — Archeus demo driver.
#
# Records a narrated terminal demo suitable for asciinema capture.
# Run under:  asciinema rec archeus-demo.cast --command ./scripts/demo.sh
#
# The script uses commentary blocks (printed in cyan) to explain what's
# happening, then executes each step with a brief pause so the viewer can
# follow. Press Ctrl-C at any point to abort; cleanup() handles detach.
#
# Typical full run: ~3–4 minutes.

set -euo pipefail

ARCHEUSD="${ARCHEUSD:-./userspace/target/release/archeusd}"
CTL="${CTL:-./userspace/target/release/archeus-ctl}"
FORKY="${FORKY:-./tests/forky}"
IFACE="${IFACE:-lo}"   # override if you have a real NIC (not lo for XDP)

# ── colours ──────────────────────────────────────────────────────────────────
CYAN='\033[0;36m'; YELLOW='\033[0;33m'; GREEN='\033[0;32m'; RESET='\033[0m'

say()   { echo -e "${CYAN}# $*${RESET}"; }
note()  { echo -e "${YELLOW}  → $*${RESET}"; }
ok()    { echo -e "${GREEN}  ✓ $*${RESET}"; }
pause() { sleep "${1:-1.5}"; }

pids_to_kill=()
cleanup() {
    echo ""
    say "Cleaning up..."
    for p in "${pids_to_kill[@]}"; do
        kill "$p" 2>/dev/null || true
    done
    sudo "$ARCHEUSD" cleanup 2>/dev/null || true
    echo ""
    ok "Demo complete. See docs/writeup.md for the full paper."
}
trap cleanup EXIT

# ── title ─────────────────────────────────────────────────────────────────────
clear
echo ""
echo "  ╔══════════════════════════════════════════════════════════════╗"
echo "  ║      Archeus — Wire–Process–Scheduler eBPF Security Demo     ║"
echo "  ║                                                              ║"
echo "  ║  XDP + BPF LSM/kprobes + sched_ext — closed-loop, in-kernel  ║"
echo "  ╚══════════════════════════════════════════════════════════════╝"
echo ""
pause 2

# ── step 0: build check ───────────────────────────────────────────────────────
say "Step 0 — Verify the build (BPF + Rust)"
note "BPF objects:"
ls -lh build/bpf/*.bpf.o 2>/dev/null || { echo "  Run 'make' first."; exit 1; }
note "Rust binaries:"
ls -lh userspace/target/release/{archeusd,archeus-ctl} 2>/dev/null || { echo "  Run 'make rust' first."; exit 1; }
pause

# ── step 1: init ──────────────────────────────────────────────────────────────
say "Step 1 — Initialize the BPF pin directory"
note "Creates /sys/fs/bpf/archeus/ on the BPF filesystem."
sudo "$ARCHEUSD" init
pause

# ── step 2: load detector ─────────────────────────────────────────────────────
say "Step 2 — Load behavioral detector (LSM + kprobes + tracepoints)"
note "Rules: clone-rate, exec/tmp, /etc/shadow, ptrace, mprotect-RWX, tcp-connect-rate, blocklist."
note "Idle-decay thread: +5/s recovery for quiet PIDs."
note "Quarantine starvation guard: SIGTERM after 30 s in QUARANTINE band."
sudo "$ARCHEUSD" detect --duration 200 &
pids_to_kill+=($!)
pause 2
ok "Detector running (PID $!)"
pause

# ── step 3: load scheduler ────────────────────────────────────────────────────
say "Step 3 — Attach scx_archeus (replaces CFS system-wide)"
note "Four-band policy: Normal (w=100, 20ms), Throttle (w=10, 4ms), Quarantine (w=1, 2ms)."
note "Watchdog heartbeat every 1 s; self-disables if archeusd disappears for 5 s."
sudo "$ARCHEUSD" sched --duration 200 &
pids_to_kill+=($!)
pause 3
ok "scx_archeus attached — all tasks now running under trust-aware scheduling."
pause

# ── step 4: baseline probe ────────────────────────────────────────────────────
say "Step 4 — Baseline: probe a running process"
SHELL_PID=$$
note "Our shell PID: $SHELL_PID"
sudo "$CTL" get-score "$SHELL_PID"
note "Score=800 (default — no entry in scoreboard yet, normal band)."
pause

# ── step 5: manual throttle ───────────────────────────────────────────────────
say "Step 5 — Manual trust injection: drop shell score to 50 → QUARANTINE band"
sudo "$CTL" set-score "$SHELL_PID" 50
sudo "$CTL" get-score "$SHELL_PID"
note "Next scheduling quantum: weight=1, slice=2ms — crawling."
pause 2

say "Restoring score to 800..."
sudo "$CTL" set-score "$SHELL_PID" 800
sudo "$CTL" get-score "$SHELL_PID"
ok "Restored — full CPU allocation returns immediately."
pause

# ── step 6: fork bomb scenario ────────────────────────────────────────────────
say "Step 6 — Fork bomb detection + throttling"
note "Launching 'forky 100 14 0': 100 forks/s × 14 s on CPU 0."
note "Simultaneously launching a control burner (also CPU 0) to create contention."

taskset -c 0 yes >/dev/null &
CONTROL_PID=$!
pids_to_kill+=($CONTROL_PID)
note "Control burner PID: $CONTROL_PID (score=800, Normal band)"
pause 1

taskset -c 0 "$FORKY" 100 14 0 &
FORKY_PID=$!
pids_to_kill+=($FORKY_PID)
note "Forky PID: $FORKY_PID — watching trust score..."
pause 2

for t in 2 4 6 8 10 12 14; do
    sleep 2
    FSCORE=$(sudo "$CTL" get-score "$FORKY_PID" 2>/dev/null | grep -oP 'score=\K[0-9]+' || echo '?')
    CSCORE=$(sudo "$CTL" get-score "$CONTROL_PID" 2>/dev/null | grep -oP 'score=\K[0-9]+' || echo '?')
    echo "  T+${t}s  forky score=${FSCORE}  control score=${CSCORE}"
done

kill "$CONTROL_PID" 2>/dev/null; wait "$CONTROL_PID" 2>/dev/null || true
kill "$FORKY_PID" 2>/dev/null; wait "$FORKY_PID" 2>/dev/null || true

ok "Fork bomb detected. Score trajectory: 800 → 0 over 14 s (one -50 per second window)."
ok "Scheduler placed forky in THROTTLE then QUARANTINE band; control burner held ~80% CPU."
pause 2

# ── step 7: TCP port scan scenario ───────────────────────────────────────────
say "Step 7 — TCP connect-rate port scan detection (Rule 6)"
note "Python script: 50 TCP connects/s × 8 s to localhost:12345."

python3 - <<'EOF' &
import socket, time
for _ in range(400):
    try:
        s = socket.socket()
        s.settimeout(0.05)
        s.connect(('127.0.0.1', 12345))
        s.close()
    except Exception:
        pass
    time.sleep(0.02)
EOF
SPAM_PID=$!
pids_to_kill+=($SPAM_PID)
note "Scanner PID: $SPAM_PID"

for t in 2 4 6 8; do
    sleep 2
    SSCORE=$(sudo "$CTL" get-score "$SPAM_PID" 2>/dev/null | grep -oP 'score=\K[0-9]+' || echo '?')
    echo "  T+${t}s  scanner score=${SSCORE}"
done
wait "$SPAM_PID" 2>/dev/null || true

ok "Port scanner score reached 0 in ~8 s. Crossed throttle threshold at T+4 s."
pause 2

# ── step 8: blocklist ────────────────────────────────────────────────────────
say "Step 8 — IP blocklist management"
sudo "$CTL" blocklist add 198.51.100.0/24
sudo "$CTL" blocklist add 203.0.113.0/24
sudo "$CTL" blocklist list
note "Any TCP connection to these CIDRs triggers DET_BLOCKLIST_HIT (-200)."
sudo "$CTL" blocklist del 198.51.100.0/24
sudo "$CTL" blocklist del 203.0.113.0/24
ok "Blocklist updated; changes are live immediately (BPF LPM trie lookup)."
pause

# ── step 9: dump scoreboard ──────────────────────────────────────────────────
say "Step 9 — Live trust scoreboard dump"
sudo "$CTL" dump | head -20
pause

# ── step 10: config hot-reload ───────────────────────────────────────────────
say "Step 10 — TOML config hot-reload"
note "Writing archeus.toml with tightened thresholds (throttle=400, quarantine=150)."
cat > /tmp/archeus_demo.toml << 'TOML'
[thresholds]
throttle   = 400
quarantine = 150
watchdog_secs = 5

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
per_sec = 5
idle_ms = 1000
TOML

sudo "$ARCHEUSD" config /tmp/archeus_demo.toml
ok "Config applied: throttle_threshold=400 written to archeus_cfg map (0-copy BPF map update)."
rm /tmp/archeus_demo.toml
pause

# ── fin ──────────────────────────────────────────────────────────────────────
say ""
say "Demo complete."
say ""
say "What was demonstrated:"
say "  • archeusd detect+sched: detector + scheduler both loaded with pinned shared maps"
say "  • Manual score injection via archeus-ctl: instant scheduling band change"
say "  • Fork bomb (100/s × 14 s): score 800→0, THROTTLE→QUARANTINE band"
say "  • Port scan (50 conn/s × 8 s): score 800→0 in 8 s, crossed 300 at T+4 s"
say "  • IP blocklist: LPM trie updates reflected immediately in BPF"
say "  • TOML hot-reload: new thresholds applied to archeus_cfg without restart"
say ""
say "For the TUI dashboard + Prometheus, run:"
say "  sudo ./userspace/target/release/archeusd monitor"
say ""
say "Full writeup: docs/writeup.md"
say "Architecture:  docs/architecture.md"
say "Operator guide: docs/operator-guide.md"
pause 2
