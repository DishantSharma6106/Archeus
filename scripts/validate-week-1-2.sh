#!/usr/bin/env bash
# validate-week-1-2.sh — runtime validation for Archeus Weeks 1+2.
#
# Week 1 exit: XDP analyzer attaches to a real NIC and emits flow events.
# Week 2 exit: writing a low score into trust_scoreboard demonstrably starves
#              a cooperating CPU-burner task while scx_archeus is the active
#              scheduler.
#
# Designed for safety on a desktop:
#   - The scheduler runs for at most $SCHED_TIMEOUT seconds (kill -INT then
#     SIGKILL fallback). Even if something goes wrong, the kernel's scx
#     runnable-timeout watchdog ejects scx_archeus back to CFS in ~30 s.
#   - The CPU-burner is a plain `yes` pipeline — easy to nuke.
#   - We never write to anything outside /sys/fs/bpf/archeus/.
#
# Usage: sudo bash scripts/validate-week-1-2.sh <iface>
#   e.g. sudo bash scripts/validate-week-1-2.sh enp0s20f0u5c2
set -uo pipefail

IFACE="${1:-}"
SCHED_TIMEOUT="${SCHED_TIMEOUT:-20}"     # seconds the scheduler stays attached
FLOW_TIMEOUT="${FLOW_TIMEOUT:-8}"        # seconds we observe XDP traffic
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ARCHEUSD="$ROOT_DIR/userspace/target/release/archeusd"
ARCHEUSCTL="$ROOT_DIR/userspace/target/release/archeus-ctl"
PIN_DIR="/sys/fs/bpf/archeus"
LOG_DIR="$ROOT_DIR/build/validate"
mkdir -p "$LOG_DIR"

red()    { printf "\e[31m%s\e[0m\n" "$*"; }
green()  { printf "\e[32m%s\e[0m\n" "$*"; }
yellow() { printf "\e[33m%s\e[0m\n" "$*"; }
blue()   { printf "\e[34m%s\e[0m\n" "$*"; }

if [[ $EUID -ne 0 ]]; then
	red "must run as root (sudo)"; exit 1
fi
if [[ -z "$IFACE" ]]; then
	red "usage: sudo bash scripts/validate-week-1-2.sh <iface>"
	yellow "available interfaces:"
	ip -o link show | awk -F': ' '{print "  "$2}' | grep -v '^  lo$'
	exit 1
fi
if [[ "$IFACE" == "lo" ]]; then
	red "loopback rejected — XDP can't see lo (brief §7.8)"; exit 1
fi
[[ -x "$ARCHEUSD"   ]] || { red "missing $ARCHEUSD — run 'make rust' first"; exit 1; }
[[ -x "$ARCHEUSCTL" ]] || { red "missing $ARCHEUSCTL — run 'make rust' first"; exit 1; }
[[ -f "$ROOT_DIR/build/bpf/xdp_flow.bpf.o"   ]] || { red "missing build/bpf/xdp_flow.bpf.o — run 'make bpf'"; exit 1; }
[[ -f "$ROOT_DIR/build/bpf/scx_archeus.bpf.o" ]] || { red "missing build/bpf/scx_archeus.bpf.o — run 'make bpf'"; exit 1; }

cleanup() {
	set +e
	blue "[cleanup]"
	[[ -n "${SCHED_PID:-}" ]] && kill -INT "$SCHED_PID" 2>/dev/null
	[[ -n "${BURN_PID:-}"  ]] && kill -KILL "$BURN_PID" 2>/dev/null
	[[ -n "${FLOW_PID:-}"  ]] && kill -INT "$FLOW_PID"  2>/dev/null
	# Wait briefly for clean detach.
	sleep 1
	[[ -n "${SCHED_PID:-}" ]] && kill -KILL "$SCHED_PID" 2>/dev/null
	[[ -n "${FLOW_PID:-}"  ]] && kill -KILL "$FLOW_PID"  2>/dev/null
	# Detach lingering XDP via bpftool best-effort.
	bpftool net detach xdpgeneric dev "$IFACE" 2>/dev/null
	bpftool net detach xdp        dev "$IFACE" 2>/dev/null
	# Drop pinned maps so re-runs start clean.
	rm -rf "$PIN_DIR"
	wait 2>/dev/null
}
trap cleanup EXIT INT TERM

###############################################################################
# Step 0 — init
###############################################################################
blue "[step 0] archeusd init"
"$ARCHEUSD" init || { red "init failed"; exit 2; }
ls "$PIN_DIR" >/dev/null || { red "pin dir not created"; exit 2; }
green "  pin dir: $PIN_DIR ready"

###############################################################################
# Step 1 — Week 1: XDP flow analyzer must emit events
###############################################################################
blue "[step 1] attaching XDP flow analyzer to $IFACE for ${FLOW_TIMEOUT}s"
"$ARCHEUSD" flow --iface "$IFACE" >"$LOG_DIR/flow.log" 2>"$LOG_DIR/flow.err" &
FLOW_PID=$!
sleep 1
if ! kill -0 "$FLOW_PID" 2>/dev/null; then
	red "  archeusd flow died immediately — see $LOG_DIR/flow.err"
	tail -20 "$LOG_DIR/flow.err"
	exit 3
fi
# Generate some traffic so we don't depend on background chatter.
( for i in 1 2 3 4 5; do
    curl -s -m 2 https://1.1.1.1 -o /dev/null 2>/dev/null || true
    curl -s -m 2 https://8.8.8.8 -o /dev/null 2>/dev/null || true
    sleep 1
  done ) &
TRAFFIC_PID=$!
sleep "$FLOW_TIMEOUT"
kill -INT "$FLOW_PID" 2>/dev/null
wait "$FLOW_PID" 2>/dev/null
wait "$TRAFFIC_PID" 2>/dev/null
unset FLOW_PID

EVENT_COUNT=$(grep -cE "^(NEW|SYN|RST)" "$LOG_DIR/flow.log" || true)
if (( EVENT_COUNT == 0 )); then
	red "  Week 1 FAIL: no flow events emitted (log: $LOG_DIR/flow.log)"
	red "  stderr:"; tail -10 "$LOG_DIR/flow.err"
	exit 3
fi
green "  Week 1 PASS: $EVENT_COUNT flow events on $IFACE"
echo "    sample:"
head -5 "$LOG_DIR/flow.log" | sed 's/^/      /'

###############################################################################
# Step 2 — Week 2: trust map writes must reschedule a target PID
###############################################################################
blue "[step 2] starting CPU-burner task"
( yes >/dev/null ) &
BURN_PID=$!
disown $BURN_PID 2>/dev/null
sleep 0.3
if ! kill -0 "$BURN_PID" 2>/dev/null; then
	red "  could not spawn burner"; exit 4
fi
yellow "  burner pid=$BURN_PID"

# Baseline CPU% under CFS (no scheduler attached, no score set).
sleep 1
BASE_CPU=$(ps -o pid,pcpu= -p "$BURN_PID" | awk '{print $2}')
green "  baseline %CPU under CFS: ${BASE_CPU}"

blue "[step 3] attaching scx_archeus (timeout=${SCHED_TIMEOUT}s)"
yellow "  IMPORTANT: this REPLACES CFS as the active scheduler for ${SCHED_TIMEOUT}s."
yellow "  If anything goes wrong, the kernel will eject scx_archeus via the"
yellow "  runnable-timeout watchdog within ~30s and fall back to CFS."
"$ARCHEUSD" sched >"$LOG_DIR/sched.log" 2>"$LOG_DIR/sched.err" &
SCHED_PID=$!
sleep 2
if ! kill -0 "$SCHED_PID" 2>/dev/null; then
	red "  scheduler died immediately:"; tail -20 "$LOG_DIR/sched.err"
	exit 5
fi
# Confirm the scheduler is the active scx scheduler.
ACTIVE=$(cat /sys/kernel/sched_ext/root/ops 2>/dev/null || echo "<unavailable>")
green "  active scx scheduler: $ACTIVE"

blue "[step 4] writing low score (50) for burner pid=$BURN_PID"
"$ARCHEUSCTL" set-score "$BURN_PID" 50 || { red "set-score failed"; exit 6; }
"$ARCHEUSCTL" get-score "$BURN_PID"

# Let the throttle take effect; sched_ringbuf events should also flow.
sleep 4
THROTTLED_CPU=$(ps -o pid,pcpu= -p "$BURN_PID" | awk '{print $2}')
green "  throttled %CPU under scx_archeus: ${THROTTLED_CPU}"

# Restore.
blue "[step 5] restoring score to 800 and detaching scheduler"
"$ARCHEUSCTL" set-score "$BURN_PID" 800 || true
sleep 2
RESTORED_CPU=$(ps -o pid,pcpu= -p "$BURN_PID" | awk '{print $2}')
green "  restored %CPU under scx_archeus: ${RESTORED_CPU}"

# Detach scheduler.
kill -INT "$SCHED_PID" 2>/dev/null
( sleep 5 && kill -KILL "$SCHED_PID" 2>/dev/null ) &
wait "$SCHED_PID" 2>/dev/null
unset SCHED_PID

echo
echo "=================== sched_ringbuf tail ==================="
tail -10 "$LOG_DIR/sched.log" || true
echo "=========================================================="
echo

# Verdict.
awk -v base="$BASE_CPU" -v thr="$THROTTLED_CPU" -v res="$RESTORED_CPU" 'BEGIN{
	if (thr+0 == 0 && base+0 > 5) {
		printf("\033[32mWeek 2 PASS\033[0m: throttled %.1f%% (was %.1f%%, restored to %.1f%%)\n", thr, base, res);
		exit 0;
	}
	# Treat any >=2x slowdown as pass.
	if (base+0 > 0 && thr+0 < base/2) {
		printf("\033[32mWeek 2 PASS\033[0m: throttled %.1f%% < baseline %.1f%%/2 (restored %.1f%%)\n", thr, base, res);
		exit 0;
	}
	printf("\033[31mWeek 2 FAIL\033[0m: throttled %.1f%% baseline %.1f%% restored %.1f%% — burner did not slow\n", thr, base, res);
	exit 7;
}'
RC=$?

# burner cleanup is in trap.
exit $RC
