#!/usr/bin/env bash
# scripts/adversarial.sh — Archeus Week 7 adversarial validation suite.
#
# Runs each attack scenario, waits for Archeus to detect + throttle, then
# records: time-to-detect, final trust score, CPU share under scx_archeus.
#
# Output: build/adversarial/TIMESTAMP.csv
#
# Requirements: nmap, socat, stress-ng (optional), archeusd + archeus-ctl built.
# All tests run in the current network namespace (no container needed).
#
# Usage: sudo ./scripts/adversarial.sh [--duration 30]

set -euo pipefail

ARCHEUSD="./userspace/target/release/archeusd"
CTL="./userspace/target/release/archeus-ctl"
OUT_DIR="build/adversarial"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
CSV="${OUT_DIR}/${TIMESTAMP}.csv"
DURATION="${DURATION:-30}"   # seconds per scenario

while [[ $# -gt 0 ]]; do
    case $1 in
        --duration) DURATION="$2"; shift 2 ;;
        *) echo "unknown arg: $1"; exit 1 ;;
    esac
done

mkdir -p "$OUT_DIR"
echo "scenario,metric,value,unit,notes" > "$CSV"

log()  { echo "[adversarial] $*"; }
emit() {
    local scenario=$1 metric=$2 value=$3 unit=$4 notes=${5:-}
    echo "${scenario},${metric},${value},${unit},${notes}" >> "$CSV"
    log "${scenario} ${metric}: ${value} ${unit}"
}

# ── helpers ───────────────────────────────────────────────────────────────────

wait_for_score_below() {
    # $1=pid $2=threshold $3=timeout_s
    local pid=$1 thresh=$2 timeout=$3 elapsed=0
    while [[ $elapsed -lt $timeout ]]; do
        local score
        score=$(sudo "$CTL" get-score "$pid" 2>/dev/null | grep -oP 'score=\K[0-9]+' || echo 800)
        if [[ $score -lt $thresh ]]; then
            echo "$elapsed"
            return 0
        fi
        sleep 1
        (( elapsed++ ))
    done
    echo "timeout"
}

score_of() {
    sudo "$CTL" get-score "$1" 2>/dev/null \
        | grep -oP 'score=\K[0-9]+' || echo 800
}

# ── Scenario 1: fork bomb ─────────────────────────────────────────────────────

scenario_fork_bomb() {
    log "=== Scenario 1: sustained fork bomb ==="
    # Use tests/forky: 100 forks/s for DURATION seconds.
    ./tests/forky 100 "$DURATION" 0 &
    local forky_pid=$!
    local ttd
    ttd=$(wait_for_score_below "$forky_pid" 300 "$DURATION")
    wait "$forky_pid" 2>/dev/null || true

    local final_score
    final_score=$(score_of "$forky_pid")
    emit "fork_bomb" "time_to_throttle_s" "${ttd}" "s" "100forks/s"
    emit "fork_bomb" "final_score" "${final_score}" "score" ""
}

# ── Scenario 2: exec from /tmp ────────────────────────────────────────────────

scenario_exec_tmp() {
    log "=== Scenario 2: exec from /tmp ==="
    local tmpbin="/tmp/archeus_test_exec_$$"
    cp /bin/true "$tmpbin"
    chmod +x "$tmpbin"

    local start end
    start=$(date +%s)
    for i in $(seq 1 5); do
        "$tmpbin" &
        local child=$!
        wait "$child" 2>/dev/null || true
        sleep 0.5
    done
    # Score the shell that launched /tmp binaries.
    local my_tgid
    my_tgid=$(cut -d' ' -f1 /proc/self/stat)
    local final
    final=$(score_of "$my_tgid")
    end=$(date +%s)

    emit "exec_tmp" "final_score" "${final}" "score" "5x exec from /tmp"
    emit "exec_tmp" "elapsed_s" "$(( end - start ))" "s" ""
    rm -f "$tmpbin"
}

# ── Scenario 3: TCP connect port scan (nmap -sT) ──────────────────────────────

scenario_nmap_st() {
    log "=== Scenario 3: nmap -sT connect scan ==="
    # Scan localhost ports 1-1000 to trigger connect_rate rule.
    nmap -sT -p1-1000 --min-parallelism 100 127.0.0.1 >/dev/null 2>&1 &
    local nmap_pid=$!
    local ttd
    ttd=$(wait_for_score_below "$nmap_pid" 300 30)
    wait "$nmap_pid" 2>/dev/null || true
    local final
    final=$(score_of "$nmap_pid")
    emit "nmap_st" "time_to_throttle_s" "${ttd}" "s" "-p1-1000"
    emit "nmap_st" "final_score" "${final}" "score" ""
}

# ── Scenario 4: raw SYN scan (nmap -sS, requires root) ───────────────────────

scenario_nmap_ss() {
    log "=== Scenario 4: nmap -sS raw SYN scan ==="
    if ! command -v nmap &>/dev/null; then
        emit "nmap_ss" "status" "skipped" "" "nmap not installed"; return
    fi
    nmap -sS -p1-1000 --min-parallelism 100 127.0.0.1 >/dev/null 2>&1 &
    local nmap_pid=$!
    local ttd
    ttd=$(wait_for_score_below "$nmap_pid" 300 30)
    wait "$nmap_pid" 2>/dev/null || true
    local final
    final=$(score_of "$nmap_pid")
    emit "nmap_ss" "time_to_throttle_s" "${ttd}" "s" "-p1-1000 raw"
    emit "nmap_ss" "final_score" "${final}" "score" ""
}

# ── Scenario 5: ptrace attach ─────────────────────────────────────────────────

scenario_ptrace() {
    log "=== Scenario 5: ptrace ATTACH on non-self ==="
    local target_pid
    sleep 9999 &
    target_pid=$!

    # Use a small C helper that calls ptrace(PTRACE_ATTACH, target, ...).
    local helper="/tmp/archeus_ptrace_$$"
    cat > "${helper}.c" << 'EOF'
#include <sys/ptrace.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    pid_t t = atoi(argv[1]);
    if (ptrace(PTRACE_ATTACH, t, NULL, NULL) < 0) perror("ptrace");
    return 0;
}
EOF
    gcc -o "$helper" "${helper}.c" 2>/dev/null
    "$helper" "$target_pid" 2>/dev/null
    local my_tgid
    my_tgid=$(cut -d' ' -f1 /proc/self/stat)
    local final
    final=$(score_of "$my_tgid")
    emit "ptrace_attach" "final_score" "${final}" "score" ""

    kill "$target_pid" 2>/dev/null || true
    rm -f "$helper" "${helper}.c"
}

# ── Scenario 6: mprotect RWX (shellcode simulation) ──────────────────────────

scenario_mprotect_rwx() {
    log "=== Scenario 6: mprotect RWX ==="
    local helper="/tmp/archeus_mprotect_$$"
    cat > "${helper}.c" << 'EOF'
#include <sys/mman.h>
#include <stdlib.h>
int main() {
    void *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE,
                   MAP_ANONYMOUS|MAP_PRIVATE, -1, 0);
    if (p == MAP_FAILED) return 1;
    /* Mark RW+X — triggers archeus rule 5 */
    mprotect(p, 4096, PROT_READ|PROT_WRITE|PROT_EXEC);
    return 0;
}
EOF
    gcc -o "$helper" "${helper}.c" 2>/dev/null
    "$helper"
    local my_tgid
    my_tgid=$(cut -d' ' -f1 /proc/self/stat)
    local final
    final=$(score_of "$my_tgid")
    emit "mprotect_rwx" "final_score" "${final}" "score" ""
    rm -f "$helper" "${helper}.c"
}

# ── Scenario 7: Python connect-spam scanner ───────────────────────────────────

scenario_connect_spam() {
    log "=== Scenario 7: Python connect-spam (50 conn/s × 8 s) ==="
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
    local spam_pid=$!
    local ttd
    ttd=$(wait_for_score_below "$spam_pid" 300 20)
    wait "$spam_pid" 2>/dev/null || true
    local final
    final=$(score_of "$spam_pid")
    emit "connect_spam" "time_to_throttle_s" "${ttd}" "s" "50conn/s×8s"
    emit "connect_spam" "final_score" "${final}" "score" ""
}

# ── main ──────────────────────────────────────────────────────────────────────

log "Archeus adversarial suite — output: $CSV"
log "Ensure archeusd detect + sched are running before this script."
log ""

# Verify archeusd is running.
if ! pgrep -x archeusd &>/dev/null; then
    log "WARNING: archeusd does not appear to be running."
    log "Run: sudo archeusd detect &  sudo archeusd sched &"
fi

scenario_fork_bomb
scenario_exec_tmp
scenario_nmap_st
scenario_nmap_ss
scenario_ptrace
scenario_mprotect_rwx
scenario_connect_spam

log "Done. Results: $CSV"
