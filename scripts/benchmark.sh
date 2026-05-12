#!/usr/bin/env bash
# scripts/benchmark.sh — Archeus Week 7 honest benchmark suite.
#
# Measures the overhead Archeus imposes on real workloads by running each
# benchmark twice: once under vanilla CFS and once under scx_archeus (no
# synthetic load, all PIDs at default trust score 800 → NORMAL band).
#
# Results are written to build/bench/TIMESTAMP.csv for later plotting with
# scripts/plot_bench.py.
#
# Usage: sudo ./scripts/benchmark.sh [--iface eth0] [--skip-kernel-build]
#
# Requirements: fio, redis-server + redis-benchmark, sysbench, iperf3,
#   make, gcc (for kernel build test), numactl (optional).

set -euo pipefail

ARCHEUS_CTL="./userspace/target/release/archeus-ctl"
ARCHEUSD="./userspace/target/release/archeusd"
OBJ_DIR="./build/bpf"
OUT_DIR="build/bench"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
CSV="${OUT_DIR}/${TIMESTAMP}.csv"
IFACE="${IFACE:-lo}"        # override with --iface
SKIP_KERNEL="${SKIP_KERNEL:-0}"

# Parse args
while [[ $# -gt 0 ]]; do
    case $1 in
        --iface) IFACE="$2"; shift 2 ;;
        --skip-kernel-build) SKIP_KERNEL=1; shift ;;
        *) echo "unknown arg: $1"; exit 1 ;;
    esac
done

mkdir -p "$OUT_DIR"
echo "benchmark,mode,value,unit,extra" > "$CSV"

log() { echo "[bench] $*"; }

emit() {
    local bench=$1 mode=$2 value=$3 unit=$4 extra=${5:-}
    echo "${bench},${mode},${value},${unit},${extra}" >> "$CSV"
    log "${bench} [${mode}]: ${value} ${unit}"
}

# ── helpers ───────────────────────────────────────────────────────────────────

stop_archeus() {
    # Detach scheduler if running.
    pkill -x archeusd 2>/dev/null || true
    sleep 1
}

start_archeus_sched() {
    log "starting scx_archeus..."
    sudo "$ARCHEUSD" --obj-dir "$OBJ_DIR" sched &
    SCHED_PID=$!
    sleep 2   # let scheduler stabilise
}

# ── Workload 1: CPU throughput — sysbench CPU ─────────────────────────────────

bench_sysbench_cpu() {
    local mode=$1
    log "sysbench cpu [${mode}]..."
    local result
    result=$(sysbench cpu --cpu-max-prime=10000 --time=10 run 2>&1 \
        | grep "events per second" | awk '{print $4}')
    emit "sysbench_cpu" "$mode" "$result" "events/s"
}

# ── Workload 2: Memory bandwidth — sysbench memory ───────────────────────────

bench_sysbench_mem() {
    local mode=$1
    log "sysbench memory [${mode}]..."
    local result
    result=$(sysbench memory --memory-block-size=4K --memory-total-size=10G \
        --time=10 run 2>&1 | grep "transferred" | grep -oP '[0-9.]+ MiB/sec')
    emit "sysbench_memory" "$mode" "${result% *}" "MiB/s"
}

# ── Workload 3: Disk I/O — fio random read ───────────────────────────────────

bench_fio() {
    local mode=$1
    log "fio randread [${mode}]..."
    local tmpfile="/tmp/archeus_bench_fio.dat"
    # Prepare 512 MiB test file
    fio --name=prep --rw=write --bs=4k --size=512m --filename="$tmpfile" \
        --ioengine=libaio --direct=1 --numjobs=1 --output-format=terse \
        --output=/dev/null 2>/dev/null
    local result
    result=$(fio --name=randread --rw=randread --bs=4k --size=512m \
        --filename="$tmpfile" --ioengine=libaio --direct=1 --numjobs=4 \
        --runtime=10 --time_based --output-format=terse 2>/dev/null \
        | awk -F';' '{sum+=$7} END {printf "%.0f", sum/1024}')
    emit "fio_randread_4k" "$mode" "$result" "MiB/s" "4j"
    rm -f "$tmpfile"
}

# ── Workload 4: Network — iperf3 loopback ────────────────────────────────────

bench_iperf3() {
    local mode=$1
    log "iperf3 loopback [${mode}]..."
    iperf3 -s -D --pidfile /tmp/iperf3.pid 2>/dev/null
    sleep 0.5
    local result
    result=$(iperf3 -c 127.0.0.1 -t 10 -P 4 2>&1 \
        | grep "SUM.*receiver" | awk '{print $(NF-1)}')
    emit "iperf3_loopback" "$mode" "$result" "Gbits/s" "4streams"
    kill "$(cat /tmp/iperf3.pid 2>/dev/null)" 2>/dev/null || true
}

# ── Workload 5: Redis — redis-benchmark ──────────────────────────────────────

bench_redis() {
    local mode=$1
    log "redis-benchmark [${mode}]..."
    # Assumes redis-server running; start one if not.
    local own_redis=0
    if ! pgrep -x redis-server &>/dev/null; then
        redis-server --daemonize yes --logfile /tmp/archeus_redis.log
        own_redis=1
        sleep 0.5
    fi
    local result
    result=$(redis-benchmark -t set,get -n 100000 -q 2>&1 \
        | awk '/^SET/ {s=$2} /^GET/ {g=$2} END {print (s+g)/2}')
    emit "redis_set_get" "$mode" "$result" "req/s" "100k ops"
    if [[ $own_redis -eq 1 ]]; then
        redis-cli shutdown nosave 2>/dev/null || true
    fi
}

# ── Workload 6: Kernel compile (optional) ────────────────────────────────────

bench_kernel_build() {
    local mode=$1
    [[ $SKIP_KERNEL -eq 1 ]] && { emit "kernel_build" "$mode" "skipped" "s"; return; }
    log "kernel build (allnoconfig) [${mode}]..."
    local kdir="/tmp/archeus_kbuild"
    if [[ ! -d "$kdir" ]]; then
        git clone --depth=1 https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux.git "$kdir" 2>/dev/null \
            || { emit "kernel_build" "$mode" "no-src" "s"; return; }
    fi
    local start end elapsed
    start=$(date +%s%3N)
    make -C "$kdir" allnoconfig >/dev/null 2>&1
    make -C "$kdir" -j"$(nproc)" >/dev/null 2>&1
    end=$(date +%s%3N)
    elapsed=$(( (end - start) / 1000 ))
    emit "kernel_build" "$mode" "$elapsed" "s" "allnoconfig -j$(nproc)"
}

# ── main ──────────────────────────────────────────────────────────────────────

log "Archeus benchmark suite — output: $CSV"
log "System: $(uname -r) / $(nproc) CPUs"

# Ensure Archeus is built and init'd.
sudo "$ARCHEUSD" init 2>/dev/null || true

# ── Round 1: Baseline CFS ────────────────────────────────────────────────────
log "=== BASELINE (CFS) ==="
stop_archeus
bench_sysbench_cpu "cfs"
bench_sysbench_mem "cfs"
bench_fio           "cfs"
bench_iperf3        "cfs"
bench_redis         "cfs"
bench_kernel_build  "cfs"

# ── Round 2: scx_archeus (all PIDs at default trust) ─────────────────────────
log "=== scx_archeus (all-normal) ==="
start_archeus_sched
bench_sysbench_cpu "scx_archeus"
bench_sysbench_mem "scx_archeus"
bench_fio           "scx_archeus"
bench_iperf3        "scx_archeus"
bench_redis         "scx_archeus"
bench_kernel_build  "scx_archeus"
stop_archeus

log "Done. Results: $CSV"
log "Plot with: python3 scripts/plot_bench.py $CSV"
