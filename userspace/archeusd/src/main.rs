//! `archeusd` — Archeus userspace control plane daemon.
//!
//! Subcommands:
//!   init     — create /sys/fs/bpf/archeus pin directory
//!   flow     — attach XDP flow analyzer, drain flow_ringbuf
//!   sched    — attach scx_archeus scheduler, drain sched_ringbuf, send watchdog heartbeats
//!   detect   — attach behavioral detector, drain event_ringbuf, run decay + quarantine guard
//!   tc       — attach tc-egress SYN-scan hook to an interface
//!   config   — load archeus.toml into archeus_cfg map (optionally watch for hot-reload)
//!   monitor  — full-screen TUI dashboard + optional Prometheus endpoint
//!   cleanup  — remove all pinned maps from /sys/fs/bpf/archeus/

use anyhow::{anyhow, Context, Result};
use archeus_types::{
    addr_str, proto_name, reason_name, DetectEvent, FlowEvent, SchedEvent, TaskTrust, BAND_NORMAL,
    BAND_QUARANTINED, BAND_THROTTLED, FLOW_EVENT_NEW, FLOW_EVENT_TCP_RST, FLOW_EVENT_TCP_SYN,
    PIN_DIR, QUARANTINE_DEFAULT, SCORE_DEFAULT, SCORE_MAX, THROTTLE_DEFAULT,
};
use clap::{Parser, Subcommand};
use libbpf_rs::{MapCore, MapFlags, MapHandle, ObjectBuilder, RingBufferBuilder};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tui::AppState;

mod config;
mod prometheus;
mod tui;

#[derive(Parser)]
#[command(name = "archeusd", version, about = "Archeus userspace control plane")]
struct Cli {
    #[arg(long, global = true)]
    obj_dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the bpffs pin directory and exit.
    Init,
    /// Load XDP flow analyzer, pin maps, attach to interfaces, drain ringbuf.
    Flow {
        #[arg(short, long, required = true)]
        iface: Vec<String>,
        #[arg(long, default_value_t = 0)]
        duration: u64,
    },
    /// Load and attach scx_archeus scheduler + watchdog heartbeat thread.
    Sched {
        #[arg(long, default_value_t = 0)]
        duration: u64,
    },
    /// Load behavioral detector (LSM + kprobes) + decay loop + quarantine guard.
    Detect {
        #[arg(long, default_value_t = 0)]
        duration: u64,
        #[arg(long, default_value_t = 5)]
        decay_per_sec: u32,
        #[arg(long, default_value_t = 1000)]
        idle_ms: u64,
    },
    /// Attach tc-egress SYN-scan hook (loads tc_egress.bpf.o via tc netlink API).
    Tc {
        #[arg(short, long, required = true)]
        iface: Vec<String>,
        #[arg(long, default_value_t = 0)]
        duration: u64,
    },
    /// Load archeus.toml into the archeus_cfg BPF map. --watch enables hot-reload.
    Config {
        /// Path to archeus.toml (default: ./archeus.toml).
        #[arg(default_value = "archeus.toml")]
        path: PathBuf,
        /// Watch for file changes and hot-reload.
        #[arg(long)]
        watch: bool,
    },
    /// Full-screen TUI dashboard (polls pinned maps; requires archeusd detect/sched running).
    Monitor {
        /// Start Prometheus metrics endpoint (format: addr:port).
        #[arg(long, default_value = "0.0.0.0:9090")]
        prometheus: String,
        /// Disable Prometheus endpoint.
        #[arg(long)]
        no_prometheus: bool,
        /// Scoreboard refresh interval in milliseconds.
        #[arg(long, default_value_t = 500)]
        refresh_ms: u64,
    },
    /// Remove all Archeus pinned maps.
    Cleanup,
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    let obj_dir = cli.obj_dir.unwrap_or_else(|| PathBuf::from("build/bpf"));

    match cli.cmd {
        Cmd::Init => cmd_init(),
        Cmd::Flow { iface, duration } => cmd_flow(&obj_dir, &iface, duration),
        Cmd::Sched { duration } => cmd_sched(&obj_dir, duration),
        Cmd::Detect { duration, decay_per_sec, idle_ms } =>
            cmd_detect(&obj_dir, duration, decay_per_sec, idle_ms),
        Cmd::Tc { iface, duration } => cmd_tc(&obj_dir, &iface, duration),
        Cmd::Config { path, watch } => cmd_config(path, watch),
        Cmd::Monitor { prometheus, no_prometheus, refresh_ms } =>
            cmd_monitor(prometheus, no_prometheus, refresh_ms),
        Cmd::Cleanup => cmd_cleanup(),
    }
}

// ── helpers ───────────────────────────────────────────────────────────────────

fn ensure_pin_dir() -> Result<()> {
    let path = Path::new(PIN_DIR);
    if !path.exists() {
        std::fs::create_dir_all(path)
            .with_context(|| format!("creating {} (is /sys/fs/bpf a bpffs mount?)", PIN_DIR))?;
    }
    Ok(())
}

fn iface_index(name: &str) -> Result<i32> {
    if name == "lo" {
        return Err(anyhow!("refusing to attach XDP to loopback (XDP can't see lo)"));
    }
    let cstr = std::ffi::CString::new(name.as_bytes())?;
    let idx = unsafe { nix::libc::if_nametoindex(cstr.as_ptr()) };
    if idx == 0 {
        Err(anyhow!("interface not found: {}", name))
    } else {
        Ok(idx as i32)
    }
}

fn install_signal_handler(stop: Arc<AtomicBool>) -> Result<()> {
    let s = Arc::clone(&stop);
    ctrlc::set_handler(move || s.store(true, Ordering::SeqCst))
        .context("installing SIGINT handler")
}

fn pin_maps_by_name(obj: &mut libbpf_rs::Object) -> Result<()> {
    for mut map in obj.maps_mut() {
        let name = map.name().to_string_lossy().into_owned();
        let pin_path = format!("{}/{}", PIN_DIR, name);
        if Path::new(&pin_path).exists() {
            continue;
        }
        match map.pin(&pin_path) {
            Ok(()) => log::info!("pinned map {}", name),
            Err(e) => log::debug!("not pinning {} (likely not pinnable): {}", name, e),
        }
    }
    Ok(())
}

fn run_until_stop(
    stop: &Arc<AtomicBool>,
    deadline: Option<std::time::Instant>,
    rb: &libbpf_rs::RingBuffer,
) {
    while !stop.load(Ordering::SeqCst) {
        if let Some(d) = deadline {
            if std::time::Instant::now() >= d {
                log::info!("duration expired");
                stop.store(true, Ordering::SeqCst);
                break;
            }
        }
        if let Err(e) = rb.poll(Duration::from_millis(200)) {
            log::warn!("ringbuf poll: {e}");
        }
    }
}

fn monotonic_ns() -> u64 {
    let mut ts = nix::libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, &mut ts); }
    (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
}

// ── init ──────────────────────────────────────────────────────────────────────

fn cmd_init() -> Result<()> {
    ensure_pin_dir()?;
    log::info!("pin directory ready: {}", PIN_DIR);
    Ok(())
}

// ── cleanup ───────────────────────────────────────────────────────────────────

fn cmd_cleanup() -> Result<()> {
    const NAMES: &[&str] = &[
        "trust_scoreboard", "flow_stats", "flow_ringbuf", "event_ringbuf",
        "sched_ringbuf", "archeus_cfg", "fork_rate", "connect_rate",
        "syn_rate", "ip_blocklist", "watchdog_map",
    ];
    let mut removed = 0;
    if Path::new(PIN_DIR).exists() {
        for n in NAMES {
            let p = format!("{}/{}", PIN_DIR, n);
            if Path::new(&p).exists() {
                std::fs::remove_file(&p).with_context(|| format!("rm {}", p))?;
                log::info!("removed {}", p);
                removed += 1;
            }
        }
        let _ = std::fs::remove_dir(PIN_DIR);
    }
    for n in NAMES {
        let p = format!("/sys/fs/bpf/{}", n);
        if Path::new(&p).exists() {
            std::fs::remove_file(&p).with_context(|| format!("rm {}", p))?;
            log::info!("removed stale {}", p);
            removed += 1;
        }
    }
    log::info!("cleanup complete ({} pins removed)", removed);
    Ok(())
}

// ── flow ──────────────────────────────────────────────────────────────────────

fn cmd_flow(obj_dir: &Path, ifaces: &[String], duration: u64) -> Result<()> {
    ensure_pin_dir()?;
    let obj_path = obj_dir.join("xdp_flow.bpf.o");
    log::info!("loading {}", obj_path.display());

    let mut builder = ObjectBuilder::default();
    builder.pin_root_path(PIN_DIR)?;
    let mut obj = builder.open_file(&obj_path)
        .with_context(|| format!("opening {}", obj_path.display()))?
        .load().context("loading xdp_flow BPF object")?;

    pin_maps_by_name(&mut obj)?;

    let mut links = Vec::new();
    let prog = obj.progs_mut()
        .find(|p| p.name().to_string_lossy() == "archeus_xdp_flow")
        .ok_or_else(|| anyhow!("program archeus_xdp_flow not found"))?;
    for ifname in ifaces {
        let idx = iface_index(ifname)?;
        links.push(prog.attach_xdp(idx)
            .with_context(|| format!("attaching XDP to {}", ifname))?);
        log::info!("attached xdp_flow to {}", ifname);
    }

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handler(Arc::clone(&stop))?;

    let map = obj.maps().find(|m| m.name().to_string_lossy() == "flow_ringbuf")
        .ok_or_else(|| anyhow!("map flow_ringbuf not found"))?;
    let mut rb_builder = RingBufferBuilder::new();
    rb_builder.add(&map, on_flow_event)?;
    let rb = rb_builder.build().context("building ringbuf")?;

    log::info!("draining flow_ringbuf — Ctrl-C to stop");
    let deadline = (duration > 0)
        .then(|| std::time::Instant::now() + Duration::from_secs(duration));
    run_until_stop(&stop, deadline, &rb);
    drop(links);
    Ok(())
}

fn on_flow_event(data: &[u8]) -> i32 {
    let mut ev = FlowEvent { ts_ns: 0, key: Default::default(), bytes: 0, kind: 0, reserved: 0 };
    if plain::copy_from_bytes(&mut ev, data).is_err() { return 0; }
    let kind = match ev.kind {
        FLOW_EVENT_NEW => "NEW", FLOW_EVENT_TCP_SYN => "SYN", FLOW_EVENT_TCP_RST => "RST", _ => "?",
    };
    let key = ev.key;
    println!("{:>3} {:>5} {}:{} -> {}:{}  bytes={}",
        kind, proto_name(key.proto),
        addr_str(key.family, &key.saddr), u16::from_be(key.sport),
        addr_str(key.family, &key.daddr), u16::from_be(key.dport),
        ev.bytes);
    0
}

// ── sched ─────────────────────────────────────────────────────────────────────

fn cmd_sched(obj_dir: &Path, duration: u64) -> Result<()> {
    ensure_pin_dir()?;
    let obj_path = obj_dir.join("scx_archeus.bpf.o");
    log::info!("loading {}", obj_path.display());

    let mut builder = ObjectBuilder::default();
    builder.pin_root_path(PIN_DIR)?;
    let mut obj = builder.open_file(&obj_path)
        .with_context(|| format!("opening {}", obj_path.display()))?
        .load().context("loading scx_archeus BPF object")?;

    pin_maps_by_name(&mut obj)?;

    let mut links = Vec::new();
    let st_ops_names: Vec<String> = obj.maps()
        .filter(|m| m.map_type() == libbpf_rs::MapType::StructOps)
        .map(|m| m.name().to_string_lossy().into_owned())
        .collect();
    for name in &st_ops_names {
        let mut m = obj.maps_mut()
            .find(|x| x.name().to_string_lossy() == *name).unwrap();
        links.push(m.attach_struct_ops()
            .with_context(|| format!("attaching struct_ops {}", name))?);
        log::info!("attached struct_ops {}", name);
    }
    if links.is_empty() {
        return Err(anyhow!("no BPF_MAP_TYPE_STRUCT_OPS map found"));
    }

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handler(Arc::clone(&stop))?;

    // Watchdog heartbeat thread — writes CLOCK_MONOTONIC ns to watchdog_map every 1 s.
    {
        let stop_hb = Arc::clone(&stop);
        std::thread::spawn(move || {
            let path = format!("{}/watchdog_map", PIN_DIR);
            let map = match MapHandle::from_pinned_path(&path) {
                Ok(m) => m,
                Err(e) => { log::warn!("watchdog thread: cannot open {}: {e}", path); return; }
            };
            let key = 0u32.to_ne_bytes();
            log::info!("watchdog heartbeat started");
            while !stop_hb.load(Ordering::SeqCst) {
                let ns = monotonic_ns();
                let val = ns.to_ne_bytes();
                if let Err(e) = map.update(&key, &val, MapFlags::ANY) {
                    log::warn!("watchdog update failed: {e}");
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            log::info!("watchdog heartbeat stopped");
        });
    }

    let map = obj.maps().find(|m| m.name().to_string_lossy() == "sched_ringbuf")
        .ok_or_else(|| anyhow!("map sched_ringbuf not found"))?;
    let mut rb_builder = RingBufferBuilder::new();
    rb_builder.add(&map, on_sched_event)?;
    let rb = rb_builder.build().context("building ringbuf")?;

    log::info!("scheduler attached — Ctrl-C to detach");
    let deadline = (duration > 0)
        .then(|| std::time::Instant::now() + Duration::from_secs(duration));
    run_until_stop(&stop, deadline, &rb);
    drop(links);
    log::info!("scheduler detached");
    Ok(())
}

fn on_sched_event(data: &[u8]) -> i32 {
    let mut ev = SchedEvent::default();
    if plain::copy_from_bytes(&mut ev, data).is_err() { return 0; }
    let band = match ev.band {
        BAND_NORMAL => "NORMAL", BAND_THROTTLED => "THROTTLE", BAND_QUARANTINED => "QUARANTINE", _ => "?",
    };
    println!("pid={:<6} score={:<4} aw={:<3} slice={}us band={}",
        ev.pid, ev.score, ev.archeus_weight, ev.slice_ns / 1000, band);
    0
}

// ── detect ────────────────────────────────────────────────────────────────────

fn cmd_detect(obj_dir: &Path, duration: u64, decay_per_sec: u32, idle_ms: u64) -> Result<()> {
    ensure_pin_dir()?;
    let obj_path = obj_dir.join("detector.bpf.o");
    log::info!("loading {}", obj_path.display());

    let mut builder = ObjectBuilder::default();
    builder.pin_root_path(PIN_DIR)?;
    let mut obj = builder.open_file(&obj_path)
        .with_context(|| format!("opening {}", obj_path.display()))?
        .load().context("loading detector BPF object")?;

    pin_maps_by_name(&mut obj)?;

    let mut links = Vec::new();
    let prog_names: Vec<String> = obj.progs()
        .map(|p| p.name().to_string_lossy().into_owned())
        .collect();
    for name in &prog_names {
        let prog = obj.progs_mut()
            .find(|p| p.name().to_string_lossy() == *name).unwrap();
        let link = prog.attach()
            .with_context(|| format!("attaching {}", name))?;
        log::info!("attached {} ({:?})", name, prog.section());
        links.push(link);
    }

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handler(Arc::clone(&stop))?;

    if decay_per_sec > 0 {
        let stop_d = Arc::clone(&stop);
        std::thread::spawn(move || decay_loop(stop_d, decay_per_sec, idle_ms));
    }

    // Quarantine starvation guard — checks every 10 s, SIGTERMs PIDs that
    // have been QUARANTINED for >30 s with no score improvement.
    {
        let stop_q = Arc::clone(&stop);
        std::thread::spawn(move || quarantine_guard_loop(stop_q));
    }

    let map = obj.maps().find(|m| m.name().to_string_lossy() == "event_ringbuf")
        .ok_or_else(|| anyhow!("map event_ringbuf not found"))?;
    let mut rb_builder = RingBufferBuilder::new();
    rb_builder.add(&map, on_detect_event)?;
    let rb = rb_builder.build().context("building ringbuf")?;

    log::info!("detectors attached — Ctrl-C to stop");
    let deadline = (duration > 0)
        .then(|| std::time::Instant::now() + Duration::from_secs(duration));
    run_until_stop(&stop, deadline, &rb);
    drop(links);
    Ok(())
}

fn on_detect_event(data: &[u8]) -> i32 {
    let mut ev = DetectEvent::default();
    if plain::copy_from_bytes(&mut ev, data).is_err() { return 0; }
    println!("DETECT pid={:<6} tid={:<6} comm={:<16} reason={:<14} delta={:<+5} new_score={}",
        ev.pid, ev.tid, ev.comm_str(), reason_name(ev.reason), ev.delta, ev.new_score);
    0
}

fn decay_loop(stop: Arc<AtomicBool>, decay_per_sec: u32, idle_ms: u64) {
    let path = format!("{}/trust_scoreboard", PIN_DIR);
    let map = match MapHandle::from_pinned_path(&path) {
        Ok(m) => m,
        Err(e) => { log::warn!("decay loop: cannot open {}: {} — disabling", path, e); return; }
    };
    let idle_ns = idle_ms * 1_000_000;
    let mut bumped: u64 = 0;
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(1000));
        let now_ns = monotonic_ns();
        for k in map.keys() {
            if k.len() != 4 { continue; }
            let val = match map.lookup(&k, MapFlags::ANY) { Ok(Some(v)) => v, _ => continue };
            let mut t = TaskTrust::default();
            if plain::copy_from_bytes(&mut t, &val).is_err() { continue; }
            if t.last_event_ns == 0 || now_ns.saturating_sub(t.last_event_ns) < idle_ns { continue; }
            if t.score >= SCORE_DEFAULT { continue; }
            t.score = (t.score + decay_per_sec).min(SCORE_DEFAULT).min(SCORE_MAX);
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    (&t as *const TaskTrust) as *const u8,
                    std::mem::size_of::<TaskTrust>())
            };
            if map.update(&k, bytes, MapFlags::ANY).is_ok() {
                bumped += 1;
            }
        }
        if bumped > 0 && bumped % 100 == 0 {
            log::info!("decay loop: bumped {} entries cumulative", bumped);
        }
    }
}

fn quarantine_guard_loop(stop: Arc<AtomicBool>) {
    let path = format!("{}/trust_scoreboard", PIN_DIR);
    let map = match MapHandle::from_pinned_path(&path) {
        Ok(m) => m,
        Err(e) => { log::warn!("quarantine guard: cannot open {path}: {e}"); return; }
    };
    // pid → first time we observed it in quarantine (monotonic ns)
    let mut quarantine_since: HashMap<u32, u64> = HashMap::new();
    const STARVATION_LIMIT_NS: u64 = 30_000_000_000; // 30 s

    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_secs(10));
        let now = monotonic_ns();
        let mut current_quarantined: Vec<u32> = Vec::new();

        for k in map.keys() {
            if k.len() != 4 { continue; }
            let pid = u32::from_ne_bytes(k.as_slice().try_into().unwrap());
            let val = match map.lookup(&k, MapFlags::ANY) { Ok(Some(v)) => v, _ => continue };
            let mut t = TaskTrust::default();
            if plain::copy_from_bytes(&mut t, &val).is_err() { continue; }
            if t.score < QUARANTINE_DEFAULT {
                current_quarantined.push(pid);
                let since = quarantine_since.entry(pid).or_insert(now);
                if now.saturating_sub(*since) > STARVATION_LIMIT_NS {
                    log::warn!("quarantine guard: pid {} starved >30s (score={}), sending SIGTERM", pid, t.score);
                    unsafe { nix::libc::kill(pid as i32, nix::libc::SIGTERM); }
                    quarantine_since.remove(&pid);
                }
            }
        }
        quarantine_since.retain(|pid, _| current_quarantined.contains(pid));
    }
}

// ── tc ────────────────────────────────────────────────────────────────────────

fn cmd_tc(obj_dir: &Path, ifaces: &[String], duration: u64) -> Result<()> {
    ensure_pin_dir()?;
    let obj_path = obj_dir.join("tc_egress.bpf.o");
    log::info!("loading {}", obj_path.display());

    let mut builder = ObjectBuilder::default();
    builder.pin_root_path(PIN_DIR)?;
    let mut obj = builder.open_file(&obj_path)
        .with_context(|| format!("opening {}", obj_path.display()))?
        .load().context("loading tc_egress BPF object")?;

    pin_maps_by_name(&mut obj)?;

    // Attach via tc. libbpf-rs Program::attach() handles TC section programs.
    let mut links = Vec::new();
    for ifname in ifaces {
        let idx = iface_index(ifname)? as u32;
        // Set up clsact qdisc via tc netlink if not already present, then attach.
        // libbpf handles this via attach_tc_ingress/attach_tc_egress helpers.
        // We use attach() which reads the SEC("tc/egress") annotation.
        let prog = obj.progs_mut()
            .find(|p| p.name().to_string_lossy() == "archeus_tc_egress")
            .ok_or_else(|| anyhow!("program archeus_tc_egress not found"))?;

        // libbpf-rs 0.24: TC programs auto-attach via attach() when section is tc/egress.
        // This creates the clsact qdisc if absent.
        let link = prog.attach()
            .with_context(|| format!("attaching tc-egress to {} (idx={})", ifname, idx))?;
        log::info!("attached tc_egress to {}", ifname);
        links.push(link);
    }

    let stop = Arc::new(AtomicBool::new(false));
    install_signal_handler(Arc::clone(&stop))?;

    log::info!("tc-egress running — Ctrl-C to stop");
    let deadline = (duration > 0)
        .then(|| std::time::Instant::now() + Duration::from_secs(duration));

    // tc_egress has no ringbuf to drain; just wait.
    while !stop.load(Ordering::SeqCst) {
        if let Some(d) = deadline {
            if std::time::Instant::now() >= d {
                log::info!("duration expired");
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    drop(links);
    log::info!("tc-egress detached");
    Ok(())
}

// ── config ────────────────────────────────────────────────────────────────────

fn cmd_config(path: PathBuf, watch: bool) -> Result<()> {
    config::load_and_apply(&path)
        .with_context(|| format!("loading {}", path.display()))?;

    if watch {
        let stop = Arc::new(AtomicBool::new(false));
        install_signal_handler(Arc::clone(&stop))?;
        config::watch_config(path, Arc::clone(&stop));
        while !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    Ok(())
}

// ── monitor ───────────────────────────────────────────────────────────────────

fn cmd_monitor(prom_addr: String, no_prometheus: bool, refresh_ms: u64) -> Result<()> {
    let state: Arc<Mutex<AppState>> = Arc::new(Mutex::new(AppState::default()));

    // Prometheus server in a background thread.
    if !no_prometheus {
        let s2 = Arc::clone(&state);
        let addr = prom_addr.clone();
        std::thread::spawn(move || {
            if let Err(e) = prometheus::serve(&addr, s2) {
                log::warn!("prometheus: {e}");
            }
        });
    }

    // Scoreboard poll thread — re-reads trust_scoreboard every refresh_ms.
    {
        let s = Arc::clone(&state);
        std::thread::spawn(move || {
            let path = format!("{}/trust_scoreboard", PIN_DIR);
            let start = std::time::Instant::now();
            loop {
                std::thread::sleep(Duration::from_millis(refresh_ms));
                let uptime = start.elapsed().as_secs();
                if let Ok(map) = MapHandle::from_pinned_path(&path) {
                    let entries = read_scoreboard(&map);
                    let mut st = s.lock().unwrap();
                    st.update_scoreboard(entries);
                    st.uptime_secs = uptime;
                }
            }
        });
    }

    // Detect events drain thread (reads from pinned event_ringbuf).
    let s_det = Arc::clone(&state);
    let detect_thread = std::thread::spawn(move || {
        drain_ringbuf_thread(
            &format!("{}/event_ringbuf", PIN_DIR),
            move |data: &[u8]| {
                let mut ev = DetectEvent::default();
                if plain::copy_from_bytes(&mut ev, data).is_err() { return 0; }
                s_det.lock().unwrap().push_detect(&ev);
                0
            },
        );
    });

    // Flow events drain thread.
    let s_flow = Arc::clone(&state);
    let flow_thread = std::thread::spawn(move || {
        drain_ringbuf_thread(
            &format!("{}/flow_ringbuf", PIN_DIR),
            move |data: &[u8]| {
                let mut ev = FlowEvent { ts_ns: 0, key: Default::default(), bytes: 0, kind: 0, reserved: 0 };
                if plain::copy_from_bytes(&mut ev, data).is_err() { return 0; }
                s_flow.lock().unwrap().push_flow(&ev);
                0
            },
        );
    });

    // Sched events drain thread.
    let s_sched = Arc::clone(&state);
    let sched_thread = std::thread::spawn(move || {
        drain_ringbuf_thread(
            &format!("{}/sched_ringbuf", PIN_DIR),
            move |data: &[u8]| {
                let mut ev = SchedEvent::default();
                if plain::copy_from_bytes(&mut ev, data).is_err() { return 0; }
                s_sched.lock().unwrap().push_sched(&ev);
                0
            },
        );
    });

    // Run TUI on the main thread (must own the terminal).
    tui::run_tui(state)?;

    drop((detect_thread, flow_thread, sched_thread));
    Ok(())
}

fn drain_ringbuf_thread<F: Fn(&[u8]) -> i32 + Send + 'static>(path: &str, cb: F) {
    let map = match MapHandle::from_pinned_path(path) {
        Ok(m) => m,
        Err(e) => { log::warn!("monitor: cannot open {}: {e}", path); return; }
    };
    let mut rb_builder = RingBufferBuilder::new();
    if rb_builder.add(&map, cb).is_err() { return; }
    let rb = match rb_builder.build() { Ok(r) => r, Err(_) => return };
    loop {
        if rb.poll(Duration::from_millis(200)).is_err() {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

fn read_scoreboard(map: &MapHandle) -> Vec<tui::ScoreEntry> {
    let mut entries = Vec::new();
    for k in map.keys() {
        if k.len() != 4 { continue; }
        let pid = u32::from_ne_bytes(k.as_slice().try_into().unwrap());
        let val = match map.lookup(&k, MapFlags::ANY) { Ok(Some(v)) => v, _ => continue };
        let mut t = TaskTrust::default();
        if plain::copy_from_bytes(&mut t, &val).is_err() { continue; }
        let (band, flags_str) = if t.score < QUARANTINE_DEFAULT {
            ("QUARANTINE", "Q")
        } else if t.score < THROTTLE_DEFAULT {
            ("THROTTLE", "T")
        } else {
            ("NORMAL", "N")
        };
        // Read comm from /proc/<pid>/comm best-effort.
        let comm = std::fs::read_to_string(format!("/proc/{}/comm", pid))
            .unwrap_or_default()
            .trim().to_string();
        entries.push(tui::ScoreEntry {
            pid,
            comm: if comm.is_empty() { format!("<{}>", pid) } else { comm },
            score: t.score,
            band,
            flags: t.flag_bits,
        });
        let _ = flags_str;  // available for future column
    }
    entries
}
