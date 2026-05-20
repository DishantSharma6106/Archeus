//! TOML config loader + inotify hot-reload for archeus_cfg BPF map.
//!
//! `load_config(path, map)` parses archeus.toml and writes it into the pinned
//! `archeus_cfg` array map (index 0).  `watch_config(path, stop)` runs in a
//! background thread and reloads on every file-write event.

use anyhow::{Context, Result};
use archeus_types::{ArcheusConfig, N_RULES, PIN_DIR, QUARANTINE_DEFAULT, THROTTLE_DEFAULT};
use libbpf_rs::{MapCore, MapFlags, MapHandle};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Debug, Deserialize, Default)]
pub struct TomlConfig {
    #[serde(default)]
    pub thresholds: Thresholds,
    #[serde(default)]
    pub rules: Rules,
    #[serde(default)]
    #[allow(dead_code)]
    pub decay: Decay,
}

#[derive(Debug, Deserialize)]
pub struct Thresholds {
    pub throttle: u32,
    pub quarantine: u32,
    pub watchdog_secs: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            throttle: THROTTLE_DEFAULT,
            quarantine: QUARANTINE_DEFAULT,
            watchdog_secs: 5,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct Rules {
    pub fork_bomb: i32,
    pub exec_tmp: i32,
    pub open_shadow: i32,
    pub ptrace_attach: i32,
    pub mprotect_rwx: i32,
    pub port_scan: i32,
    pub blocklist_hit: i32,
    pub syn_scan: i32,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            fork_bomb: -50,
            exec_tmp: -80,
            open_shadow: -300,
            ptrace_attach: -150,
            mprotect_rwx: -90,
            port_scan: -100,
            blocklist_hit: -200,
            syn_scan: -100,
        }
    }
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct Decay {
    pub per_sec: u32,
    pub idle_ms: u64,
}

impl Default for Decay {
    fn default() -> Self {
        Self { per_sec: 5, idle_ms: 1000 }
    }
}

pub fn parse_file(path: &Path) -> Result<TomlConfig> {
    let s = std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&s).with_context(|| format!("parsing {}", path.display()))
}

pub fn apply_config(cfg: &TomlConfig) -> Result<()> {
    let map_path = format!("{}/archeus_cfg", PIN_DIR);
    let map = MapHandle::from_pinned_path(&map_path)
        .with_context(|| format!("opening {}", map_path))?;

    let mut bpf_cfg = ArcheusConfig::default();
    bpf_cfg.throttle_threshold = cfg.thresholds.throttle;
    bpf_cfg.quarantine_threshold = cfg.thresholds.quarantine;
    // watchdog_timeout_ns: cap at u32::MAX (≈4.29 s) until the field is u64
    let wdog_ns = (cfg.thresholds.watchdog_secs as u64).saturating_mul(1_000_000_000);
    bpf_cfg.watchdog_timeout_ns = wdog_ns.min(u32::MAX as u64) as u32;

    // Rule weights: indices 0-based, matching DET_* - 1
    let r = &cfg.rules;
    let weights: [i32; 8] = [
        r.fork_bomb,      // index 0 → DET_FORK_BOMB (1)
        r.exec_tmp,
        r.open_shadow,
        r.ptrace_attach,
        r.mprotect_rwx,
        r.port_scan,
        r.blocklist_hit,
        r.syn_scan,
    ];
    for (i, &w) in weights.iter().enumerate() {
        if i < N_RULES {
            bpf_cfg.weight[i] = w;
        }
    }

    let key: [u8; 4] = 0u32.to_ne_bytes();
    let val = unsafe {
        std::slice::from_raw_parts(
            (&bpf_cfg as *const ArcheusConfig) as *const u8,
            std::mem::size_of::<ArcheusConfig>(),
        )
    };
    map.update(&key, val, MapFlags::ANY)
        .context("writing archeus_cfg map")?;
    log::info!("config applied: throttle={} quarantine={}", cfg.thresholds.throttle, cfg.thresholds.quarantine);
    Ok(())
}

pub fn load_and_apply(path: &Path) -> Result<()> {
    let cfg = parse_file(path)?;
    apply_config(&cfg)
}

/// Spawn a background thread that watches `path` and reloads on write events.
pub fn watch_config(path: PathBuf, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let (tx, rx) = std::sync::mpsc::channel::<notify::Result<Event>>();
        let mut watcher = match RecommendedWatcher::new(tx, notify::Config::default()) {
            Ok(w) => w,
            Err(e) => { log::warn!("config watcher init failed: {e}"); return; }
        };
        let dir = path.parent().unwrap_or(Path::new("."));
        if let Err(e) = watcher.watch(dir, RecursiveMode::NonRecursive) {
            log::warn!("config watcher: cannot watch {}: {e}", dir.display());
            return;
        }
        log::info!("config watcher: watching {}", path.display());
        while !stop.load(Ordering::SeqCst) {
            match rx.recv_timeout(std::time::Duration::from_millis(500)) {
                Ok(Ok(ev)) => {
                    let is_our_file = ev.paths.iter().any(|p| p == &path);
                    let is_write = matches!(ev.kind,
                        EventKind::Modify(_) | EventKind::Create(_));
                    if is_our_file && is_write {
                        match load_and_apply(&path) {
                            Ok(()) => log::info!("config reloaded from {}", path.display()),
                            Err(e) => log::warn!("config reload failed: {e}"),
                        }
                    }
                }
                Ok(Err(e)) => log::warn!("config watcher error: {e}"),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        log::info!("config watcher stopped");
    });
}
