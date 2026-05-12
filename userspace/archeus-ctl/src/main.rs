//! `archeus-ctl` — operator CLI for Archeus pinned maps.
//!
//! Does not load any BPF object; talks directly to /sys/fs/bpf/archeus/.

use anyhow::{anyhow, bail, Context, Result};
use archeus_types::{IpLpmKey, TaskTrust, PIN_DIR, SCORE_MAX};
use clap::{Parser, Subcommand};
use libbpf_rs::{MapCore, MapFlags, MapHandle};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "archeus-ctl", version, about = "Archeus operator CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set per-PID trust score (0..1000).
    SetScore { pid: u32, score: u32 },
    /// Read the current trust score for a PID.
    GetScore { pid: u32 },
    /// Delete the trust_scoreboard entry for a PID.
    Del { pid: u32 },
    /// Dump every entry in trust_scoreboard.
    Dump,
    /// Manage the IP blocklist (LPM trie).
    #[command(subcommand)]
    Blocklist(BlocklistCmd),
}

#[derive(Subcommand)]
enum BlocklistCmd {
    /// Add a CIDR to the blocklist (e.g. 10.0.0.0/8).
    Add { cidr: String },
    /// Remove a CIDR from the blocklist.
    Del { cidr: String },
    /// List all entries in the blocklist.
    List,
}

fn pin_path(name: &str) -> PathBuf {
    PathBuf::from(format!("{}/{}", PIN_DIR, name))
}

fn open_trust() -> Result<MapHandle> {
    MapHandle::from_pinned_path(pin_path("trust_scoreboard"))
        .context("opening trust_scoreboard (is archeusd detect running?)")
}

fn open_blocklist() -> Result<MapHandle> {
    MapHandle::from_pinned_path(pin_path("ip_blocklist"))
        .context("opening ip_blocklist (is archeusd detect or tc running?)")
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::SetScore { pid, score } => set_score(pid, score),
        Cmd::GetScore { pid } => get_score(pid),
        Cmd::Del { pid } => del(pid),
        Cmd::Dump => dump(),
        Cmd::Blocklist(b) => match b {
            BlocklistCmd::Add { cidr } => blocklist_add(&cidr),
            BlocklistCmd::Del { cidr } => blocklist_del(&cidr),
            BlocklistCmd::List => blocklist_list(),
        },
    }
}

// ── trust_scoreboard ops ──────────────────────────────────────────────────────

fn set_score(pid: u32, score: u32) -> Result<()> {
    if score > SCORE_MAX {
        bail!("score must be 0..={SCORE_MAX}");
    }
    let map = open_trust()?;
    let key = pid.to_ne_bytes();
    let mut t = match map.lookup(&key, MapFlags::ANY)? {
        Some(bytes) => {
            let mut t = TaskTrust::default();
            plain::copy_from_bytes(&mut t, &bytes)
                .map_err(|e| anyhow!("decode TaskTrust: {e:?}"))?;
            t
        }
        None => TaskTrust::default(),
    };
    t.score = score;
    let val = unsafe {
        std::slice::from_raw_parts(
            (&t as *const TaskTrust) as *const u8,
            std::mem::size_of::<TaskTrust>())
    };
    map.update(&key, val, MapFlags::ANY)?;
    println!("pid={pid} score={score}");
    Ok(())
}

fn get_score(pid: u32) -> Result<()> {
    let map = open_trust()?;
    let key = pid.to_ne_bytes();
    match map.lookup(&key, MapFlags::ANY)? {
        Some(bytes) => {
            let mut t = TaskTrust::default();
            plain::copy_from_bytes(&mut t, &bytes)
                .map_err(|e| anyhow!("decode TaskTrust: {e:?}"))?;
            println!("pid={pid} score={} flags=0x{:x} decay={} last_event_ns={}",
                t.score, t.flag_bits, t.decay_class, t.last_event_ns);
        }
        None => println!("pid={pid} score=800 (default — no entry)"),
    }
    Ok(())
}

fn del(pid: u32) -> Result<()> {
    open_trust()?.delete(&pid.to_ne_bytes())?;
    println!("deleted pid={pid}");
    Ok(())
}

fn dump() -> Result<()> {
    let map = open_trust()?;
    println!("{:>8}  {:>5}  {:>10}  {:>5}  {:>16}", "pid", "score", "flags", "decay", "comm");
    for k in map.keys() {
        if k.len() != 4 { continue; }
        let pid = u32::from_ne_bytes(k.as_slice().try_into().unwrap());
        let bytes = match map.lookup(&k, MapFlags::ANY)? { Some(b) => b, None => continue };
        let mut t = TaskTrust::default();
        if plain::copy_from_bytes(&mut t, &bytes).is_err() { continue; }
        let comm = std::fs::read_to_string(format!("/proc/{}/comm", pid))
            .unwrap_or_default().trim().to_string();
        println!("{:>8}  {:>5}  0x{:>08x}  {:>5}  {:>16}",
            pid, t.score, t.flag_bits, t.decay_class, comm);
    }
    Ok(())
}

// ── blocklist ops ─────────────────────────────────────────────────────────────

fn parse_cidr(cidr: &str) -> Result<(u32, u32)> {
    let (ip_str, prefix_str) = cidr.split_once('/')
        .ok_or_else(|| anyhow!("expected CIDR like 10.0.0.0/8, got: {}", cidr))?;
    let prefixlen: u32 = prefix_str.parse()
        .with_context(|| format!("invalid prefix length: {}", prefix_str))?;
    if prefixlen > 32 {
        bail!("prefix length must be 0..=32");
    }
    // Parse IPv4 address to u32 in network byte order.
    let parts: Vec<u8> = ip_str.split('.')
        .map(|p| p.parse::<u8>().with_context(|| format!("invalid IP octet: {}", p)))
        .collect::<Result<Vec<_>>>()
        .with_context(|| format!("invalid IP address: {}", ip_str))?;
    if parts.len() != 4 {
        bail!("expected IPv4 address, got: {}", ip_str);
    }
    // Build network-order u32 (big-endian: parts[0] is MSB).
    let addr = u32::from_be_bytes([parts[0], parts[1], parts[2], parts[3]]);
    Ok((prefixlen, addr))
}

fn lpm_key_bytes(prefixlen: u32, addr: u32) -> Vec<u8> {
    let k = IpLpmKey { prefixlen, addr };
    unsafe {
        std::slice::from_raw_parts(
            (&k as *const IpLpmKey) as *const u8,
            std::mem::size_of::<IpLpmKey>())
    }.to_vec()
}

fn blocklist_add(cidr: &str) -> Result<()> {
    let (prefixlen, addr) = parse_cidr(cidr)?;
    let map = open_blocklist()?;
    let key = lpm_key_bytes(prefixlen, addr);
    let val: [u8; 4] = 1u32.to_ne_bytes();
    map.update(&key, &val, MapFlags::ANY)
        .with_context(|| format!("adding {} to blocklist", cidr))?;
    println!("blocklist: added {}", cidr);
    Ok(())
}

fn blocklist_del(cidr: &str) -> Result<()> {
    let (prefixlen, addr) = parse_cidr(cidr)?;
    let map = open_blocklist()?;
    let key = lpm_key_bytes(prefixlen, addr);
    map.delete(&key)
        .with_context(|| format!("deleting {} from blocklist", cidr))?;
    println!("blocklist: deleted {}", cidr);
    Ok(())
}

fn blocklist_list() -> Result<()> {
    let map = open_blocklist()?;
    println!("{:<20}  {:>6}", "CIDR", "VALUE");
    let mut count = 0;
    for k in map.keys() {
        if k.len() != std::mem::size_of::<IpLpmKey>() { continue; }
        let mut lpm = IpLpmKey::default();
        plain::copy_from_bytes(&mut lpm, &k)
            .map_err(|e| anyhow!("decode IpLpmKey: {e:?}"))?;
        // addr is in network byte order; convert to dotted-decimal.
        let b = lpm.addr.to_be_bytes();
        let cidr = format!("{}.{}.{}.{}/{}", b[0], b[1], b[2], b[3], lpm.prefixlen);
        let val_bytes = match map.lookup(&k, MapFlags::ANY)? { Some(v) => v, None => continue };
        let val = if val_bytes.len() >= 4 {
            u32::from_ne_bytes(val_bytes[..4].try_into().unwrap())
        } else { 0 };
        println!("{:<20}  {:>6}", cidr, val);
        count += 1;
    }
    println!("({} entries)", count);
    Ok(())
}
