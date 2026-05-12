//! Rust mirrors of the canonical Archeus BPF map value types declared in
//! `bpf/archeus.h`. **Layouts must match byte-for-byte** — these structs are
//! used to read out of pinned BPF maps via raw `u8` slices.
//!
//! Whenever you change `bpf/archeus.h`, mirror the change here.

#![deny(unsafe_op_in_unsafe_fn)]

pub const PIN_DIR: &str = "/sys/fs/bpf/archeus";

pub const SCORE_MAX: u32 = 1000;
pub const SCORE_DEFAULT: u32 = 800;
pub const THROTTLE_DEFAULT: u32 = 300;
pub const QUARANTINE_DEFAULT: u32 = 100;

pub const FLAG_QUARANTINE: u32 = 1 << 0;
pub const FLAG_THROTTLED: u32 = 1 << 1;
pub const FLAG_NET_ANOMALY: u32 = 1 << 2;
pub const FLAG_BEH_ANOMALY: u32 = 1 << 3;

pub const N_RULES: usize = 32;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TaskTrust {
    pub score: u32,
    pub last_event_ns: u64,
    pub flag_bits: u32,
    pub decay_class: u8,
    pub reserved: [u8; 3],
}
unsafe impl plain::Plain for TaskTrust {}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct FlowKey {
    pub family: u8,
    pub proto: u8,
    pub sport: u16, // network order
    pub dport: u16, // network order
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
    pub pid: u32,
}
unsafe impl plain::Plain for FlowKey {}

impl Default for FlowKey {
    fn default() -> Self {
        Self {
            family: 0,
            proto: 0,
            sport: 0,
            dport: 0,
            saddr: [0; 16],
            daddr: [0; 16],
            pid: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FlowVal {
    pub packets: u64,
    pub bytes: u64,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub flags: u32,
    pub dns_questions: u32,
}
unsafe impl plain::Plain for FlowVal {}

pub const FLOW_EVENT_NEW: u16 = 1;
pub const FLOW_EVENT_TCP_SYN: u16 = 2;
pub const FLOW_EVENT_TCP_RST: u16 = 3;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FlowEvent {
    pub ts_ns: u64,
    pub key: FlowKey,
    pub bytes: u32,
    pub kind: u16,
    pub reserved: u16,
}
unsafe impl plain::Plain for FlowEvent {}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ArcheusConfig {
    pub weight: [i32; N_RULES],
    pub throttle_threshold: u32,
    pub quarantine_threshold: u32,
    pub quarantine_cpu_mask: u32,
    pub watchdog_timeout_ns: u32,
}
unsafe impl plain::Plain for ArcheusConfig {}

impl Default for ArcheusConfig {
    fn default() -> Self {
        Self {
            weight: [0; N_RULES],
            throttle_threshold: THROTTLE_DEFAULT,
            quarantine_threshold: QUARANTINE_DEFAULT,
            quarantine_cpu_mask: 0x1,
            // brief §3.1 declares this u32; 5 s overflows so we cap at ~4.29 s
            // (u32::MAX). If a longer watchdog is needed, the field needs to
            // become u64 in both bpf/archeus.h and here.
            watchdog_timeout_ns: u32::MAX,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SchedEvent {
    pub ts_ns: u64,
    pub pid: u32,
    pub score: u32,
    pub archeus_weight: u32,
    pub slice_ns: u64,
    pub band: u8,
    pub reserved: [u8; 7],
}
unsafe impl plain::Plain for SchedEvent {}

pub const BAND_NORMAL: u8 = 0;
pub const BAND_THROTTLED: u8 = 1;
pub const BAND_QUARANTINED: u8 = 2;

/// Mirror of `bpf/score.bpf.h` `DET_*` reason codes.
pub const DET_FORK_BOMB: u32 = 1;
pub const DET_EXEC_TMP: u32 = 2;
pub const DET_OPEN_SHADOW: u32 = 3;
pub const DET_PTRACE_ATTACH: u32 = 4;
pub const DET_MPROTECT_RWX: u32 = 5;
pub const DET_PORT_SCAN: u32 = 6;
pub const DET_BLOCKLIST_HIT: u32 = 7;
pub const DET_SYN_SCAN: u32 = 8;

pub fn reason_name(r: u32) -> &'static str {
    match r {
        DET_FORK_BOMB => "FORK_BOMB",
        DET_EXEC_TMP => "EXEC_TMP",
        DET_OPEN_SHADOW => "OPEN_SHADOW",
        DET_PTRACE_ATTACH => "PTRACE_ATTACH",
        DET_MPROTECT_RWX => "MPROTECT_RWX",
        DET_PORT_SCAN => "PORT_SCAN",
        DET_BLOCKLIST_HIT => "BLOCKLIST_HIT",
        DET_SYN_SCAN => "SYN_SCAN",
        _ => "UNKNOWN",
    }
}

/// Mirror of `bpf/maps.bpf.h` `rate_state`. Used by archeus-ctl to inspect
/// fork_rate / connect_rate / syn_rate maps.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct RateState {
    pub window_start_ns: u64,
    pub count: u32,
    pub flagged: u32,
}
unsafe impl plain::Plain for RateState {}

/// Key for the ip_blocklist LPM trie.  Must match `struct ip_lpm_key` in archeus.h.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IpLpmKey {
    pub prefixlen: u32,
    pub addr: u32,   // network byte order
}
unsafe impl plain::Plain for IpLpmKey {}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct DetectEvent {
    pub ts_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub reason: u32,
    pub delta: i32,
    pub new_score: u32,
    pub reserved: u32,
    pub comm: [u8; 16],
}
unsafe impl plain::Plain for DetectEvent {}

impl DetectEvent {
    pub fn comm_str(&self) -> String {
        let end = self.comm.iter().position(|&b| b == 0).unwrap_or(self.comm.len());
        String::from_utf8_lossy(&self.comm[..end]).into_owned()
    }
}

/// Render the protocol number into a human-readable name.
pub fn proto_name(p: u8) -> &'static str {
    match p {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        58 => "icmpv6",
        _ => "?",
    }
}

/// Render an address slice (16 bytes, IPv4 right-aligned) as a string.
pub fn addr_str(family: u8, bytes: &[u8; 16]) -> String {
    if family == 4 {
        format!("{}.{}.{}.{}", bytes[12], bytes[13], bytes[14], bytes[15])
    } else if family == 6 {
        let mut groups = [0u16; 8];
        for i in 0..8 {
            groups[i] = u16::from_be_bytes([bytes[2 * i], bytes[2 * i + 1]]);
        }
        groups
            .iter()
            .map(|g| format!("{:x}", g))
            .collect::<Vec<_>>()
            .join(":")
    } else {
        "?".into()
    }
}
