"""
Archeus architecture diagram — generates docs/architecture.png
Run:  python3 docs/gen_arch_diagram.py
"""
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

# ── Palette ───────────────────────────────────────────────────────────────────
C_BPF      = '#1D4ED8'
C_BPF_BG   = '#DBEAFE'
C_SCORE    = '#B91C1C'
C_SCORE_BG = '#FEE2E2'
C_MAP      = '#92400E'
C_MAP_BG   = '#FEF3C7'
C_TSB      = '#78350F'
C_TSB_BG   = '#FDE68A'
C_SCHED    = '#3730A3'
C_SCHED_BG = '#E0E7FF'
C_USR      = '#065F46'
C_USR_BG   = '#D1FAE5'
C_RATE     = '#374151'
C_RATE_BG  = '#F1F5F9'
C_BL       = '#5B21B6'
C_BL_BG    = '#EDE9FE'
C_PANEL    = '#F8FAFC'

# ── Canvas ────────────────────────────────────────────────────────────────────
FW, FH = 36, 24
fig, ax = plt.subplots(figsize=(FW, FH))
ax.set_xlim(0, FW); ax.set_ylim(0, FH)
ax.axis('off')
fig.patch.set_facecolor(C_PANEL)
ax.set_facecolor(C_PANEL)

# ── Drawing primitives ────────────────────────────────────────────────────────
def rbox(x, y, w, h, bg, edge, lw=2.4, zorder=2, r=0.3):
    p = FancyBboxPatch((x, y), w, h,
                        boxstyle=f"round,pad=0,rounding_size={r}",
                        facecolor=bg, edgecolor=edge,
                        linewidth=lw, zorder=zorder, clip_on=False)
    ax.add_patch(p)

def txt(x, y, s, size, color, bold=False, align='center', zorder=5, italic=False):
    ax.text(x, y, s, ha=align, va='center', fontsize=size,
            color=color, fontweight='bold' if bold else 'normal',
            fontstyle='italic' if italic else 'normal', zorder=zorder)

def card(x, y, w, h, bg, edge, title, sub1='', sub2='',
         tc=None, lw=2.4):
    """Rounded card with up to 3 lines. Title bold, subs smaller."""
    if tc is None:
        tc = edge
    rbox(x, y, w, h, bg, edge, lw=lw)
    cx = x + w / 2
    if sub1 and sub2:
        txt(cx, y + h * 0.74, title, 15, tc, bold=True)
        txt(cx, y + h * 0.48, sub1,  11, '#374151')
        txt(cx, y + h * 0.21, sub2,  10, '#6B7280')
    elif sub1:
        txt(cx, y + h * 0.67, title, 15, tc, bold=True)
        txt(cx, y + h * 0.28, sub1,  11, '#374151')
    else:
        txt(cx, y + h / 2,   title, 15, tc, bold=True)

def arr(x1, y1, x2, y2, col, lw=2.2, dashed=False, bidir=False):
    style = '<->' if bidir else '->'
    ls    = (0, (6, 4)) if dashed else 'solid'
    ax.annotate('', xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle=style, color=col, lw=lw,
                                linestyle=ls, connectionstyle='arc3,rad=0'),
                zorder=7)

def elbw(x1, y1, x2, y2, col, lw=1.8, dashed=False):
    ls = (0, (6, 4)) if dashed else 'solid'
    ax.annotate('', xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle='->', color=col, lw=lw,
                                linestyle=ls,
                                connectionstyle='angle,angleA=0,angleB=90,rad=8'),
                zorder=7)

def stag(x, y, text, color):
    txt(x, y, text, 12, color, bold=True, italic=True, align='left')

# ── Region backgrounds ────────────────────────────────────────────────────────
# Kernel
rbox(0.3, 1.0, 22.0, 22.4, '#EFF6FF', '#93C5FD', lw=3.0, zorder=0, r=0.5)
txt(0.7, 23.2, 'Linux Kernel  (BPF)', 20, C_BPF, bold=True, align='left')

# Userspace
rbox(23.2, 1.0, 12.5, 22.4, '#F0FDF4', '#6EE7B7', lw=3.0, zorder=0, r=0.5)
txt(23.5, 23.2, 'Userspace  (Rust)', 20, C_USR, bold=True, align='left')

# ── Page title ────────────────────────────────────────────────────────────────
txt(18, 23.7, 'Archeus v0.1.0 — Full System Architecture',
    24, '#0F172A', bold=True)
txt(18, 23.25,
    'All components share state through pinned BPF maps at  /sys/fs/bpf/archeus/',
    13, '#64748B', italic=True)

# ═════════════════════════════════════════════════════════════════════
#  ROW 1 — BPF Hook Programs          y = 20.0..22.2
# ═════════════════════════════════════════════════════════════════════
stag(0.5, 22.3, 'Stage 1 — BPF Hook Programs', C_BPF)
Y1, H1 = 20.0, 2.0

card(0.5,  Y1, 6.8, H1, C_BPF_BG, C_BPF,
     'archeus_xdp_flow',
     'SEC("xdp")   •   xdp_flow.bpf.c',
     'parse ETH/IP/TCP  •  upsert flow_stats  •  emit flow_event')

card(8.0,  Y1, 6.8, H1, C_BPF_BG, C_BPF,
     'archeus_tc_egress',
     'SEC("tc/egress")   •   tc_egress.bpf.c',
     'SYN-scan rate window  •  LPM blocklist check  •  TC_ACT_OK')

card(15.3, Y1, 6.7, H1, C_BPF_BG, C_BPF,
     'LSM hooks + kprobes',
     'detector.bpf.c   •   rules 1–6',
     'fork_bomb / exec_tmp / open_shadow / ptrace / mprotect / port_scan')

# ═════════════════════════════════════════════════════════════════════
#  ROW 2 — Score Engine               y = 17.0..19.5
# ═════════════════════════════════════════════════════════════════════
stag(0.5, 19.8, 'Stage 2 — Score Engine', C_SCORE)
Y2, H2 = 17.0, 2.5

rbox(3.5, Y2, 15.5, H2, C_SCORE_BG, C_SCORE, lw=2.8)
cx2 = 3.5 + 15.5 / 2
txt(cx2, Y2 + H2 * 0.74, 'score_dec ( tgid,  delta,  reason )', 17, C_SCORE, bold=True)
txt(cx2, Y2 + H2 * 0.48,
    '8-iter  #pragma unroll  cmpxchg loop  •  clamped at 0  •  score.bpf.h', 12, '#374151')
txt(cx2, Y2 + H2 * 0.21,
    'atomically subtracts delta from task_trust.score  |  emits detect_event to event_ringbuf',
    11, '#6B7280')

# ═════════════════════════════════════════════════════════════════════
#  ROW 3 — Ring Buffers               y = 14.0..16.5
# ═════════════════════════════════════════════════════════════════════
stag(0.5, 16.8, 'Stage 3 — Ring Buffers  (kernel → userspace)', C_MAP)
Y3, H3 = 14.0, 2.5

card(0.5,  Y3, 6.8, H3, C_MAP_BG, C_MAP,
     'flow_ringbuf',
     'BPF_MAP_TYPE_RINGBUF   •   1 MiB',
     'flow_event { kind, key{saddr,daddr,sport,dport,proto}, pid, comm }')

card(8.0,  Y3, 6.8, H3, C_MAP_BG, C_MAP,
     'event_ringbuf',
     'BPF_MAP_TYPE_RINGBUF   •   1 MiB',
     'detect_event { pid, comm[16], reason, delta, new_score }')

card(15.3, Y3, 6.7, H3, C_MAP_BG, C_MAP,
     'sched_ringbuf',
     'BPF_MAP_TYPE_RINGBUF   •   256 KiB',
     'sched_event { pid, score, band }')

# ═════════════════════════════════════════════════════════════════════
#  ROW 4 — Pinned Shared Maps         y = 10.5..13.5
# ═════════════════════════════════════════════════════════════════════
stag(0.5, 13.8, 'Stage 4 — Pinned Shared Maps  (/sys/fs/bpf/archeus/)', C_MAP)
Y4, H4 = 10.5, 3.0

# trust_scoreboard (wide)
rbox(0.5, Y4, 12.0, H4, C_TSB_BG, '#D97706', lw=2.8)
cx4 = 0.5 + 12.0 / 2
txt(cx4, Y4 + H4 * 0.76, 'trust_scoreboard', 17, C_TSB, bold=True)
txt(cx4, Y4 + H4 * 0.52,
    'BPF_MAP_TYPE_HASH   •   max_entries = 65536   •   LIBBPF_PIN_BY_NAME', 12, '#374151')
txt(cx4, Y4 + H4 * 0.24,
    'key: u32 tgid        value: task_trust { u32 score;  u32 flags;  char comm[16]; }',
    11, '#374151')

# archeus_cfg
card(13.0, Y4, 4.5, H4, C_MAP_BG, C_MAP,
     'archeus_cfg',
     'BPF_MAP_TYPE_ARRAY   •   1 entry',
     'ArcheusConfig { throttle, quarantine,\nwatchdog_timeout_ns, weight[8] }')

# watchdog_map
card(17.8, Y4, 4.5, H4, C_MAP_BG, C_MAP,
     'watchdog_map',
     'BPF_MAP_TYPE_ARRAY   •   1 entry',
     'u64 last_heartbeat_ns\nquarantine starvation guard (30 s)')

# ═════════════════════════════════════════════════════════════════════
#  ROW 5 — Rate + Blocklist Maps      y = 7.2..9.7
# ═════════════════════════════════════════════════════════════════════
stag(0.5, 10.3, 'Stage 5 — Per-PID Rate Limiters  +  IP Blocklist', C_RATE)
Y5, H5 = 7.2, 2.5

card(0.5,  Y5, 4.8, H5, C_RATE_BG, C_RATE,
     'connect_rate',
     'LRU_HASH   •   65536 entries',
     'key: u32 tgid\nRule 6: port_scan  (-100)')

card(5.7,  Y5, 4.8, H5, C_RATE_BG, C_RATE,
     'fork_rate',
     'LRU_HASH   •   65536 entries',
     'key: u32 tgid\nRule 1: fork_bomb  (-50)')

card(10.9, Y5, 4.8, H5, C_RATE_BG, C_RATE,
     'syn_rate',
     'LRU_HASH   •   65536 entries',
     'key: u32 tgid\nRule 8: syn_scan  (-100)')

card(16.1, Y5, 6.2, H5, C_BL_BG, C_BL,
     'ip_blocklist',
     'LPM_TRIE   •   4096   •   BPF_F_NO_PREALLOC',
     'key: ip_lpm_key { u32 prefixlen; u8 addr[4]; }\nRule 7: blocklist_hit  (-200)')

# ═════════════════════════════════════════════════════════════════════
#  ROW 6 — sched_ext Scheduler        y = 3.8..7.0
# ═════════════════════════════════════════════════════════════════════
stag(0.5, 7.0, 'Stage 6 — sched_ext Enforcement  (scx_archeus)', C_SCHED)
Y6, H6 = 3.8, 3.0

rbox(0.8, Y6, 21.5, H6, C_SCHED_BG, C_SCHED, lw=2.8)
cx6 = 0.8 + 21.5 / 2
txt(cx6, Y6 + H6 * 0.78, 'scx_archeus   (sched_ext scheduler)', 18, C_SCHED, bold=True)
txt(cx6, Y6 + H6 * 0.52,
    'scheds/scx_archeus.bpf.c   •   struct_ops:  select_cpu  |  enqueue  |  dispatch  |  running  |  stopping  |  enable  |  init  |  exit',
    11, '#374151')
txt(cx6, Y6 + H6 * 0.24,
    'score_to_policy():   score >= 300  →  NORMAL (full weight)   |   100 <= score < 300  →  THROTTLE (vtime x10)   |   score < 100  →  QUARANTINE (vtime x1000)',
    12, '#374151')

# ── Info / Trust Score panel ──────────────────────────────────────────────────
rbox(0.5, 1.1, 22.0, 2.4, 'white', '#CBD5E1', lw=1.8, zorder=2)
cx_info = 0.5 + 22.0 / 2
txt(cx_info, 1.1 + 2.4 * 0.78, 'Trust Score Model:  u32  [0 … 1000]   default = 800', 14, '#0F172A', bold=True)
txt(cx_info, 1.1 + 2.4 * 0.50,
    'Decay: +5 / sec (idle tasks, archeusd decay_loop)   •   Quarantine guard: SIGTERM after 30 s   •   Watchdog heartbeat: 1 s',
    12, '#374151')
txt(cx_info, 1.1 + 2.4 * 0.22,
    'NORMAL  score >= 300  (full CPU weight)   |   THROTTLE  100 <= score < 300  (1/10 weight)   |   QUARANTINE  score < 100  (1/1000 weight)',
    12, '#374151')

# ═════════════════════════════════════════════════════════════════════
#  USERSPACE BOXES
# ═════════════════════════════════════════════════════════════════════
UX, UW, UH, UGAP = 23.5, 12.0, 2.8, 0.5

u_items = [
    ('archeusd',
     'userspace/archeusd/src/main.rs',
     '8 subcommands:  init  detect  monitor  tc  config  cleanup  score  watchdog'),
    ('ratatui TUI',
     'src/tui.rs   •   AppState shared via Arc<Mutex<AppState>>',
     '4 panes:  Trust Scoreboard  /  Detection Events  /  Scheduler Stats  /  Flow Events'),
    ('Prometheus server',
     'src/prometheus.rs   •   :9090/metrics   •   tiny_http',
     'archeus_score{pid,comm}   archeus_band_count{band}   archeus_flow_total'),
    ('archeus-ctl',
     'userspace/archeus-ctl/src/main.rs',
     'set-score   get-score   del   dump   •   blocklist  add | del | list'),
    ('config.rs  (hot-reload)',
     'src/config.rs   •   TOML + inotify watcher',
     'parse archeus.toml  →  ArcheusConfig  →  write archeus_cfg BPF map'),
    ('archeus-types',
     'userspace/archeus-types/src/lib.rs',
     'Rust mirrors:  task_trust  detect_event  flow_event  sched_event  + helpers'),
]

u_y_positions = []
y_cursor = 1.0 + (6 * UH + 5 * UGAP)   # stack from top
for title, sub1, sub2 in u_items:
    card(UX, y_cursor, UW, UH, C_USR_BG, C_USR, title, sub1, sub2)
    u_y_positions.append(y_cursor)
    y_cursor -= (UH + UGAP)

# ═════════════════════════════════════════════════════════════════════
#  ARROWS
# ═════════════════════════════════════════════════════════════════════
# BPF programs → score_dec
arr(3.9,  Y1,       8.0,  Y2 + H2, C_BPF, lw=2.2)
arr(11.4, Y1,      11.25, Y2 + H2, C_BPF, lw=2.2)
arr(18.65, Y1,     16.5,  Y2 + H2, C_BPF, lw=2.2)

# XDP → flow_ringbuf (dashed)
arr(3.9, Y1, 3.9, Y3 + H3, '#2563EB', lw=1.8, dashed=True)

# score_dec → event_ringbuf
arr(11.25, Y2, 11.4, Y3 + H3, C_SCORE, lw=2.4)

# score_dec → trust_scoreboard
arr(8.5, Y2, 6.5, Y4 + H4, C_SCORE, lw=2.4)

# ring buffers → archeusd (drain, dashed)
asd_y = u_y_positions[0]
elbw(3.9,  Y3, UX, asd_y + UH * 0.7, '#475569', lw=1.8, dashed=True)
elbw(11.4, Y3, UX, asd_y + UH * 0.5, '#475569', lw=1.8, dashed=True)
elbw(18.65, Y3, UX, asd_y + UH * 0.3, '#475569', lw=1.8, dashed=True)

# trust_scoreboard → scx_archeus
arr(6.5, Y4, 6.5, Y6 + H6, C_TSB, lw=2.4)

# archeus_cfg → scx_archeus (dashed)
arr(15.25, Y4, 13.5, Y6 + H6, C_MAP, lw=1.8, dashed=True)

# watchdog_map → scx_archeus (dashed)
arr(20.05, Y4, 19.5, Y6 + H6, C_MAP, lw=1.8, dashed=True)

# rate maps → score_dec
for cx in [2.9, 8.1, 13.3]:
    arr(cx, Y5 + H5, cx, Y2, '#9CA3AF', lw=1.5, dashed=True)
# blocklist → score_dec
elbw(19.2, Y5 + H5, 16.5, Y2, C_BL, lw=1.5, dashed=True)

# scx_archeus → sched_ringbuf
arr(18.7, Y6 + H6, 18.65, Y3, C_SCHED, lw=1.8, dashed=True)

# archeus-ctl ↔ trust_scoreboard
ctl_y = u_y_positions[3]
ax.annotate('', xy=(12.5, Y4 + 1.5), xytext=(UX, ctl_y + UH * 0.5),
            arrowprops=dict(arrowstyle='<->', color='#059669', lw=2.2,
                            linestyle=(0, (6, 4)),
                            connectionstyle='arc3,rad=-0.15'), zorder=7)
txt(18.0, Y4 - 0.6, 'set-score / get-score / dump', 11, '#059669', italic=True)

# config.rs → archeus_cfg
cfg_y = u_y_positions[4]
ax.annotate('', xy=(15.25, Y4 + 0.7), xytext=(UX, cfg_y + UH * 0.5),
            arrowprops=dict(arrowstyle='->', color='#64748B', lw=1.8,
                            linestyle=(0, (6, 4)),
                            connectionstyle='arc3,rad=-0.12'), zorder=7)
txt(19.5, Y4 - 1.2, 'TOML  →  BPF map', 11, '#64748B', italic=True)

# archeusd → ratatui → prometheus (internal chain)
asd_mid_x = UX + UW / 2
arr(asd_mid_x, u_y_positions[0], asd_mid_x, u_y_positions[1] + UH, C_USR, lw=2.0)
arr(asd_mid_x, u_y_positions[1], asd_mid_x, u_y_positions[2] + UH, C_USR, lw=2.0)

# ── Legend ────────────────────────────────────────────────────────────────────
items = [
    (C_BPF,    C_BPF_BG,   'BPF programs'),
    (C_SCORE,  C_SCORE_BG, 'Score engine'),
    (C_TSB,    C_TSB_BG,   'BPF maps'),
    (C_SCHED,  C_SCHED_BG, 'sched_ext'),
    (C_RATE,   C_RATE_BG,  'Rate maps'),
    (C_BL,     C_BL_BG,    'ip_blocklist'),
    (C_USR,    C_USR_BG,   'Userspace'),
]
LX, LY = 23.5, 1.0 + (6 * UH + 5 * UGAP) + 0.5
txt(LX + 5.5, LY + 0.3, 'Legend', 14, '#0F172A', bold=True)
for i, (edge, bg, label_) in enumerate(items):
    lx = LX + i * (UW / len(items))
    rbox(lx, LY - 0.45, 1.4, 0.55, bg, edge, lw=1.5, zorder=4, r=0.1)
    txt(lx + 0.7, LY - 0.18, label_, 10, edge, bold=True)

plt.tight_layout(pad=0.2)
out = '/home/the_shant/Archeus/docs/architecture.png'
plt.savefig(out, dpi=180, bbox_inches='tight', facecolor=C_PANEL)
print(f'Saved {out}')
