//! Ratatui 4-pane live dashboard for Archeus.
//!
//! Layout:
//!  ┌──────────────────────────┬──────────────────────────┐
//!  │  Trust Table             │  Detection Events        │
//!  │  (sorted score asc)      │  (ring buffer, newest ↓) │
//!  ├──────────────────────────┼──────────────────────────┤
//!  │  Scheduler Stats         │  Flow Events             │
//!  │  NORMAL / THROTTLE / Q   │  (ring buffer, newest ↓) │
//!  └──────────────────────────┴──────────────────────────┘
//!  [q/Ctrl-C = quit]
//!
//! `AppState` is the shared mutable state updated by the monitor loop and read
//! by the Prometheus server.

use anyhow::Result;
use archeus_types::{reason_name, DetectEvent, FlowEvent, SchedEvent, BAND_NORMAL,
    BAND_QUARANTINED, BAND_THROTTLED, FLOW_EVENT_NEW, FLOW_EVENT_TCP_RST, FLOW_EVENT_TCP_SYN,
    QUARANTINE_DEFAULT, THROTTLE_DEFAULT, addr_str, proto_name};
use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table},
    Terminal,
};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const EVENT_RING: usize = 40;   /* how many events to keep in each ring buffer */

/// Scoreboard entry — one row in the trust table.
#[derive(Clone)]
pub struct ScoreEntry {
    pub pid: u32,
    pub comm: String,
    pub score: u32,
    pub band: &'static str,
    #[allow(dead_code)]
    pub flags: u32,
}

/// Detection event entry for the events pane.
#[derive(Clone)]
pub struct DetectEntry {
    pub pid: u32,
    pub comm: String,
    pub reason: String,
    pub delta: i32,
    pub new_score: u32,
}

/// Flow event entry for the flow pane.
#[derive(Clone)]
pub struct FlowEntry {
    pub kind: &'static str,
    pub proto: &'static str,
    pub src: String,
    pub dst: String,
}

/// Scheduler event entry for the stats pane.
#[derive(Clone)]
pub struct SchedEntry {
    pub pid: u32,
    pub score: u32,
    pub band: &'static str,
}

/// Shared live state.  Updated by the monitor loop threads, read by the TUI
/// render loop and the Prometheus server.
#[derive(Default)]
pub struct AppState {
    pub scoreboard: Vec<ScoreEntry>,
    pub detect_ring: Vec<DetectEntry>,
    pub flow_ring: Vec<FlowEntry>,
    pub sched_ring: Vec<SchedEntry>,
    pub detection_counts: HashMap<u32, u64>,
    pub flow_event_count: u64,
    pub uptime_secs: u64,
}

impl AppState {
    pub fn push_detect(&mut self, ev: &DetectEvent) {
        let entry = DetectEntry {
            pid: ev.pid,
            comm: ev.comm_str(),
            reason: reason_name(ev.reason).to_string(),
            delta: ev.delta,
            new_score: ev.new_score,
        };
        if self.detect_ring.len() >= EVENT_RING {
            self.detect_ring.remove(0);
        }
        self.detect_ring.push(entry);
        *self.detection_counts.entry(ev.reason).or_insert(0) += 1;
    }

    pub fn push_flow(&mut self, ev: &FlowEvent) {
        let kind = match ev.kind {
            FLOW_EVENT_NEW => "NEW",
            FLOW_EVENT_TCP_SYN => "SYN",
            FLOW_EVENT_TCP_RST => "RST",
            _ => "?",
        };
        let key = ev.key;
        let src = format!("{}:{}", addr_str(key.family, &key.saddr), u16::from_be(key.sport));
        let dst = format!("{}:{}", addr_str(key.family, &key.daddr), u16::from_be(key.dport));
        let entry = FlowEntry { kind, proto: proto_name(key.proto), src, dst };
        if self.flow_ring.len() >= EVENT_RING {
            self.flow_ring.remove(0);
        }
        self.flow_ring.push(entry);
        self.flow_event_count += 1;
    }

    pub fn push_sched(&mut self, ev: &SchedEvent) {
        let band = match ev.band {
            BAND_NORMAL => "NORMAL",
            BAND_THROTTLED => "THROTTLE",
            BAND_QUARANTINED => "QUARANTINE",
            _ => "?",
        };
        let entry = SchedEntry { pid: ev.pid, score: ev.score, band };
        if self.sched_ring.len() >= EVENT_RING {
            self.sched_ring.remove(0);
        }
        self.sched_ring.push(entry);
    }

    pub fn update_scoreboard(&mut self, mut entries: Vec<ScoreEntry>) {
        entries.sort_by_key(|e| e.score);
        self.scoreboard = entries;
    }

    pub fn band_counts(&self) -> (usize, usize, usize) {
        let t = self.scoreboard.iter()
            .filter(|e| e.score < THROTTLE_DEFAULT && e.score >= QUARANTINE_DEFAULT)
            .count();
        let q = self.scoreboard.iter()
            .filter(|e| e.score < QUARANTINE_DEFAULT)
            .count();
        let n = self.scoreboard.len() - t - q;
        (n, t, q)
    }
}

pub fn run_tui(state: Arc<Mutex<AppState>>) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = tui_loop(&mut terminal, state);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    result
}

fn tui_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    state: Arc<Mutex<AppState>>,
) -> Result<()> {
    loop {
        terminal.draw(|f| {
            let s = state.lock().unwrap();
            render(f, &s);
        })?;

        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(k) = event::read()? {
                match k.code {
                    KeyCode::Char('q') => break,
                    KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => break,
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn score_style(score: u32) -> Style {
    if score < QUARANTINE_DEFAULT {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else if score < THROTTLE_DEFAULT {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Green)
    }
}

fn render(f: &mut ratatui::Frame, s: &AppState) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(0), Constraint::Length(1)])
        .split(f.area());

    let panes = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(outer[0]);

    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(panes[0]);

    let bot = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(panes[1]);

    // ── Trust Table (top-left) ───────────────────────────────────────
    let header = Row::new(vec!["PID", "COMM", "SCORE", "BAND"])
        .style(Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED));
    let rows: Vec<Row> = s.scoreboard.iter().take(top[0].height as usize - 3).map(|e| {
        let st = score_style(e.score);
        Row::new(vec![
            Cell::from(e.pid.to_string()),
            Cell::from(e.comm.as_str()),
            Cell::from(e.score.to_string()).style(st),
            Cell::from(e.band),
        ])
    }).collect();
    let table = Table::new(rows, [
        Constraint::Length(7),
        Constraint::Length(16),
        Constraint::Length(6),
        Constraint::Length(10),
    ])
    .header(header)
    .block(Block::default()
        .title(format!(" Trust Scoreboard ({} tasks) ", s.scoreboard.len()))
        .borders(Borders::ALL));
    f.render_widget(table, top[0]);

    // ── Detection Events (top-right) ─────────────────────────────────
    let det_lines: Vec<Line> = s.detect_ring.iter().rev().take(top[1].height as usize - 2).map(|e| {
        Line::from(vec![
            Span::styled(format!("{:<6} ", e.pid), Style::default().fg(Color::Cyan)),
            Span::styled(format!("{:<12} ", e.comm), Style::default()),
            Span::styled(format!("{:<14} ", e.reason), Style::default().fg(Color::Yellow)),
            Span::styled(format!("{:+} → {}", e.delta, e.new_score), score_style(e.new_score)),
        ])
    }).collect();
    let det_widget = Paragraph::new(det_lines)
        .block(Block::default().title(" Detection Events ").borders(Borders::ALL));
    f.render_widget(det_widget, top[1]);

    // ── Scheduler Stats (bottom-left) ────────────────────────────────
    let (n, t, q) = s.band_counts();
    let mut sched_text: Vec<Line> = vec![
        Line::from(vec![
            Span::styled("NORMAL:     ", Style::default().fg(Color::Green)),
            Span::raw(format!("{:>4} tasks", n)),
        ]),
        Line::from(vec![
            Span::styled("THROTTLE:   ", Style::default().fg(Color::Yellow)),
            Span::raw(format!("{:>4} tasks", t)),
        ]),
        Line::from(vec![
            Span::styled("QUARANTINE: ", Style::default().fg(Color::Red)),
            Span::raw(format!("{:>4} tasks", q)),
        ]),
        Line::from(""),
    ];
    for e in s.sched_ring.iter().rev().take(bot[0].height as usize - 6) {
        let band_color = match e.band {
            "NORMAL" => Color::Green,
            "THROTTLE" => Color::Yellow,
            _ => Color::Red,
        };
        sched_text.push(Line::from(vec![
            Span::styled(format!("pid={:<6} ", e.pid), Style::default().fg(Color::Cyan)),
            Span::styled(format!("score={:<4} ", e.score), score_style(e.score)),
            Span::styled(e.band, Style::default().fg(band_color)),
        ]));
    }
    let sched_widget = Paragraph::new(sched_text)
        .block(Block::default().title(" Scheduler ").borders(Borders::ALL));
    f.render_widget(sched_widget, bot[0]);

    // ── Flow Events (bottom-right) ───────────────────────────────────
    let flow_lines: Vec<Line> = s.flow_ring.iter().rev().take(bot[1].height as usize - 2).map(|e| {
        let kind_color = match e.kind {
            "SYN" => Color::Yellow,
            "RST" => Color::Red,
            _ => Color::Cyan,
        };
        Line::from(vec![
            Span::styled(format!("{:<3} ", e.kind), Style::default().fg(kind_color)),
            Span::styled(format!("{:<4} ", e.proto), Style::default().fg(Color::Gray)),
            Span::raw(format!("{} → {}", e.src, e.dst)),
        ])
    }).collect();
    let flow_widget = Paragraph::new(flow_lines)
        .block(Block::default()
            .title(format!(" Flow Events (total={}) ", s.flow_event_count))
            .borders(Borders::ALL));
    f.render_widget(flow_widget, bot[1]);

    // ── Status bar (bottom) ──────────────────────────────────────────
    let status = Paragraph::new(Line::from(vec![
        Span::styled(" Archeus ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(format!("uptime={}s  ", s.uptime_secs)),
        Span::styled("[q] quit", Style::default().fg(Color::DarkGray)),
    ]));
    f.render_widget(status, outer[1]);
}
