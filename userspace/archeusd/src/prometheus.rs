//! Prometheus text-format metrics exporter for Archeus.
//!
//! Starts a tiny HTTP server on `addr` (default "0.0.0.0:9090").  Every
//! request to `GET /metrics` scrapes the live state from the shared `AppState`
//! and responds with the Prometheus exposition format (text/plain; version=0.0.4).
//!
//! No external prometheus crate — the exposition format is simple enough to
//! hand-format.

use crate::tui::AppState;
use archeus_types::{reason_name, QUARANTINE_DEFAULT, THROTTLE_DEFAULT};
use std::sync::{Arc, Mutex};

pub fn serve(addr: &str, state: Arc<Mutex<AppState>>) -> anyhow::Result<()> {
    let server = tiny_http::Server::http(addr)
        .map_err(|e| anyhow::anyhow!("prometheus server bind {}: {}", addr, e))?;
    log::info!("prometheus metrics at http://{}/metrics", addr);

    for request in server.incoming_requests() {
        if request.url() != "/metrics" {
            let _ = request.respond(tiny_http::Response::from_string("404 not found\n")
                .with_status_code(404));
            continue;
        }
        let body = {
            let s = state.lock().unwrap();
            render_metrics(&s)
        };
        let resp = tiny_http::Response::from_string(body)
            .with_header(
                "Content-Type: text/plain; version=0.0.4; charset=utf-8"
                    .parse::<tiny_http::Header>()
                    .unwrap(),
            );
        let _ = request.respond(resp);
    }
    Ok(())
}

fn render_metrics(s: &AppState) -> String {
    let mut out = String::with_capacity(2048);

    // ── Task counts ─────────────────────────────────────────────────
    let total = s.scoreboard.len();
    let throttled = s.scoreboard.iter()
        .filter(|e| e.score < THROTTLE_DEFAULT && e.score >= QUARANTINE_DEFAULT)
        .count();
    let quarantined = s.scoreboard.iter()
        .filter(|e| e.score < QUARANTINE_DEFAULT)
        .count();
    let normal = total - throttled - quarantined;

    out.push_str("# HELP archeus_tasks_total Tasks currently in trust scoreboard\n");
    out.push_str("# TYPE archeus_tasks_total gauge\n");
    out.push_str(&format!("archeus_tasks_total {}\n", total));

    out.push_str("# HELP archeus_tasks_by_band Tasks per scheduling band\n");
    out.push_str("# TYPE archeus_tasks_by_band gauge\n");
    out.push_str(&format!("archeus_tasks_by_band{{band=\"normal\"}} {}\n", normal));
    out.push_str(&format!("archeus_tasks_by_band{{band=\"throttle\"}} {}\n", throttled));
    out.push_str(&format!("archeus_tasks_by_band{{band=\"quarantine\"}} {}\n", quarantined));

    // ── Trust score stats ────────────────────────────────────────────
    if let Some(min) = s.scoreboard.iter().map(|e| e.score).min() {
        out.push_str("# HELP archeus_min_trust_score Minimum trust score (most suspicious)\n");
        out.push_str("# TYPE archeus_min_trust_score gauge\n");
        out.push_str(&format!("archeus_min_trust_score {}\n", min));
    }

    // ── Detections ───────────────────────────────────────────────────
    out.push_str("# HELP archeus_detections_total Detection events since start\n");
    out.push_str("# TYPE archeus_detections_total counter\n");
    for (reason_code, count) in &s.detection_counts {
        out.push_str(&format!(
            "archeus_detections_total{{reason=\"{}\"}} {}\n",
            reason_name(*reason_code),
            count,
        ));
    }

    // ── Flow events ──────────────────────────────────────────────────
    out.push_str("# HELP archeus_flow_events_total XDP flow events since start\n");
    out.push_str("# TYPE archeus_flow_events_total counter\n");
    out.push_str(&format!("archeus_flow_events_total {}\n", s.flow_event_count));

    out
}
