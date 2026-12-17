//! Prometheus-style metrics for one shard.
//!
//! The packet loop publishes a snapshot of its counters once per second. The
//! HTTP endpoint in `pnet-server` renders this struct. Counters are monotonic
//! unless the process restarts; gauges carry the current value.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct Metrics {
    pub sessions: AtomicU64,
    pub sessions_peak: AtomicU64,
    pub handshakes: AtomicU64,
    pub handshake_failures: AtomicU64,
    pub handshake_rate_limited: AtomicU64,
    pub join_rejected: AtomicU64,
    pub join_verify_queue_full: AtomicU64,
    pub cookies_challenged: AtomicU64,
    pub cookie_failures: AtomicU64,
    pub migrations: AtomicU64,
    pub key_rekeys: AtomicU64,
    pub packets_in: AtomicU64,
    pub packets_out: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub snapshots_sent: AtomicU64,
    pub delta_snapshots: AtomicU64,
    pub compressed_snapshots: AtomicU64,
    pub inputs: AtomicU64,
    pub violations: AtomicU64,
    pub send_errors: AtomicU64,
    pub recv_errors: AtomicU64,
    pub recv_dropped: AtomicU64,
    pub reliable_sent: AtomicU64,
    pub reliable_retransmits: AtomicU64,
    pub world_players: AtomicU64,
    pub tick: AtomicU64,
    pub snapshot_pass_last_ms: AtomicU64,
    pub snapshot_pass_max_ms: AtomicU64,
    pub snapshot_pass_p95_us: AtomicU64,
    pub state10_sessions: AtomicU64,
    pub state10_keyframes: AtomicU64,
    pub state10_deltas: AtomicU64,
    pub state10_key_resends: AtomicU64,
    pub state10_nacks: AtomicU64,
    pub state10_bytes: AtomicU64,
    pub loop_lag_max_ms: AtomicU64,
    pub flow_paced: AtomicU64,
    /// Fixed point: percent times 100.
    pub flow_loss_pct_x100: AtomicU64,
    /// Fixed point: Hz times 100.
    pub flow_rate_hz_x100: AtomicU64,
    pub flow_cwnd_bytes: AtomicU64,
    /// Fixed point: milliseconds times 100.
    pub flow_rtt_ms_x100: AtomicU64,
}

impl Metrics {
    /// Render the Prometheus text exposition format.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(4096);
        out.push_str("# HELP pnet_build_info Version information for this shard.\n");
        out.push_str("# TYPE pnet_build_info gauge\n");
        let _ = writeln!(out, "pnet_build_info{{version=\"{}\"}} 1", crate::VERSION);
        macro_rules! emit {
            ($(($field:ident, $name:literal, $help:literal)),* $(,)?) => {
                $(
                    let _ = writeln!(out, "# HELP pnet_{} {}", $name, $help);
                    let _ = writeln!(out, "# TYPE pnet_{} gauge", $name);
                    let _ = writeln!(
                        out,
                        "pnet_{} {}",
                        $name,
                        self.$field.load(Ordering::Relaxed)
                    );
                )*
            };
        }
        emit!(
            (sessions, "sessions", "Live sessions on this shard."),
            (sessions_peak, "sessions_peak", "Peak live sessions."),
            (handshakes, "handshakes", "Completed handshakes."),
            (
                handshake_failures,
                "handshake_failures",
                "Handshakes that failed before a session."
            ),
            (
                handshake_rate_limited,
                "handshake_rate_limited",
                "Handshake attempts rejected by the per-IP budget."
            ),
            (join_rejected, "join_rejected", "Join tokens rejected."),
            (
                join_verify_queue_full,
                "join_verify_queue_full",
                "Token inits dropped because the verify queue was full."
            ),
            (
                cookies_challenged,
                "cookies_challenged",
                "Stateless cookie challenges sent."
            ),
            (
                cookie_failures,
                "cookie_failures",
                "Cookie-bearing inits with a bad cookie."
            ),
            (migrations, "migrations", "Sessions moved to a new path."),
            (key_rekeys, "key_rekeys", "Key epochs across live sessions."),
            (packets_in, "packets_in", "Datagrams received."),
            (packets_out, "packets_out", "Datagrams sent."),
            (bytes_in, "bytes_in", "Payload bytes received."),
            (bytes_out, "bytes_out", "Payload bytes sent."),
            (snapshots_sent, "snapshots_sent", "Snapshots sent."),
            (
                delta_snapshots,
                "delta_snapshots",
                "Snapshots sent as deltas."
            ),
            (
                compressed_snapshots,
                "compressed_snapshots",
                "Snapshots sent compressed."
            ),
            (inputs, "inputs", "Accepted player inputs."),
            (
                violations,
                "violations",
                "Inputs rejected by the world validator."
            ),
            (send_errors, "send_errors", "Send errors."),
            (recv_errors, "recv_errors", "Receive errors."),
            (
                recv_dropped,
                "recv_dropped",
                "Datagrams refused because the packet loop was behind."
            ),
            (reliable_sent, "reliable_sent", "Reliable frames enqueued."),
            (
                reliable_retransmits,
                "reliable_retransmits",
                "Reliable frame retransmits."
            ),
            (
                world_players,
                "world_players",
                "Players in the authoritative world."
            ),
            (tick, "tick", "Authoritative world tick."),
            (
                snapshot_pass_last_ms,
                "snapshot_pass_last_ms",
                "Duration of the last snapshot pass."
            ),
            (
                snapshot_pass_max_ms,
                "snapshot_pass_max_ms",
                "Maximum snapshot pass duration."
            ),
            (
                snapshot_pass_p95_us,
                "snapshot_pass_p95_us",
                "95th percentile snapshot pass duration, microseconds."
            ),
            (
                state10_sessions,
                "state10_sessions",
                "Players on the protocol 10 state wire."
            ),
            (
                state10_keyframes,
                "state10_keyframes",
                "Protocol 10 keyframes sent."
            ),
            (
                state10_deltas,
                "state10_deltas",
                "Protocol 10 delta frames sent."
            ),
            (
                state10_key_resends,
                "state10_key_resends",
                "Keyframes repeated because no ACK arrived in time."
            ),
            (
                state10_nacks,
                "state10_nacks",
                "Keyframes a client reported as missing."
            ),
            (
                state10_bytes,
                "state10_bytes",
                "Protocol 10 state bytes before encryption."
            ),
            (
                loop_lag_max_ms,
                "loop_lag_max_ms",
                "Maximum event-loop lag."
            ),
            (flow_paced, "flow_paced", "Pacing or congestion skips.")
        );
        for (name, help, value) in [
            (
                "flow_loss_pct",
                "Average congestion-control loss estimate, percent.",
                self.flow_loss_pct_x100.load(Ordering::Relaxed) as f64 / 100.0,
            ),
            (
                "flow_rate_hz",
                "Average congestion-control target rate, Hz.",
                self.flow_rate_hz_x100.load(Ordering::Relaxed) as f64 / 100.0,
            ),
            (
                "flow_cwnd_bytes",
                "Average congestion window, bytes.",
                self.flow_cwnd_bytes.load(Ordering::Relaxed) as f64,
            ),
            (
                "flow_rtt_ms",
                "Average congestion-control RTT, milliseconds.",
                self.flow_rtt_ms_x100.load(Ordering::Relaxed) as f64 / 100.0,
            ),
        ] {
            let _ = writeln!(out, "# HELP pnet_{name} {help}");
            let _ = writeln!(out, "# TYPE pnet_{name} gauge");
            let _ = writeln!(out, "pnet_{name} {value:.2}");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_contains_every_gauge_and_a_float() {
        let metrics = Metrics::default();
        metrics.sessions.store(3, Ordering::Relaxed);
        metrics.flow_rate_hz_x100.store(1855, Ordering::Relaxed);
        let text = metrics.render();
        assert!(text.contains("pnet_sessions 3"));
        assert!(text.contains("pnet_flow_rate_hz 18.55"));
        assert!(text.contains("pnet_join_verify_queue_full 0"));
        assert!(text.contains("pnet_build_info{version="));
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            assert!(line.contains(' '), "bad line: {line}");
        }
    }
}
