//! Loopback-only Prometheus scrape endpoint.
//!
//! The packet loop publishes counters into `pnet_core::metrics::Metrics` once
//! per second. This server only renders that snapshot; it never touches the
//! session table. A bearer token is required, and a non-loopback bind is
//! refused, so the endpoint cannot be exposed by accident.

use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::thread;

use anyhow::{bail, Context, Result};
use pnet_core::metrics::Metrics;
use tiny_http::{Header, Response, Server};

pub fn start(bind: &str, port: u16, token: String, metrics: Arc<Metrics>) -> Result<()> {
    let address: IpAddr = bind.parse().context("--metrics-bind must be an IP")?;
    if !address.is_loopback() {
        bail!("the metrics endpoint must bind to a loopback address");
    }
    let server = Server::http((bind, port)).map_err(|error| anyhow::anyhow!("{error}"))?;
    let local = server
        .server_addr()
        .to_ip()
        .map(|address| address.to_string())
        .unwrap_or_else(|| format!("{bind}:{port}"));
    tracing::info!("metrics endpoint listening on http://{local}/metrics");
    thread::Builder::new()
        .name("pnet-metrics".into())
        .spawn(move || {
            let expected = format!("Bearer {token}");
            for mut request in server.incoming_requests() {
                // A scrape has no body: read at most a little, so a large upload cannot grow memory.
                let mut body = Vec::new();
                let _ = request.as_reader().take(4096).read_to_end(&mut body);
                let authorized = request.headers().iter().any(|header| {
                    header.field.equiv("Authorization") && secret_eq(header.value.as_str(), &expected)
                });
                let path = request.url().split('?').next().unwrap_or("/");
                let response = if !authorized {
                    Response::from_string("{\"error\":\"unauthorized\"}")
                        .with_status_code(401)
                        .with_header(header("Content-Type", "application/json"))
                        .with_header(header("WWW-Authenticate", "Bearer"))
                } else if path != "/metrics" {
                    Response::from_string("{\"error\":\"not found\"}")
                        .with_status_code(404)
                        .with_header(header("Content-Type", "application/json"))
                } else {
                    Response::from_string(metrics.render())
                        .with_status_code(200)
                        .with_header(header(
                            "Content-Type",
                            "text/plain; version=0.0.4; charset=utf-8",
                        ))
                };
                let _ = request.respond(response);
            }
        })
        .context("spawn metrics thread")?;
    Ok(())
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("static header")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn scrape(port: u16, token: Option<&str>) -> String {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let auth = token
            .map(|token| format!("Authorization: Bearer {token}\r\n"))
            .unwrap_or_default();
        write!(
            stream,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        let _ = std::io::Read::read_to_string(&mut stream, &mut response);
        response
    }

    #[test]
    fn scrape_needs_the_token_and_returns_every_counter() {
        let port = free_port();
        let metrics = Arc::new(Metrics::default());
        metrics.sessions.store(7, Ordering::Relaxed);
        metrics.join_rejected.store(2, Ordering::Relaxed);
        start("127.0.0.1", port, "secret".into(), metrics).unwrap();
        std::thread::sleep(Duration::from_millis(100));

        let denied = scrape(port, None);
        assert!(
            denied.contains(" 401 "),
            "missing token was accepted: {denied}"
        );

        let allowed = scrape(port, Some("secret"));
        assert!(allowed.contains(" 200 "), "token scrape failed: {allowed}");
        assert!(allowed.contains("pnet_sessions 7"));
        assert!(allowed.contains("pnet_join_rejected 2"));
        assert!(allowed.contains("pnet_snapshots_sent"));
        assert!(allowed.contains("pnet_flow_rate_hz"));
    }

    #[test]
    fn a_public_bind_is_refused() {
        let error = start("0.0.0.0", 0, "secret".into(), Arc::new(Metrics::default())).unwrap_err();
        assert!(error.to_string().contains("loopback"));
    }
}

/// Constant-time comparison of a presented secret with the expected one (no early exit on the first
/// differing byte, so response timing does not reveal how much of a guess was right).
fn secret_eq(got: &str, expected: &str) -> bool {
    let (a, b) = (got.as_bytes(), expected.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8 | u8::from(a.len() != b.len());
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0xff);
    }
    diff == 0
}
