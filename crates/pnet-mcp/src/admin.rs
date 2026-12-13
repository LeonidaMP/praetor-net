//! Minimal HTTP client for the loopback pnet admin API.
//!
//! The admin listener is intentionally loopback-only and authenticated with a
//! bearer token. Keeping this client small means the MCP process has no
//! dependency on a general-purpose HTTP stack or on TLS: a remote operator
//! reaches the loopback listener through an SSH local-forward.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct AdminClient {
    host: String,
    port: u16,
    token: String,
}

impl AdminClient {
    /// Accept only a plain HTTP origin. TLS belongs on a reverse proxy, not on
    /// the loopback admin socket; use an SSH tunnel for remote access.
    pub fn new(url: &str, token: impl Into<String>) -> Result<Self> {
        let rest = url.strip_prefix("http://").ok_or_else(|| {
            anyhow::anyhow!(
                "admin URL must start with http:// (use an SSH tunnel for remote access)"
            )
        })?;
        let rest = rest.trim_end_matches('/');
        if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') {
            bail!("admin URL must be an origin such as http://127.0.0.1:39002");
        }
        let (host, port) = match rest.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() => {
                let port = port
                    .parse::<u16>()
                    .with_context(|| format!("invalid admin port in {url}"))?;
                (host.to_string(), port)
            }
            _ => (rest.to_string(), 80),
        };
        if host.contains('\r') || host.contains('\n') {
            bail!("invalid admin host");
        }
        if !is_loopback_host(&host) {
            bail!("admin URL must point at loopback (127.0.0.1 or localhost); use the SSH tunnel wrapper for a remote shard");
        }
        let token = token.into();
        if token.contains('\r') || token.contains('\n') {
            bail!("admin token contains a line break");
        }
        Ok(Self { host, port, token })
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        self.request("GET", path, None)
    }

    pub fn post(&self, path: &str, body: Value) -> Result<Value> {
        self.request("POST", path, Some(body))
    }

    fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        if !path.starts_with('/') || path.contains('\r') || path.contains('\n') {
            bail!("invalid admin path");
        }
        if self.token.is_empty() {
            bail!("PRAETOR_SERVER_TOKEN is not set");
        }

        let address = format!("{}:{}", self.host, self.port);
        let mut addresses = address
            .to_socket_addrs()
            .with_context(|| format!("cannot resolve admin endpoint {address}"))?;
        let socket = addresses
            .next()
            .ok_or_else(|| anyhow::anyhow!("admin endpoint {address} has no address"))?;
        let mut stream = TcpStream::connect_timeout(&socket, CONNECT_TIMEOUT)
            .with_context(|| format!("cannot connect to admin endpoint {address}"))?;
        stream.set_read_timeout(Some(READ_TIMEOUT))?;
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;

        let payload = body.map(|value| value.to_string()).unwrap_or_default();
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.host,
            self.port,
            self.token,
            payload.len()
        )
        .into_bytes();
        request.extend_from_slice(payload.as_bytes());
        stream
            .write_all(&request)
            .with_context(|| format!("cannot write admin request {path}"))?;

        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .with_context(|| format!("cannot read admin response {path}"))?;
        parse_response(path, &response)
    }
}

fn parse_response(path: &str, response: &[u8]) -> Result<Value> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from {path}"))?;
    let headers = String::from_utf8_lossy(&response[..split]);
    let status_line = headers.lines().next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP status from {path}"))?;
    let mut body = response[split + 4..].to_vec();
    if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body = decode_chunked(&body);
    }
    let value: Value = serde_json::from_slice(&body)
        .map_err(|error| anyhow::anyhow!("invalid JSON from {path} (HTTP {status}): {error}"))?;
    if !(200..300).contains(&status) {
        let message = value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("admin request failed");
        bail!("admin request {path} failed with HTTP {status}: {message}");
    }
    Ok(value)
}

fn decode_chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let Some(position) = rest.windows(2).position(|window| window == b"\r\n") else {
            break;
        };
        let size_text = String::from_utf8_lossy(&rest[..position]);
        let Ok(size) = usize::from_str_radix(size_text.trim(), 16) else {
            break;
        };
        rest = &rest[position + 2..];
        if size == 0 || rest.len() < size {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size..];
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
    }
    out
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .map(|address| address.is_loopback())
            .unwrap_or(false)
}

/// A tiny local JSON response for diagnostics; it is never sent to an MCP
/// client because it contains only numbers, not player addresses.
pub fn health_summary(health: &Value, latency_ms: u128) -> Value {
    json!({
        "ok": health.get("ok").and_then(Value::as_bool).unwrap_or(false),
        "server": health.get("server").cloned().unwrap_or(Value::Null),
        "players": health.get("players").cloned().unwrap_or(Value::Null),
        "latency_ms": latency_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn fake_admin(
        status: &'static str,
        body: &'static str,
        check_auth: bool,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let read = stream.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..read]);
            if check_auth {
                assert!(request.contains("Authorization: Bearer test-token"));
            }
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        });
        (address, handle)
    }

    #[test]
    fn accepts_plain_loopback_origin() {
        let client = AdminClient::new("http://127.0.0.1:39002/", "token").unwrap();
        assert_eq!(client.host, "127.0.0.1");
        assert_eq!(client.port, 39002);
    }

    #[test]
    fn rejects_tls_and_paths() {
        assert!(AdminClient::new("https://127.0.0.1:39002", "token").is_err());
        assert!(AdminClient::new("http://127.0.0.1:39002/admin", "token").is_err());
        assert!(AdminClient::new("http://192.0.2.10:39002", "token").is_err());
    }

    #[test]
    fn reads_json_with_bearer_token() {
        let (url, handle) = fake_admin("200 OK", r#"{"ok":true,"players":2}"#, true);
        let client = AdminClient::new(&url, "test-token").unwrap();
        let value = client.get("/v1/health").unwrap();
        assert_eq!(value["players"], 2);
        handle.join().unwrap();
    }

    #[test]
    fn reports_admin_error_without_token() {
        let (url, handle) = fake_admin(
            "401 Unauthorized",
            r#"{"ok":false,"error":"unauthorized"}"#,
            false,
        );
        let client = AdminClient::new(&url, "test-token").unwrap();
        let error = client.get("/v1/health").unwrap_err().to_string();
        assert!(error.contains("401"));
        assert!(!error.contains("test-token"));
        handle.join().unwrap();
    }

    #[test]
    fn rejects_a_token_with_a_line_break() {
        let error = match AdminClient::new("http://127.0.0.1:39002", "token\nleak") {
            Ok(_) => panic!("a token with a line break was accepted"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("line break"));
    }

    #[test]
    fn requires_a_token_before_connecting() {
        let client = AdminClient::new("http://127.0.0.1:9", "").unwrap();
        let error = client.get("/v1/health").unwrap_err().to_string();
        assert!(error.contains("PRAETOR_SERVER_TOKEN"));
    }
}
