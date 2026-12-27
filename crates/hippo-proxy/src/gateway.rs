use crate::{AuditEvent, EgressDecision, ZeroTrustBroker};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub vm_id: String,
    pub audit_jsonl_path: Option<PathBuf>,
    /// Permits `/http/<127.0.0.1:port>/...` upstream forwarding strictly for local integration tests.
    pub allow_loopback_http_upstream: bool,
}

pub struct RunningGateway {
    listen_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    broker: Arc<Mutex<ZeroTrustBroker>>,
    audit_jsonl_path: Option<PathBuf>,
    join_handle: Option<JoinHandle<()>>,
}

impl RunningGateway {
    pub fn start(broker: ZeroTrustBroker, config: GatewayConfig) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let listen_addr = listener.local_addr()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let broker = Arc::new(Mutex::new(broker));
        let audit_jsonl_path = config.audit_jsonl_path.clone();

        let shutdown_bg = Arc::clone(&shutdown);
        let broker_bg = Arc::clone(&broker);
        let handle = thread::spawn(move || {
            accept_loop(listener, shutdown_bg, broker_bg, config);
        });

        Ok(Self {
            listen_addr,
            shutdown,
            broker,
            audit_jsonl_path,
            join_handle: Some(handle),
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.listen_addr)
    }

    /// Constructs the local gateway URL that forwards to `https://<host><path_prefix>`.
    pub fn https_gateway_url(&self, target_host: &str, path_prefix: &str) -> String {
        let clean_prefix = path_prefix.trim_start_matches('/');
        if clean_prefix.is_empty() {
            format!("http://{}/https/{}", self.listen_addr, target_host)
        } else {
            format!(
                "http://{}/https/{}/{}",
                self.listen_addr, target_host, clean_prefix
            )
        }
    }

    pub fn snapshot_audit_events(&self) -> Vec<AuditEvent> {
        self.broker
            .lock()
            .map(|b| b.audit_events().to_vec())
            .unwrap_or_default()
    }

    /// Evaluates an outbound request directly against the live broker and persists the audit event
    /// to `audit_jsonl_path` when configured.
    pub fn evaluate_egress(
        &self,
        vm_id: &str,
        target_host: &str,
        outbound_material: &str,
    ) -> EgressDecision {
        let Ok(mut guard) = self.broker.lock() else {
            return EgressDecision::BlockedDomain {
                host: target_host.to_string(),
            };
        };
        let decision = guard.evaluate_egress(vm_id, target_host, outbound_material);
        if let (Some(audit_path), Some(last)) =
            (&self.audit_jsonl_path, guard.audit_events().last())
        {
            let _ = append_audit_jsonl(audit_path, last);
        }
        decision
    }

    pub fn guest_safe_env(&self) -> Vec<(String, String)> {
        self.broker
            .lock()
            .map(|b| b.guest_safe_env())
            .unwrap_or_default()
    }

    pub fn has_secret_for(&self, env_var: &str) -> bool {
        self.broker
            .lock()
            .map(|b| b.has_secret_for(env_var))
            .unwrap_or(false)
    }

    /// Returns persisted audit events from `audit_jsonl_path` when present, falling back to the
    /// in-memory broker audit log.
    pub fn load_audit_events(&self) -> Vec<AuditEvent> {
        if let Some(ref path) = self.audit_jsonl_path {
            if let Ok(events) = read_audit_jsonl(path) {
                if !events.is_empty() {
                    return events;
                }
            }
        }
        self.snapshot_audit_events()
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.listen_addr);
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningGateway {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(
    listener: TcpListener,
    shutdown: Arc<AtomicBool>,
    broker: Arc<Mutex<ZeroTrustBroker>>,
    config: GatewayConfig,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                // On macOS/BSD, accepted sockets inherit O_NONBLOCK from the listener.
                let _ = stream.set_nonblocking(false);
                let broker_conn = Arc::clone(&broker);
                let cfg = config.clone();
                thread::spawn(move || {
                    let _ = handle_client(stream, broker_conn, &cfg);
                });
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn parse_http_request(stream: &TcpStream) -> io::Result<ParsedHttpRequest> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty request",
        ));
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
            headers.push((key, val));
        }
    }

    // Cap single request payload at 16 MiB for host memory safety
    if content_length > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request payload exceeds 16 MiB gateway cap",
        ));
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn handle_client(
    mut stream: TcpStream,
    broker: Arc<Mutex<ZeroTrustBroker>>,
    config: &GatewayConfig,
) -> io::Result<()> {
    let req = parse_http_request(&stream)?;
    let started = Instant::now();

    // Reject raw HTTPS CONNECT tunnels for unauthorized domains; guide allowed domains to gateway URLs
    // so host-side secret injection works without installing guest MITM Root CAs.
    if req.method.eq_ignore_ascii_case("CONNECT") {
        let host_only = req.path.split(':').next().unwrap_or(&req.path);
        let decision = {
            let mut guard = broker
                .lock()
                .map_err(|_| io::Error::other("broker mutex poisoned"))?;
            let dec = guard.evaluate_egress(&config.vm_id, host_only, "");
            if let (Some(audit_path), Some(last)) =
                (&config.audit_jsonl_path, guard.audit_events().last())
            {
                let _ = append_audit_jsonl(audit_path, last);
            }
            dec
        };
        let msg = match decision {
            EgressDecision::BlockedDomain { host } => format!(
                r#"{{"error":"hippo-proxy blocked CONNECT to disallowed domain '{host}'"}}"#
            ),
            _ => r#"{"error":"hippo-proxy requires HTTP gateway routing (/https/<host>/...) for zero-CA secret injection"}"#.to_string(),
        };
        return write_json_response(&mut stream, 403, "Forbidden", msg.as_bytes());
    }

    if req.path == "/healthz" {
        return write_json_response(&mut stream, 200, "OK", br#"{"status":"ok"}"#);
    }

    let (scheme, target_authority, upstream_path) =
        match parse_gateway_route(&req.path, config.allow_loopback_http_upstream) {
            Ok(parsed) => parsed,
            Err(err_msg) => {
                let payload = serde_json::json!({ "error": err_msg }).to_string();
                return write_json_response(&mut stream, 400, "Bad Request", payload.as_bytes());
            }
        };

    // Build combined inspection buffer (URL path/query + headers + UTF-8 lossy body) so
    // placeholders cannot be smuggled out via query strings, headers, or POST bodies!
    let mut inspection = String::new();
    inspection.push_str(&upstream_path);
    inspection.push('\n');
    for (k, v) in &req.headers {
        inspection.push_str(k);
        inspection.push_str(": ");
        inspection.push_str(v);
        inspection.push('\n');
    }
    inspection.push_str(&String::from_utf8_lossy(&req.body));

    let decision = {
        let mut guard = broker
            .lock()
            .map_err(|_| io::Error::other("broker mutex poisoned"))?;
        let dec = guard.evaluate_egress(&config.vm_id, &target_authority, &inspection);
        if let (Some(audit_path), Some(last)) =
            (&config.audit_jsonl_path, guard.audit_events().last())
        {
            let _ = append_audit_jsonl(audit_path, last);
        }
        dec
    };

    let injected_header = match decision {
        EgressDecision::Allowed { injected_header } => injected_header,
        EgressDecision::BlockedDomain { host } => {
            let body = serde_json::json!({
                "error": format!("hippo-proxy: outbound domain '{host}' is blocked by Hippofile network.allow_domains")
            })
            .to_string();
            return write_json_response(&mut stream, 403, "Forbidden", body.as_bytes());
        }
        EgressDecision::BlockedSecretExfiltrationAttempt { host, env_var } => {
            let body = serde_json::json!({
                "error": format!("hippo-proxy: blocked exfiltration attempt of placeholder for '{env_var}' to '{host}'")
            })
            .to_string();
            return write_json_response(&mut stream, 403, "Forbidden", body.as_bytes());
        }
    };

    // Prepare sanitized upstream headers, swapping in the real host secret if matched
    let mut forward_headers: Vec<(String, String)> = Vec::new();
    let injected_key_lower = injected_header
        .as_ref()
        .map(|(k, _)| k.to_ascii_lowercase());

    for (k, v) in &req.headers {
        let kl = k.to_ascii_lowercase();
        if kl == "host" || kl == "connection" || kl == "content-length" || kl == "accept-encoding" {
            continue;
        }
        if injected_key_lower.as_deref() == Some(kl.as_str()) {
            continue;
        }
        forward_headers.push((k.clone(), v.clone()));
    }
    if let Some((hk, hv)) = injected_header {
        forward_headers.push((hk, hv));
    }

    let upstream_url = format!("{scheme}://{target_authority}{upstream_path}");
    match forward_via_system_curl(&req.method, &upstream_url, &forward_headers, &req.body) {
        Ok((status_code, content_type, resp_body)) => {
            let elapsed_ms = started.elapsed().as_millis();
            let reason = http_status_reason(status_code);
            let header = format!(
                "HTTP/1.1 {status_code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Hippo-Proxy-Latency-Ms: {elapsed_ms}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            stream.write_all(header.as_bytes())?;
            stream.write_all(&resp_body)?;
            stream.flush()?;
            let _ = stream.shutdown(std::net::Shutdown::Write);
            Ok(())
        }
        Err(e) => {
            let body = serde_json::json!({
                "error": format!("hippo-proxy upstream transport error: {e}")
            })
            .to_string();
            write_json_response(&mut stream, 502, "Bad Gateway", body.as_bytes())
        }
    }
}

fn parse_gateway_route(
    raw_path: &str,
    allow_loopback_http: bool,
) -> Result<(&'static str, String, String), String> {
    let (scheme, rest) = if let Some(r) = raw_path.strip_prefix("/https/") {
        ("https", r)
    } else if let Some(r) = raw_path.strip_prefix("/http/") {
        if !allow_loopback_http {
            return Err("plain /http/ gateway route is disabled outside local tests".into());
        }
        ("http", r)
    } else {
        return Err("expected gateway route '/https/<target_host>/<path>' (or '/healthz')".into());
    };

    let (authority, tail) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty()
        || !authority
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':')
    {
        return Err("invalid target host in gateway route".into());
    }
    if scheme == "http" && !authority.starts_with("127.0.0.1:") {
        return Err("test /http/ route only permits 127.0.0.1:<port>".into());
    }
    Ok((scheme, authority.to_string(), tail.to_string()))
}

/// Invokes system `curl --config -` passing all headers (including injected secrets) over an
/// anonymous stdin pipe so secrets never appear in process `argv` (`ps aux`) or temporary files.
fn forward_via_system_curl(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> io::Result<(u16, String, Vec<u8>)> {
    let curl_bin = if cfg!(target_os = "windows") {
        "curl.exe"
    } else {
        "curl"
    };

    let mut temp_body_path: Option<PathBuf> = None;
    if !body.is_empty() {
        let p = std::env::temp_dir().join(format!(
            "hippo-req-{}-{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::write(&p, body)?;
        temp_body_path = Some(p);
    }

    let mut cfg_script = String::new();
    cfg_script.push_str(&format!("url = \"{}\"\n", escape_curl_cfg(url)));
    cfg_script.push_str(&format!("request = \"{}\"\n", escape_curl_cfg(method)));
    cfg_script.push_str("silent\nshow-error\ninclude\nmax-time = 90\n");
    for (k, v) in headers {
        cfg_script.push_str(&format!(
            "header = \"{}: {}\"\n",
            escape_curl_cfg(k),
            escape_curl_cfg(v)
        ));
    }
    if let Some(ref p) = temp_body_path {
        let path_str = p.to_string_lossy().replace('\\', "/");
        cfg_script.push_str(&format!(
            "data-binary = \"@{}\"\n",
            escape_curl_cfg(&path_str)
        ));
    }

    let mut child = Command::new(curl_bin)
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(cfg_script.as_bytes())?;
    }

    let out = child.wait_with_output()?;
    if let Some(p) = temp_body_path {
        let _ = fs::remove_file(p);
    }

    if !out.status.success() {
        let err_txt = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::other(err_txt.trim().to_string()));
    }

    Ok(split_curl_include_response(&out.stdout))
}

fn escape_curl_cfg(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\r', '\n'], "")
}

fn split_curl_include_response(raw: &[u8]) -> (u16, String, Vec<u8>) {
    //Note: curl --include may emit 100 Continue block before the final status block
    let mut cursor = raw;
    let mut status_code: u16 = 200;
    let mut content_type = "application/json".to_string();

    loop {
        let split_pos = find_header_end(cursor);
        let Some((hdr_end, sep_len)) = split_pos else {
            return (status_code, content_type, cursor.to_vec());
        };
        let hdr_text = String::from_utf8_lossy(&cursor[..hdr_end]);
        let mut lines = hdr_text.lines();
        let first = lines.next().unwrap_or("");
        if !first.starts_with("HTTP/") {
            return (status_code, content_type, cursor.to_vec());
        }
        let parsed_code = first
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(200);
        status_code = parsed_code;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-type") {
                    content_type = v.trim().to_string();
                }
            }
        }
        cursor = &cursor[hdr_end + sep_len..];
        // Only consume another response header block after 1xx interim responses (e.g. 100 Continue).
        if !(100..200).contains(&parsed_code) || !cursor.starts_with(b"HTTP/") {
            break;
        }
    }

    (status_code, content_type, cursor.to_vec())
}

fn http_status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Response",
    }
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, 4));
    }
    buf.windows(2)
        .position(|w| w == b"\n\n")
        .map(|pos| (pos, 2))
}

fn append_audit_jsonl(path: &Path, event: &AuditEvent) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let line = serde_json::to_string(event).map_err(io::Error::other)?;
    writeln!(file, "{line}")
}

/// Reads append-only `AuditEvent` JSONL entries from disk, ignoring blank or malformed lines.
pub fn read_audit_jsonl(path: &Path) -> io::Result<Vec<AuditEvent>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)?;
    let mut events = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ev) = serde_json::from_str::<AuditEvent>(trimmed) {
            events.push(ev);
        }
    }
    Ok(events)
}

fn write_json_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &[u8],
) -> io::Result<()> {
    let hdr = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hippo_core::Hippofile;
    use std::collections::HashMap;

    #[test]
    fn live_gateway_injects_real_secret_upstream_and_blocks_disallowed_or_exfil_requests() {
        // Start a mock upstream OpenRouter-compatible HTTP server on 127.0.0.1
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_handle = thread::spawn(move || {
            let (mut sock, _) = upstream.accept().unwrap();
            let req = parse_http_request(&sock).unwrap();
            let auth = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("Authorization"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let reply = serde_json::json!({
                "received_path": req.path,
                "received_auth": auth,
            })
            .to_string();
            write_json_response(&mut sock, 200, "OK", reply.as_bytes()).unwrap();
        });

        let raw_spec = r#"
            name = "gw-test"
            guest_os = "linux"
            engine = "libkrun"
            vcpus = 2
            memory_mib = 512
            [workspace]
            host_path = "."
            guest_mount = "/workspace"
            mode = "cow"
            [network]
            default_policy = "deny"
            allow_domains = ["127.0.0.1", "allowed.other.example"]
            [[secrets]]
            env_var = "OPENROUTER_API_KEY"
            placeholder = "hippo_placeholder_or_999"
            inject_host = "127.0.0.1"
            header_name = "Authorization"
            header_prefix = "Bearer "
            keychain_service = "hippo.openrouter"
            "#;
        let spec = Hippofile::parse(raw_spec).unwrap();
        let mut vault = HashMap::new();
        vault.insert(
            "hippo.openrouter".into(),
            "sk-or-v1-TOP-SECRET-HOST-ONLY".into(),
        );

        let audit_path =
            std::env::temp_dir().join(format!("hippo-gw-audit-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&audit_path);

        let mut gw = RunningGateway::start(
            ZeroTrustBroker::new(spec, vault),
            GatewayConfig {
                vm_id: "sandbox-1".into(),
                audit_jsonl_path: Some(audit_path.clone()),
                allow_loopback_http_upstream: true,
            },
        )
        .unwrap();

        // 1. Blocked domain returns 403
        let mut s1 = TcpStream::connect(gw.listen_addr()).unwrap();
        write!(
            s1,
            "GET /https/evil.unapproved.invalid/steal HTTP/1.1\r\nHost: {}\r\n\r\n",
            gw.listen_addr()
        )
        .unwrap();
        let mut r1 = String::new();
        s1.read_to_string(&mut r1).unwrap();
        assert!(r1.starts_with("HTTP/1.1 403"));

        // 2. Exfiltration of placeholder to wrong allowlisted domain returns 403
        let mut s2 = TcpStream::connect(gw.listen_addr()).unwrap();
        write!(
            s2,
            "GET /https/allowed.other.example/leak HTTP/1.1\r\nHost: {}\r\nX-Leak: hippo_placeholder_or_999\r\n\r\n",
            gw.listen_addr()
        )
        .unwrap();
        let mut r2 = String::new();
        s2.read_to_string(&mut r2).unwrap();
        assert!(r2.starts_with("HTTP/1.1 403"));

        // 2b. Exfiltration of placeholder via URL query string to wrong allowlisted domain returns 403
        let mut s2b = TcpStream::connect(gw.listen_addr()).unwrap();
        write!(
            s2b,
            "GET /https/allowed.other.example/leak?token=hippo_placeholder_or_999 HTTP/1.1\r\nHost: {}\r\n\r\n",
            gw.listen_addr()
        )
        .unwrap();
        let mut r2b = String::new();
        s2b.read_to_string(&mut r2b).unwrap();
        assert!(r2b.starts_with("HTTP/1.1 403"));

        // 3. Valid call using ONLY placeholder injects real host Bearer token upstream!
        let mut s3 = TcpStream::connect(gw.listen_addr()).unwrap();
        let body = br#"{"model":"test","messages":[{"role":"user","content":"hi"}]}"#;
        write!(
            s3,
            "POST /http/{upstream_addr}/api/v1/chat/completions HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer hippo_placeholder_or_999\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            gw.listen_addr(),
            body.len()
        )
        .unwrap();
        s3.write_all(body).unwrap();
        let mut r3 = String::new();
        s3.read_to_string(&mut r3).unwrap();
        assert!(r3.starts_with("HTTP/1.1 200"), "got response: {r3}");
        assert!(r3.contains("Bearer sk-or-v1-TOP-SECRET-HOST-ONLY"));
        assert!(r3.contains("/api/v1/chat/completions"));

        upstream_handle.join().unwrap();
        let events = gw.snapshot_audit_events();
        assert_eq!(events.len(), 4);
        assert!(audit_path.exists());

        gw.stop();
        let _ = fs::remove_file(&audit_path);
    }

    #[test]
    fn split_curl_response_preserves_body_starting_with_http_prefix() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\nHTTP/1.1 literal body";
        let (code, ctype, body) = split_curl_include_response(raw);
        assert_eq!(code, 404);
        assert_eq!(ctype, "text/plain");
        assert_eq!(body, b"HTTP/1.1 literal body");
    }
}
