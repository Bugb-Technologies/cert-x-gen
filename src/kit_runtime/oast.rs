//! `cxg.oast` for the native kit runtime (`pentest/oast.py`, `pentest/oast_listener.py` and the
//! OAST half of `pentest/targets/bridge.py`).
//!
//! A run has at most one canary, chosen by the operator's flags:
//!
//! * `--oast HOST`: an external canary. Kits can plant URLs under it, and cxg cannot read
//!   anything back (`pollable` is false).
//! * `--oast-listener [BIND]`: cxg's own HTTP listener (and, with `--oast-listener-dns`, a DNS
//!   one) bound to an address the target can reach. Pollable, and it can stage redirects.
//! * `--oast-interactsh [SERVER]`: a registered interactsh canary. Not in the native runtime
//!   yet: the session reports why and is not pollable.
//!
//! Every poll is recorded, including one that found nothing and one on a canary cxg cannot
//! read, and [`attach_evidence`] puts the records on the finding they belong to as
//! `evidence.oast` with `source: "cxg-oast-poll"`. Triage reads only that stamp.
//!
//! @comment -- "The listener is deliberately not loopback-only: its job is to be reachable by the target. It binds the one address the operator's flag names (or all interfaces for host.docker.internal, whose name is not a local address), as the Python listener does. It reads the request line and headers and runs nothing in them: a callback is evidence, not input."

use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

type Result<T> = std::result::Result<T, String>;

/// `OAST_POLL_MAX_SECONDS`: the longest one poll may wait, whatever the kit asks for.
pub const POLL_MAX_SECONDS: f64 = 30.0;
/// `OAST_RAW_MAX_CHARS`: the request text kept per interaction.
pub const RAW_MAX_CHARS: usize = 2000;
/// `DEFAULT_POLL_INTERVAL_S`.
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const LABEL_MAX_LEN: usize = 40;
const DEFAULT_DOCKER_BRIDGE_IP: &str = "172.17.0.1";
const HOST_DOCKER_INTERNAL: &str = "host.docker.internal";
const DEFAULT_DNS_PORT: u16 = 53;
const HTTP_MAX_HEADER_BYTES: usize = 16 * 1024;

/// The canary the operator asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OastConfig {
    /// `--oast HOST`
    External(String),
    /// `--oast-interactsh [SERVER]` (`""` for the public servers)
    Interactsh(String),
    /// `--oast-listener [BIND]` and its options
    Listener {
        /// The bind spec: `""`, `docker-bridge`, `host-docker-internal`, `ip:ADDR` or `ADDR`
        spec: String,
        /// `--oast-listener-dns`
        dns: bool,
        /// `--oast-redirect-location`
        redirect_location: Option<String>,
        /// `--oast-redirect-status` (302 when absent)
        redirect_status: Option<String>,
        /// `--oast-dns-rebind-ip`
        dns_rebind_ip: Option<String>,
    },
}

impl OastConfig {
    /// `resolve_oast_mode`: the listener wins, then interactsh, then an external host.
    pub fn from_flags(
        oast: Option<&str>,
        interactsh: Option<&str>,
        listener: Option<&str>,
        dns: bool,
        redirect_location: Option<&str>,
        redirect_status: Option<&str>,
        dns_rebind_ip: Option<&str>,
    ) -> Option<Self> {
        if let Some(spec) = listener {
            return Some(Self::Listener {
                spec: spec.to_string(),
                dns,
                redirect_location: redirect_location.map(str::to_string),
                redirect_status: redirect_status.map(str::to_string),
                dns_rebind_ip: dns_rebind_ip.map(str::to_string),
            });
        }
        if let Some(server) = interactsh {
            return Some(Self::Interactsh(server.to_string()));
        }
        oast.filter(|h| !h.is_empty())
            .map(|h| Self::External(h.to_string()))
    }
}

/// `normalize_label`: lowercase, `[a-z0-9-]` with runs collapsed, edges stripped, 40 chars,
/// `probe` when nothing is left.
pub fn normalize_label(label: &str) -> String {
    if label.is_empty() {
        return "probe".into();
    }
    let mut s = String::new();
    let mut run = false;
    for c in label.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' {
            s.push(c);
            run = false;
        } else if !run {
            s.push('-');
            run = true;
        }
    }
    let s: String = s.trim_matches('-').chars().take(LABEL_MAX_LEN).collect();
    if s.is_empty() {
        "probe".into()
    } else {
        s
    }
}

fn already_sanitised(s: &str) -> bool {
    (1..=LABEL_MAX_LEN).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `bridge._oast_label`: the trust boundary for a label a kit passes. A label already in the
/// alphabet passes unchanged (the page-side sanitiser may legitimately leave a trailing `-`).
pub fn bridge_label(label: &Value) -> String {
    let raw = match label {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => super::pyfmt::str_of(other),
    };
    let raw = raw.trim().to_lowercase();
    if already_sanitised(&raw) {
        return raw;
    }
    normalize_label(&raw)
}

/// `_match_keys`: the label as written when it is already sanitised, then its strict form.
fn match_keys(label: &str) -> Vec<String> {
    let raw = label.trim().to_lowercase();
    let mut keys = Vec::new();
    if already_sanitised(&raw) {
        keys.push(raw);
    }
    let strict = normalize_label(label);
    if !keys.contains(&strict) {
        keys.push(strict);
    }
    keys
}

/// One callback the canary received.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Interaction {
    /// `http`, `dns`, ...
    pub protocol: String,
    /// The label the callback named (`""` for the canary root)
    pub label: String,
    /// Who called
    pub remote_addr: String,
    /// ISO 8601, seconds
    pub timestamp: String,
    /// The request text, when the protocol carries one
    pub raw: String,
}

impl Interaction {
    /// `_interaction_dict`: the fixed key set the kit and the evidence see.
    pub fn to_value(&self) -> Value {
        json!({
            "protocol": self.protocol,
            "label": self.label,
            "remote_addr": self.remote_addr,
            "timestamp": self.timestamp,
            "raw": self.raw.chars().take(RAW_MAX_CHARS).collect::<String>(),
        })
    }
}

fn now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// How a planted URL carries its label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlMode {
    /// `http://label.host`: a canary with wildcard DNS under it
    Subdomain,
    /// `http://host/label`: the built-in listener, bound to a bare address
    Path,
}

impl UrlMode {
    /// The bridge's spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            UrlMode::Subdomain => "subdomain",
            UrlMode::Path => "path",
        }
    }
}

/// One run's canary (`OastSession`).
#[derive(Debug)]
pub struct Session {
    /// The canary host (`advertise:port` for the listener)
    pub host: String,
    /// Why the session is what it is, for the operator
    pub reason: String,
    /// The URL spelling
    pub url_mode: UrlMode,
    /// Whether cxg can read callbacks back
    pub pollable: bool,
    listener: Option<Listener>,
    seen: HashSet<Interaction>,
    by_label: HashMap<String, Vec<Interaction>>,
}

impl Session {
    fn inert(host: String, reason: String) -> Self {
        Self {
            host,
            reason,
            url_mode: UrlMode::Subdomain,
            pollable: false,
            listener: None,
            seen: HashSet::new(),
            by_label: HashMap::new(),
        }
    }

    /// Open the session the operator asked for. Never fails: a canary that cannot be opened
    /// is a session that is not pollable and says why.
    pub async fn open(config: &OastConfig) -> Self {
        match config {
            OastConfig::External(host) => {
                let canonical = canonical_host(host);
                let reason = if canonical.is_empty() {
                    "no OAST host supplied".to_string()
                } else {
                    format!("external OAST host {canonical} — injection only; cxg cannot read interactions back")
                };
                Self::inert(canonical, reason)
            }
            OastConfig::Interactsh(_) => Self::inert(
                String::new(),
                "--oast-interactsh is not in the native kit runtime yet; blind probes have no canary this run"
                    .into(),
            ),
            OastConfig::Listener {
                spec,
                dns,
                redirect_location,
                redirect_status,
                dns_rebind_ip,
            } => {
                let status = match redirect_status.as_deref() {
                    None => Ok(302),
                    Some(s) => s
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| "redirect status must be 302 or 307".to_string()),
                };
                match status {
                    Ok(status) => {
                        Self::listener(
                            spec,
                            *dns,
                            redirect_location.clone(),
                            status,
                            dns_rebind_ip.clone(),
                        )
                        .await
                    }
                    Err(e) => Self::inert(
                        String::new(),
                        format!("OAST listener misconfigured: {e}"),
                    ),
                }
            }
        }
    }

    /// `listener_session`.
    async fn listener(
        spec: &str,
        dns: bool,
        redirect_location: Option<String>,
        redirect_status: i64,
        dns_rebind_ip: Option<String>,
    ) -> Self {
        let (mode, value) = parse_listener_spec(spec);
        let checked = resolve_bind(&mode, &value).and_then(|plan| {
            redirect_config(redirect_location.as_deref(), redirect_status)?;
            if let Some(ip) = &dns_rebind_ip {
                if !dns || !is_ipv4(ip) || !is_ipv4(&plan.advertise_host) {
                    return Err("DNS rebinding needs enable_dns, an IPv4 listener address and an IPv4 rebind answer".into());
                }
            }
            Ok(plan)
        });
        let plan = match checked {
            Ok(plan) => plan,
            Err(e) => {
                return Self::inert(String::new(), format!("OAST listener misconfigured: {e}"))
            }
        };
        let tcp = match TcpListener::bind((plan.bind_host.as_str(), 0)).await {
            Ok(tcp) => tcp,
            Err(e) => {
                return Self::inert(
                    String::new(),
                    format!(
                        "OAST listener could not bind {}:<ephemeral> ({e}); blind probes have no readback channel this run",
                        plan.bind_host
                    ),
                )
            }
        };
        let port = tcp.local_addr().map(|a| a.port()).unwrap_or(0);
        let host = format!("{}:{port}", plan.advertise_host);
        let state = Arc::new(Mutex::new(ListenerState {
            host: host.clone(),
            redirect_location,
            redirect_status,
            ..ListenerState::default()
        }));
        let mut tasks = vec![tokio::spawn(serve_http(tcp, state.clone()))];
        let mut reason = format!("built-in OAST listener on http://{host} — {}", plan.reason);
        if dns {
            match UdpSocket::bind((plan.bind_host.as_str(), DEFAULT_DNS_PORT)).await {
                Err(e) => {
                    reason = format!(
                        "{reason}; DNS listener not started ({e}); HTTP callbacks still confirm"
                    )
                }
                Ok(sock) => {
                    let dns_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
                    reason = format!("{reason}; DNS listener on udp/{dns_port}");
                    if let Some(ip) = &dns_rebind_ip {
                        reason = format!("{reason}; DNS switches to {ip} after the first A query per name (TTL 0)");
                    }
                    tasks.push(tokio::spawn(serve_dns(
                        sock,
                        state.clone(),
                        plan.advertise_host.clone(),
                        dns_rebind_ip,
                    )));
                }
            }
        }
        Self {
            host,
            reason,
            url_mode: UrlMode::Path,
            pollable: true,
            listener: Some(Listener { state, tasks }),
            seen: HashSet::new(),
            by_label: HashMap::new(),
        }
    }

    /// Whether the session can stage redirects on its own HTTP listener.
    pub fn redirect_available(&self) -> bool {
        self.listener.is_some()
    }

    /// `OastSession.redirect`: stage a redirect and return `{label, redirect_url, location,
    /// status}`, or `{}` when the session cannot. A bad configuration is an `Err`.
    pub fn redirect(
        &self,
        label: &str,
        location: &Value,
        status: &Value,
    ) -> Result<Map<String, Value>> {
        let Some(listener) = &self.listener else {
            return Ok(Map::new());
        };
        let label = normalize_label(label);
        let mut state = listener.state.lock().expect("oast listener state");
        // `_redirect_config` checks the status first, then the Location.
        let status = match status {
            Value::Null => state.redirect_status,
            Value::Number(n) if n.is_i64() => n.as_i64().unwrap_or_default(),
            _ => return Err("redirect status must be 302 or 307".into()),
        };
        let location = match location {
            Value::Null => state.redirect_location.clone(),
            Value::String(s) => Some(s.clone()),
            _ => {
                return Err(
                    "redirect Location must be an ASCII URL without whitespace or controls".into(),
                )
            }
        };
        let (destination, code) = redirect_config(location.as_deref(), status)?;
        let Some(destination) = destination else {
            return Err("redirect needs a Location URL".into());
        };
        if state.closed {
            return Ok(Map::new());
        }
        let path = format!("/{label}/_redirect/{}", token_urlsafe());
        let record = json!({"label": label, "redirect_url": format!("http://{}{path}", state.host),
            "location": destination, "status": code});
        state.redirects.insert(path, record.clone());
        Ok(record.as_object().cloned().unwrap_or_default())
    }

    fn fetch(&self) -> Vec<Interaction> {
        match &self.listener {
            Some(l) => std::mem::take(&mut l.state.lock().expect("oast listener state").pending),
            None => Vec::new(),
        }
    }

    fn ingest(&mut self) {
        for iv in self.fetch() {
            if self.seen.insert(iv.clone()) {
                self.by_label.entry(iv.label.clone()).or_default().push(iv);
            }
        }
    }

    fn hits(&self, keys: &[String]) -> Vec<Interaction> {
        let mut out: Vec<Interaction> = Vec::new();
        for key in keys {
            for iv in self.by_label.get(key).into_iter().flatten() {
                if !out.contains(iv) {
                    out.push(iv.clone());
                }
            }
        }
        out
    }

    /// `OastSession.poll`: wait up to `timeout` for a callback naming `label`.
    pub async fn poll(&mut self, label: &str, timeout: Duration) -> Vec<Interaction> {
        let keys = match_keys(label);
        if self.listener.is_none() {
            return self.hits(&keys);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            self.ingest();
            let hits = self.hits(&keys);
            if !hits.is_empty() {
                return hits;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return hits;
            }
            tokio::time::sleep(POLL_INTERVAL.min(deadline - now)).await;
        }
    }

    /// Stop the listener. Further polls answer from what was already read.
    pub fn close(&mut self) {
        if let Some(listener) = self.listener.take() {
            listener.state.lock().expect("oast listener state").closed = true;
            for task in listener.tasks {
                task.abort();
            }
        }
        self.pollable = false;
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

/// `secrets.token_urlsafe(16)`.
fn token_urlsafe() -> String {
    use base64::Engine as _;
    let mut bytes = [0u8; 16];
    let random = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().secure_random;
    if random.fill(&mut bytes).is_err() {
        bytes.copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// `oast._canonical_host`.
fn canonical_host(host: &str) -> String {
    let mut s = host.trim();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest;
    }
    let s = s.split('/').next().unwrap_or_default();
    let s = s.split('?').next().unwrap_or_default();
    let s = if s.matches(':').count() == 1 {
        s.split(':').next().unwrap_or_default()
    } else {
        s
    };
    s.trim().trim_matches('.').to_lowercase()
}

/// `_parse_listener_spec`.
fn parse_listener_spec(spec: &str) -> (String, String) {
    let s = spec.trim();
    let lower = s.to_lowercase();
    if s.is_empty() || matches!(lower.as_str(), "docker-bridge" | "docker" | "bridge") {
        return ("docker-bridge".into(), String::new());
    }
    if matches!(
        lower.as_str(),
        "host-docker-internal" | "host.docker.internal" | "host-docker"
    ) {
        return ("host-docker-internal".into(), String::new());
    }
    if lower.starts_with("ip:") {
        return ("ip".into(), s[3..].trim().to_string());
    }
    ("ip".into(), s.to_string())
}

struct BindPlan {
    bind_host: String,
    advertise_host: String,
    reason: String,
}

/// `resolve_listener_bind`.
fn resolve_bind(mode: &str, value: &str) -> Result<BindPlan> {
    match mode {
        "docker-bridge" => {
            let ip = std::env::var("DOCKER_BRIDGE_IP")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_DOCKER_BRIDGE_IP.into());
            Ok(BindPlan {
                bind_host: ip.clone(),
                advertise_host: ip.clone(),
                reason: format!("bound to the docker bridge gateway {ip}, reachable from a container on the default bridge"),
            })
        }
        "host-docker-internal" => Ok(BindPlan {
            bind_host: "0.0.0.0".into(),
            advertise_host: HOST_DOCKER_INTERNAL.into(),
            reason: format!("bound to all interfaces, advertised as {HOST_DOCKER_INTERNAL} for a Docker Desktop container"),
        }),
        _ => {
            let addr = canonical_host(value);
            if addr.is_empty() {
                return Err("operator IP mode needs an address (e.g. listener_session('ip', '10.0.0.5'))".into());
            }
            Ok(BindPlan {
                bind_host: if is_ipv4(&addr) {
                    addr.clone()
                } else {
                    "0.0.0.0".into()
                },
                reason: format!("bound to operator-named address {addr}"),
                advertise_host: addr,
            })
        }
    }
}

fn is_ipv4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

/// `_redirect_config`: the status first, then the Location.
fn redirect_config(location: Option<&str>, status: i64) -> Result<(Option<String>, i64)> {
    if status != 302 && status != 307 {
        return Err("redirect status must be 302 or 307".into());
    }
    if let Some(location) = location {
        if location.len() > 8192
            || location
                .chars()
                .any(|c| (c as u32) <= 32 || (c as u32) >= 127)
        {
            return Err(
                "redirect Location must be an ASCII URL without whitespace or controls".into(),
            );
        }
        let ok = url::Url::parse(location).ok().is_some_and(|u| {
            matches!(u.scheme(), "http" | "https") && u.host_str().is_some_and(|h| !h.is_empty())
        });
        if !ok {
            return Err("redirect Location must be an absolute http(s) URL".into());
        }
    }
    Ok((location.map(str::to_string), status))
}

#[derive(Debug, Default)]
struct ListenerState {
    host: String,
    pending: Vec<Interaction>,
    closed: bool,
    redirect_location: Option<String>,
    redirect_status: i64,
    redirects: HashMap<String, Value>,
    dns_seen: HashSet<String>,
}

impl ListenerState {
    fn record(&mut self, iv: Interaction) {
        if !self.closed {
            self.pending.push(iv);
        }
    }
}

#[derive(Debug)]
struct Listener {
    state: Arc<Mutex<ListenerState>>,
    tasks: Vec<JoinHandle<()>>,
}

async fn serve_http(tcp: TcpListener, state: Arc<Mutex<ListenerState>>) {
    loop {
        let Ok((stream, peer)) = tcp.accept().await else {
            continue;
        };
        tokio::spawn(answer_http(stream, peer, state.clone()));
    }
}

const RECORDED_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// One HTTP callback: read the request head, record it, answer `ok` (or the staged redirect).
async fn answer_http(mut stream: TcpStream, peer: SocketAddr, state: Arc<Mutex<ListenerState>>) {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    let read = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => {
                    head.extend_from_slice(&buf[..n]);
                    if head.windows(4).any(|w| w == b"\r\n\r\n")
                        || head.windows(2).any(|w| w == b"\n\n")
                    {
                        return true;
                    }
                    if head.len() > HTTP_MAX_HEADER_BYTES {
                        return true;
                    }
                }
            }
        }
    })
    .await;
    if !matches!(read, Ok(true)) {
        return;
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let request_line = lines.next().unwrap_or_default();
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    let [method, path, version] = parts.as_slice() else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return;
    };
    if !RECORDED_METHODS.contains(method) {
        let _ = stream
            .write_all(
                b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return;
    }
    let headers: String = lines
        .take_while(|l| !l.is_empty())
        .map(|l| format!("{l}\n"))
        .collect();
    let segment = path
        .trim_matches('/')
        .split('/')
        .next()
        .unwrap_or_default()
        .split('?')
        .next()
        .unwrap_or_default();
    let label = if segment.is_empty() {
        String::new()
    } else {
        normalize_label(segment)
    };
    let raw: String = format!("{method} {path} {version}\r\n{headers}\n")
        .chars()
        .take(HTTP_MAX_HEADER_BYTES)
        .collect();
    let redirect = {
        let mut st = state.lock().expect("oast listener state");
        st.record(Interaction {
            protocol: "http".into(),
            label,
            remote_addr: peer.ip().to_string(),
            timestamp: now_iso(),
            raw,
        });
        st.redirects
            .get(path.split('?').next().unwrap_or_default())
            .cloned()
    };
    let body = "ok\n";
    let mut response = match &redirect {
        Some(r) => format!(
            "HTTP/1.1 {} {}\r\nLocation: {}\r\nCache-Control: no-store\r\n",
            r["status"],
            if r["status"] == 307 {
                "Temporary Redirect"
            } else {
                "Found"
            },
            r["location"].as_str().unwrap_or_default()
        ),
        None => "HTTP/1.1 200 OK\r\n".to_string(),
    };
    response.push_str(&format!(
        "Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    if *method != "HEAD" {
        response.push_str(body);
    }
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn serve_dns(
    sock: UdpSocket,
    state: Arc<Mutex<ListenerState>>,
    advertise: String,
    rebind: Option<String>,
) {
    let mut buf = [0u8; 2048];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let data = &buf[..n];
        let Some(name) = dns_question_name(data) else {
            continue;
        };
        let leftmost = name.split('.').next().unwrap_or_default();
        let answer = {
            let mut st = state.lock().expect("oast listener state");
            st.record(Interaction {
                protocol: "dns".into(),
                label: if leftmost.is_empty() {
                    String::new()
                } else {
                    normalize_label(leftmost)
                },
                remote_addr: peer.ip().to_string(),
                timestamp: now_iso(),
                raw: format!("DNS query {}", py_repr_str(&name)),
            });
            // Only A/IN questions advance the per-name sequence: a resolver's AAAA lookup
            // must not consume the first, permitted answer.
            let qend = 12 + name.split('.').map(|p| p.len() + 1).sum::<usize>() + 1;
            let rebind_ip = rebind
                .as_ref()
                .filter(|_| data.get(qend..qend + 4) == Some(&[0, 1, 0, 1][..]));
            match rebind_ip {
                Some(ip) => {
                    let key = name.to_lowercase().trim_end_matches('.').to_string();
                    let answer = if st.dns_seen.contains(&key) {
                        ip.clone()
                    } else {
                        advertise.clone()
                    };
                    st.dns_seen.insert(key);
                    (answer, 0)
                }
                None => (advertise.clone(), 30),
            }
        };
        let reply = dns_reply(data, &answer.0, answer.1);
        if !reply.is_empty() {
            let _ = sock.send_to(&reply, peer).await;
        }
    }
}

/// Python's `repr()` of a str, for the DNS record's text.
fn py_repr_str(s: &str) -> String {
    super::pyfmt::repr_of(&Value::String(s.to_string()))
}

/// `_dns_question_name`: the first question's name, as latin-1 text.
fn dns_question_name(data: &[u8]) -> Option<String> {
    if data.len() < 12 || ((data[4] as u16) << 8 | data[5] as u16) < 1 {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    while pos < data.len() {
        let len = data[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || pos + len > data.len() {
            return None;
        }
        labels.push(
            data[pos..pos + len]
                .iter()
                .map(|&b| b as char)
                .collect::<String>(),
        );
        pos += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

/// `_dns_reply`: one A answer when the question is A/IN and the address is IPv4.
fn dns_reply(query: &[u8], advertise: &str, ttl: u32) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let mut pos = 12;
    while pos < query.len() {
        let len = query[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || pos + len > query.len() {
            return Vec::new();
        }
        pos += len;
    }
    let qend = pos + 4;
    if qend > query.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    out.extend_from_slice(&query[..2]);
    out.extend_from_slice(&[0x81, 0x80, 0x00, 0x01]);
    let a_in = query[qend - 4..qend] == [0, 1, 0, 1];
    match advertise.parse::<Ipv4Addr>() {
        Ok(ip) if a_in => {
            out.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
            out.extend_from_slice(&query[12..qend]);
            out.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&[0, 4]);
            out.extend_from_slice(&ip.octets());
        }
        _ => {
            out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&query[12..qend]);
        }
    }
    out
}

/// `JsEngine._attach_oast_evidence`: put the OAST records a finding names (by label, or every
/// record of the dispatch when it names none) on it as `evidence.oast`. A kit's own copy of
/// the engine's stamp is discarded first.
pub fn attach_evidence(f: &mut Map<String, Value>, observations: &[Value]) {
    use super::pyfmt::{float_of, str_of};
    use super::triage::truthy;
    if let Some(Value::Object(ev)) = f.get_mut("evidence") {
        let forged = ev
            .get("oast")
            .and_then(Value::as_object)
            .and_then(|o| o.get("source"))
            .and_then(Value::as_str)
            == Some("cxg-oast-poll");
        if forged {
            ev.remove("oast");
        }
    }
    if observations.is_empty() {
        return;
    }
    let blob = super::py_json(&Value::Object(f.clone())).to_lowercase();
    let label_of = |o: &Value| o.get("label").filter(|l| truthy(l)).cloned();
    let named: Vec<Value> = observations
        .iter()
        .filter_map(label_of)
        .filter(|l| blob.contains(&str_of(l).to_lowercase()))
        .collect();
    let scoped: Vec<&Value> = if named.is_empty() {
        observations.iter().collect()
    } else {
        observations
            .iter()
            .filter(|o| o.get("label").is_some_and(|l| named.contains(l)))
            .collect()
    };
    let interactions: Vec<Value> = scoped
        .iter()
        .flat_map(|o| match o.get("interactions") {
            Some(Value::Array(items)) => items.clone(),
            _ => Vec::new(),
        })
        .collect();
    if f.get("confirmed") == Some(&Value::Bool(true)) && interactions.is_empty() {
        return;
    }
    let ev_raw = f.get("evidence").cloned().unwrap_or(Value::Null);
    if !ev_raw.is_object() {
        let fresh = if truthy(&ev_raw) {
            json!({"_raw_evidence": str_of(&ev_raw)})
        } else {
            json!({})
        };
        f.insert("evidence".into(), fresh);
    }
    let Some(Value::Object(ev)) = f.get_mut("evidence") else {
        unreachable!()
    };

    let pollable = scoped.iter().all(|o| o.get("pollable").is_some_and(truthy));
    let mut errors: Vec<String> = scoped
        .iter()
        .filter_map(|o| o.get("error").filter(|e| truthy(e)).map(str_of))
        .collect();
    errors.sort();
    errors.dedup();
    let is_redirect = |o: &&&Value| o.get("kind").and_then(Value::as_str) == Some("redirect");
    let polls: Vec<&&Value> = scoped.iter().filter(|o| !is_redirect(o)).collect();
    let mut labels_polled: Vec<String> = polls
        .iter()
        .map(|o| {
            o.get("label")
                .filter(|l| truthy(l))
                .map(str_of)
                .unwrap_or_default()
        })
        .collect();
    labels_polled.sort();
    labels_polled.dedup();
    let mut record = Map::new();
    record.insert("source".into(), json!("cxg-oast-poll"));
    record.insert("pollable".into(), json!(pollable));
    record.insert("labels_polled".into(), json!(labels_polled));
    record.insert("polls".into(), json!(polls.len()));
    record.insert("interaction_count".into(), json!(interactions.len()));
    record.insert("interactions".into(), json!(interactions));
    let redirects: Vec<Value> = scoped
        .iter()
        .filter(is_redirect)
        .map(|o| {
            ["label", "redirect_url", "location", "status"]
                .iter()
                .map(|k| (k.to_string(), o.get(*k).cloned().unwrap_or(Value::Null)))
                .collect::<Map<String, Value>>()
                .into()
        })
        .collect();
    if !redirects.is_empty() {
        record.insert("redirects".into(), json!(redirects));
    }
    if !errors.is_empty() {
        record.insert("errors".into(), json!(errors));
        record.insert("gap".into(), json!("cxg failed to read the OAST canary, so no callback could be observed here; this is not evidence that the target made no outbound request"));
    } else if !pollable {
        record.insert("gap".into(), json!("the configured OAST canary is not readable by cxg, so any callback the target made is invisible to this probe — unverified, NOT refuted"));
    } else if polls.is_empty() {
        record.insert(
            "result".into(),
            json!("redirect URL staged; no OAST interaction polled"),
        );
    } else if interactions.is_empty() {
        let waited = scoped
            .iter()
            .map(|o| {
                o.get("timeout_s")
                    .filter(|t| truthy(t))
                    .and_then(float_of)
                    .unwrap_or(0.0)
            })
            .fold(0.0_f64, f64::max);
        record.insert(
            "result".into(),
            json!(format!(
                "polled for {waited:.1}s after the payload was planted; no interaction arrived in that window"
            )),
        );
    } else {
        record.insert(
            "result".into(),
            json!(format!(
                "{} interaction(s) received by the OAST canary and read back by cxg",
                interactions.len()
            )),
        );
        ev.insert("oast_interactions".into(), json!(interactions));
    }
    match ev.get("oast").cloned() {
        Some(Value::Object(mut merged)) => {
            merged.extend(record);
            ev.insert("oast".into(), Value::Object(merged));
        }
        existing => {
            if let Some(existing) = existing.filter(|e| !e.is_null()) {
                ev.insert("oast_template_note".into(), json!(str_of(&existing)));
            }
            ev.insert("oast".into(), Value::Object(record));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_match_the_python_sanitisers() {
        assert_eq!(normalize_label(""), "probe");
        assert_eq!(normalize_label("SSRF 1!!x"), "ssrf-1-x");
        assert_eq!(normalize_label("--a--"), "a");
        assert_eq!(normalize_label("é"), "probe");
        let long = "a".repeat(39) + "-b";
        assert_eq!(normalize_label(&long), "a".repeat(39) + "-");
        assert_eq!(bridge_label(&json!("ab-")), "ab-");
        assert_eq!(bridge_label(&json!(" X y ")), "x-y");
        assert_eq!(bridge_label(&Value::Null), "probe");
        assert_eq!(match_keys("ab-"), vec!["ab-".to_string(), "ab".to_string()]);
    }

    #[test]
    fn hosts_and_specs_resolve_as_in_python() {
        assert_eq!(canonical_host(" HTTP://X.Burp:8080/p?q "), "x.burp");
        assert_eq!(canonical_host("[::1]"), "[::1]");
        assert_eq!(parse_listener_spec(""), ("docker-bridge".into(), "".into()));
        assert_eq!(
            parse_listener_spec("IP: 10.0.0.5"),
            ("ip".into(), "10.0.0.5".into())
        );
        assert_eq!(
            parse_listener_spec("host.docker.internal"),
            ("host-docker-internal".into(), "".into())
        );
        let plan = resolve_bind("ip", "staging.local").unwrap();
        assert_eq!(plan.bind_host, "0.0.0.0");
        assert_eq!(plan.advertise_host, "staging.local");
        assert!(resolve_bind("ip", "").is_err());
    }

    #[test]
    fn dns_question_and_reply_round_trip() {
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for part in ["ssrf-1", "oast", "test"] {
            q.push(part.len() as u8);
            q.extend_from_slice(part.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert_eq!(dns_question_name(&q).as_deref(), Some("ssrf-1.oast.test"));
        let reply = dns_reply(&q, "10.0.0.5", 30);
        assert_eq!(&reply[..2], &[0x12, 0x34]);
        assert_eq!(&reply[6..8], &[0, 1]);
        assert_eq!(&reply[reply.len() - 4..], &[10, 0, 0, 5]);
        let none = dns_reply(&q, HOST_DOCKER_INTERNAL, 30);
        assert_eq!(&none[6..8], &[0, 0]);
    }

    #[tokio::test]
    async fn the_listener_records_a_callback_and_serves_a_staged_redirect() {
        let config = OastConfig::Listener {
            spec: "127.0.0.1".into(),
            dns: false,
            redirect_location: None,
            redirect_status: None,
            dns_rebind_ip: None,
        };
        let mut session = Session::open(&config).await;
        assert!(session.pollable, "{}", session.reason);
        assert_eq!(session.url_mode, UrlMode::Path);
        assert!(session.poll("ssrf-1", Duration::ZERO).await.is_empty());

        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let hit = client
            .get(format!("http://{}/SSRF-1?x=1", session.host))
            .send()
            .await
            .unwrap();
        assert_eq!(hit.status(), 200);
        let seen = session.poll("ssrf-1", Duration::from_secs(5)).await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].protocol, "http");
        assert_eq!(seen[0].remote_addr, "127.0.0.1");
        assert!(seen[0].raw.starts_with("GET /SSRF-1?x=1 HTTP/1.1\r\n"));

        assert_eq!(
            session
                .redirect("r", &Value::Null, &Value::Null)
                .unwrap_err(),
            "redirect needs a Location URL"
        );
        assert!(session
            .redirect("r", &json!("http://a/"), &json!(301))
            .is_err());
        assert!(session
            .redirect("r", &json!("ftp://a/"), &json!(302))
            .is_err());
        let staged = session
            .redirect("r", &json!("http://169.254.169.254/x"), &json!(307))
            .unwrap();
        let url = staged["redirect_url"].as_str().unwrap();
        assert!(url.starts_with(&format!("http://{}/r/_redirect/", session.host)));
        let moved = client.get(url).send().await.unwrap();
        assert_eq!(moved.status(), 307);
        assert_eq!(
            moved.headers()["location"].to_str().unwrap(),
            "http://169.254.169.254/x"
        );
        assert_eq!(session.poll("r", Duration::from_secs(5)).await.len(), 1);

        session.close();
        assert!(!session.pollable);
        assert_eq!(session.poll("ssrf-1", Duration::ZERO).await.len(), 1);
    }

    #[tokio::test]
    async fn an_external_canary_plants_and_cannot_be_read() {
        let session = Session::open(&OastConfig::External("http://X.oastify.com/".into())).await;
        assert_eq!(session.host, "x.oastify.com");
        assert!(!session.pollable && !session.redirect_available());
        let bad = Session::open(&OastConfig::Listener {
            spec: "ip:".into(),
            dns: false,
            redirect_location: None,
            redirect_status: None,
            dns_rebind_ip: None,
        })
        .await;
        assert!(!bad.pollable);
        assert!(bad.reason.starts_with("OAST listener misconfigured"));
    }
}
