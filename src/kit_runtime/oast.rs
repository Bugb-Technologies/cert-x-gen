//! `cxg.oast` for the native kit runtime (`pentest/oast.py`, `pentest/oast_listener.py` and the
//! OAST half of `pentest/targets/bridge.py`).
//!
//! A run has at most one canary, chosen by the operator's flags:
//!
//! * `--oast HOST`: an external canary. Kits can plant URLs under it, and cxg cannot read
//!   anything back (`pollable` is false).
//! * `--oast-listener [BIND]`: cxg's own HTTP listener (and, with `--oast-listener-dns`, a DNS
//!   one) bound to an address the target can reach. Pollable, and it can stage redirects.
//! * `--oast-interactsh [SERVER]`: a canary registered with an interactsh server (the public
//!   ones by default). cxg holds the key the interactions are encrypted to, so it is pollable.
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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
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
/// `DEFAULT_INTERACTSH_SERVERS`: tried in order when `--oast-interactsh` names none.
const DEFAULT_INTERACTSH_SERVERS: &[&str] = &[
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
];
const CORRELATION_ID_LENGTH: usize = 20;
const CORRELATION_ID_NONCE_LENGTH: usize = 13;
const ID_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const INTERACTSH_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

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

/// What a run gets for a canary when the operator named none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Automatic {
    /// No kit in the run plants a canary, so none is started.
    NotNeeded,
    /// A kit plants one and the target is on this machine: cxg's own listener on loopback.
    Listener {
        /// The listener cxg starts
        config: OastConfig,
        /// What the operator is told
        reason: String,
    },
    /// A kit plants one and cxg cannot tell which address the target could call back on.
    Unreachable {
        /// What the operator is told, with the two ways to name a canary
        reason: String,
    },
}

/// Whether `host` (as a URL writes it) names this machine's loopback: `localhost`,
/// `127.0.0.0/8` or `::1`. Any other name is not resolved here: a name that resolves to
/// loopback today is the operator's to state with `--oast-listener`, not cxg's to guess.
fn loopback_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_lowercase();
    if h == "localhost" {
        return true;
    }
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip.is_loopback(),
        Ok(std::net::IpAddr::V6(ip)) => ip.is_loopback(),
        Err(_) => false,
    }
}

/// The canary a run starts on its own, whenever a test needs one.
///
/// A run that named no canary and holds a kit planting one (`cxg.oast`) gets cxg's own
/// listener when the target is on this machine, bound to `127.0.0.1`, where that target can
/// call it. For a target elsewhere cxg does not guess an address: the run says so and names
/// the two choices, and the kit sees a canary that is not available. Nothing here narrows
/// where a person may test (D7); it only decides whether a listener is started for them.
// @comment -- "An automatic listener binds 127.0.0.1 only: it is started without the operator naming an address, so it opens nothing on other interfaces. A target in a container or on another host needs an address the operator names with --oast-listener; a public canary service (--oast-interactsh) sends callbacks through a third party and is never chosen for them."
pub fn automatic(target: &str, kit_plants_canary: bool) -> Automatic {
    if !kit_plants_canary {
        return Automatic::NotNeeded;
    }
    let host = url::Url::parse(target)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    // A program target (`cli://`) runs on this machine, as cxg's own child.
    let local_program = target.starts_with("cli:");
    if local_program || loopback_host(&host) {
        return Automatic::Listener {
            config: OastConfig::Listener {
                spec: "127.0.0.1".into(),
                dns: false,
                redirect_location: None,
                redirect_status: None,
                dns_rebind_ip: None,
            },
            reason: "a template plants a canary and the run named none, so cxg started its own listener on 127.0.0.1, which a target on this machine can call".into(),
        };
    }
    let shown = if host.is_empty() {
        target.to_string()
    } else {
        host
    };
    Automatic::Unreachable {
        reason: format!(
            "a template plants a canary, the run named none, and the target {shown} is not on this machine, so cxg cannot tell which address it could call back on: \
             name one the target reaches with --oast-listener <address>, or use a public canary service with --oast-interactsh (callbacks then pass through a third party). \
             Until then a callback cannot be observed, and a claim that needs one is not proven"
        ),
    }
}

/// Whether `needle` occurs in `text` with no label character on either side, so `ssrf-1`
/// does not match inside `ssrf-10` or `xssrf-1`.
fn bounded_label(text: &str, needle: &str) -> bool {
    let label_char = |c: char| c.is_ascii_alphanumeric() || c == '-';
    let mut from = 0;
    while let Some(at) = text[from..].find(needle) {
        let start = from + at;
        let end = start + needle.len();
        let before = text[..start].chars().next_back();
        let after = text[end..].chars().next();
        if !before.is_some_and(label_char) && !after.is_some_and(label_char) {
            return true;
        }
        from = start + needle.len().max(1);
        while from < text.len() && !text.is_char_boundary(from) {
            from += 1;
        }
    }
    false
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
    /// The listener's TLS port (`advertise:port`), behind a certificate made for this run that
    /// no trust store holds; `None` when there is no listener or it could not start.
    pub tls_host: Option<String>,
    listener: Option<Listener>,
    interactsh: Option<Interactsh>,
    seen: HashSet<Interaction>,
    by_label: HashMap<String, Vec<Interaction>>,
}

impl Session {
    /// What the canary is: cxg's own `listener`, an `interactsh` registration, or an
    /// `external` host cxg cannot read.
    pub fn kind(&self) -> &'static str {
        if self.listener.is_some() {
            "listener"
        } else if self.interactsh.is_some() {
            "interactsh"
        } else {
            "external"
        }
    }

    /// The `http` URL a kit plants for `label`, spelled as `cxg.oast.url(label)` spells it.
    pub fn planted_url(&self, label: &str) -> String {
        let label = normalize_label(label);
        match self.url_mode {
            UrlMode::Path => format!("http://{}/{label}", self.host),
            UrlMode::Subdomain => format!("http://{label}.{}", self.host),
        }
    }

    /// Whether `sent` (a request's URL and body) carries the URL planted for `label`, in any
    /// scheme, raw or percent-encoded once or twice.
    pub fn carries(&self, sent: &str, label: &str) -> bool {
        let label = normalize_label(label);
        let host = self.host.to_lowercase();
        let mut needles = Vec::new();
        if !host.is_empty() {
            needles.push(match self.url_mode {
                UrlMode::Path => format!("{host}/{label}"),
                UrlMode::Subdomain => format!("{label}.{host}"),
            });
        }
        if let Some(tls) = self.tls_host.as_ref().filter(|t| !t.is_empty()) {
            needles.push(format!("{}/{label}", tls.to_lowercase()));
        }
        let once = percent_encoding::percent_decode_str(sent)
            .decode_utf8_lossy()
            .into_owned();
        let twice = percent_encoding::percent_decode_str(&once)
            .decode_utf8_lossy()
            .into_owned();
        [
            sent.to_lowercase(),
            once.to_lowercase(),
            twice.to_lowercase(),
        ]
        .iter()
        .any(|text| needles.iter().any(|n| bounded_label(text, n)))
    }

    fn inert(host: String, reason: String) -> Self {
        Self {
            host,
            reason,
            url_mode: UrlMode::Subdomain,
            pollable: false,
            tls_host: None,
            listener: None,
            interactsh: None,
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
            OastConfig::Interactsh(server) => {
                let candidates: Vec<String> = if server.is_empty() {
                    DEFAULT_INTERACTSH_SERVERS
                        .iter()
                        .map(|s| s.to_string())
                        .collect()
                } else {
                    vec![server.clone()]
                };
                let token = std::env::var("INTERACTSH_TOKEN").unwrap_or_default();
                Self::interactsh(&candidates, &token).await
            }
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
                    Err(e) => {
                        Self::inert(String::new(), format!("OAST listener misconfigured: {e}"))
                    }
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
        let mut tls_host = None;
        match tls_listener(&plan.bind_host, &plan.advertise_host).await {
            Ok((tls, acceptor)) => {
                let port = tls.local_addr().map(|a| a.port()).unwrap_or(0);
                let at = format!("{}:{port}", plan.advertise_host);
                reason = format!("{reason}; TLS on https://{at} with a certificate made for this run, which no trust store holds");
                tasks.push(tokio::spawn(serve_https(tls, acceptor, state.clone())));
                tls_host = Some(at);
            }
            Err(e) => reason = format!("{reason}; TLS listener not started ({e})"),
        }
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
            tls_host,
            listener: Some(Listener { state, tasks }),
            interactsh: None,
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

    /// Stage the answer the listener gives a callback under `label`: `{status, headers, body}`.
    /// `__CXG_SECRET__` in the body or a header value is replaced by a value cxg mints here
    /// and returns only to the engine (the second element), never to the kit: the only way it
    /// reaches the target is in the canary's answer, so finding it later in what the target
    /// stored shows the target kept what the canary sent it. `{}` when there is no listener.
    pub fn reply(&self, label: &str, spec: &Value) -> Result<(Map<String, Value>, Option<String>)> {
        let Some(listener) = &self.listener else {
            return Ok((Map::new(), None));
        };
        let label = normalize_label(label);
        let status = match spec.get("status") {
            None | Some(Value::Null) => 200,
            Some(Value::Number(n)) => match n.as_u64() {
                Some(code @ 100..=599) => code,
                _ => return Err("reply status must be an HTTP status code".into()),
            },
            _ => return Err("reply status must be an HTTP status code".into()),
        };
        let body = match spec.get("body") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(b)) => b.clone(),
            Some(other) => other.to_string(),
        };
        let mut headers = Vec::new();
        if let Some(h) = spec.get("headers").filter(|h| !h.is_null()) {
            let Some(map) = h.as_object() else {
                return Err("reply headers must be an object".into());
            };
            for (k, v) in map {
                let v = match v {
                    Value::String(v) => v.clone(),
                    other => other.to_string(),
                };
                let clean = |t: &str| {
                    !t.is_empty() && t.chars().all(|c| c.is_ascii() && !c.is_ascii_control())
                };
                if !clean(k) || k.contains(':') || !(v.is_empty() || clean(&v)) {
                    return Err("reply header names and values must be printable ASCII".into());
                }
                headers.push((k.clone(), v));
            }
        }
        let wants_secret = body.contains(SECRET_PLACEHOLDER)
            || headers.iter().any(|(_, v)| v.contains(SECRET_PLACEHOLDER));
        let secret =
            wants_secret.then(|| format!("cxgsecret{}", hex::encode(random_bytes::<16>())));
        let fill = |t: &str| match &secret {
            Some(sec) => t.replace(SECRET_PLACEHOLDER, sec),
            None => t.to_string(),
        };
        let staged = StagedReply {
            status: status as u16,
            headers: headers.iter().map(|(k, v)| (k.clone(), fill(v))).collect(),
            body: fill(&body),
        };
        let mut state = listener.state.lock().expect("oast listener state");
        if state.closed {
            return Ok((Map::new(), None));
        }
        state.replies.insert(label.clone(), staged);
        let mut record = Map::new();
        record.insert("label".into(), json!(label));
        record.insert(
            "url".into(),
            json!(format!("http://{}/{label}", state.host)),
        );
        if let Some(tls) = &self.tls_host {
            record.insert("tls_url".into(), json!(format!("https://{tls}/{label}")));
        }
        record.insert("status".into(), json!(status));
        record.insert("secret_minted".into(), json!(secret.is_some()));
        Ok((record, secret))
    }

    /// How many callbacks under `label` the listener answered with its staged reply.
    pub fn replies_served(&self, label: &str) -> u64 {
        self.listener.as_ref().map_or(0, |l| {
            l.state
                .lock()
                .expect("oast listener state")
                .served
                .get(&normalize_label(label))
                .copied()
                .unwrap_or(0)
        })
    }

    /// `interactsh_session`: register with the first server that accepts.
    async fn interactsh(candidates: &[String], token: &str) -> Self {
        let client = match reqwest::Client::builder()
            .timeout(INTERACTSH_HTTP_TIMEOUT)
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                return Self::inert(
                    String::new(),
                    format!("OAST readback unavailable: no HTTP client ({e})"),
                )
            }
        };
        let mut failures = Vec::new();
        for candidate in candidates {
            match Interactsh::register(candidate, client.clone(), token).await {
                Ok(source) => {
                    return Self {
                        host: source.host.clone(),
                        reason: format!(
                            "interactsh canary registered with {}",
                            split_server(candidate).1
                        ),
                        url_mode: UrlMode::Subdomain,
                        pollable: true,
                        tls_host: None,
                        listener: None,
                        interactsh: Some(source),
                        seen: HashSet::new(),
                        by_label: HashMap::new(),
                    }
                }
                Err(e) => failures.push(format!("{candidate}: {e}")),
            }
        }
        failures.truncate(6);
        Self::inert(
            String::new(),
            format!(
                "OAST readback unavailable: no interactsh server accepted registration ({})",
                failures.join("; ")
            ),
        )
    }

    async fn fetch(&mut self) -> Vec<Interaction> {
        if let Some(l) = &self.listener {
            return std::mem::take(&mut l.state.lock().expect("oast listener state").pending);
        }
        match self.interactsh.as_mut() {
            Some(source) => source.fetch().await,
            None => Vec::new(),
        }
    }

    async fn ingest(&mut self) {
        for iv in self.fetch().await {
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
        if self.listener.is_none() && self.interactsh.is_none() {
            return self.hits(&keys);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            self.ingest().await;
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

    /// Close the session and wait for interactsh to be told the canary is gone.
    pub async fn shutdown(&mut self) {
        if let Some(source) = self.interactsh.take() {
            source.deregister().await;
        }
        self.close();
    }

    /// Stop the listener (and deregister an interactsh canary in the background). Further
    /// polls answer from what was already read.
    pub fn close(&mut self) {
        if let Some(source) = self.interactsh.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(source.deregister());
            }
        }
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

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    if aws_lc_rs::rand::fill(&mut bytes).is_err() {
        for chunk in bytes.chunks_mut(16) {
            let id = uuid::Uuid::new_v4();
            chunk.copy_from_slice(&id.as_bytes()[..chunk.len()]);
        }
    }
    bytes
}

/// `secrets.token_urlsafe(16)`.
fn token_urlsafe() -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes::<16>())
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
    replies: HashMap<String, StagedReply>,
    served: HashMap<String, u64>,
    dns_seen: HashSet<String>,
}

/// What `cxg.oast.reply` staged for one label.
#[derive(Debug, Clone)]
struct StagedReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

/// Stands for the secret cxg mints for a staged reply (`Session::reply`).
pub const SECRET_PLACEHOLDER: &str = "__CXG_SECRET__";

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
        tokio::spawn(answer_http(stream, peer, state.clone(), "http"));
    }
}

// @comment -- "The TLS listener's certificate is generated in memory for each run and never written to disk or handed to a kit, so no client can have been told to trust it: a request that arrives over it came from a client that completed the handshake without verifying the server, which is what the improper-certificate-validation proof reads (protocol https)."
/// The canary's TLS socket, with a certificate made now for `advertise` and `localhost`.
async fn tls_listener(
    bind: &str,
    advertise: &str,
) -> std::result::Result<(TcpListener, tokio_rustls::TlsAcceptor), String> {
    use tokio_rustls::rustls;
    let names = vec![advertise.to_string(), "localhost".to_string()];
    let made = rcgen::generate_simple_self_signed(names).map_err(|e| e.to_string())?;
    let cert = made.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        made.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| e.to_string())?;
    let tcp = TcpListener::bind((bind, 0))
        .await
        .map_err(|e| format!("could not bind {bind}:<ephemeral>: {e}"))?;
    Ok((tcp, tokio_rustls::TlsAcceptor::from(Arc::new(config))))
}

async fn serve_https(
    tcp: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    state: Arc<Mutex<ListenerState>>,
) {
    loop {
        let Ok((stream, peer)) = tcp.accept().await else {
            continue;
        };
        let acceptor = acceptor.clone();
        let state = state.clone();
        tokio::spawn(async move {
            // A client that verifies the certificate aborts here; nothing is recorded for it.
            let Ok(Ok(tls)) =
                tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await
            else {
                return;
            };
            answer_http(tls, peer, state, "https").await;
        });
    }
}

const RECORDED_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// One HTTP callback: read the request head, record it, answer `ok` (or the staged redirect).
async fn answer_http<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer: SocketAddr,
    state: Arc<Mutex<ListenerState>>,
    protocol: &'static str,
) {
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
    let (redirect, staged) = {
        let mut st = state.lock().expect("oast listener state");
        let redirect = st
            .redirects
            .get(path.split('?').next().unwrap_or_default())
            .cloned();
        let staged = if redirect.is_none() && !st.closed {
            st.replies.get(&label).cloned()
        } else {
            None
        };
        if staged.is_some() {
            *st.served.entry(label.clone()).or_default() += 1;
        }
        st.record(Interaction {
            protocol: protocol.into(),
            label,
            remote_addr: peer.ip().to_string(),
            timestamp: now_iso(),
            raw,
        });
        (redirect, staged)
    };
    if let Some(reply) = staged {
        let mut response = format!(
            "HTTP/1.1 {} {}\r\n",
            reply.status,
            reason_phrase(reply.status)
        );
        let mut typed = false;
        for (k, v) in &reply.headers {
            if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("connection") {
                continue;
            }
            typed |= k.eq_ignore_ascii_case("content-type");
            response.push_str(&format!("{k}: {v}\r\n"));
        }
        if !typed {
            response.push_str("Content-Type: application/json\r\n");
        }
        response.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            reply.body.len()
        ));
        if *method != "HEAD" {
            response.push_str(&reply.body);
        }
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;
        return;
    }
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

fn reason_phrase(status: u16) -> &'static str {
    hyper::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Status")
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

/// `_split_server`: `(api base, canary domain)`; a bare domain means https.
fn split_server(server: &str) -> (String, String) {
    let s = server.trim().trim_end_matches('/');
    let (scheme, rest) = match s.split_once("://") {
        Some((scheme, rest)) => (scheme, rest),
        None => ("https", s),
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let domain = authority
        .split(':')
        .next()
        .unwrap_or_default()
        .trim_matches('.')
        .to_lowercase();
    (format!("{scheme}://{authority}"), domain)
}

/// `_rand_id`: a letter, then letters and digits.
fn rand_id(length: usize) -> String {
    let mut out = String::new();
    while out.len() < length {
        let pool = if out.is_empty() {
            26
        } else {
            ID_ALPHABET.len()
        };
        // Rejection sampling keeps every character equally likely.
        let limit = 256 - 256 % pool;
        for b in random_bytes::<32>() {
            if out.len() < length && (b as usize) < limit {
                let pool = if out.is_empty() {
                    26
                } else {
                    ID_ALPHABET.len()
                };
                out.push(ID_ALPHABET[b as usize % pool] as char);
            }
        }
    }
    out
}

/// An interactsh registration (`_InteractshSource`): the key the server encrypts each
/// interaction to, and the ids that poll and deregister it.
#[derive(Debug)]
struct Interactsh {
    api_base: String,
    host: String,
    correlation_id: String,
    secret_key: String,
    unique_id: String,
    key: aws_lc_rs::rsa::OaepPrivateDecryptingKey,
    client: reqwest::Client,
    token: String,
    last_error: String,
}

impl Interactsh {
    async fn register(server: &str, client: reqwest::Client, token: &str) -> Result<Self> {
        use aws_lc_rs::encoding::AsDer;
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let (api_base, domain) = split_server(server);
        if domain.is_empty() {
            return Err("no interactsh server domain".into());
        }
        let private =
            aws_lc_rs::rsa::PrivateDecryptingKey::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
                .map_err(|_| "could not generate an RSA key".to_string())?;
        let der = private
            .public_key()
            .as_der()
            .map_err(|_| "could not encode the public key".to_string())?;
        // interactsh wants the SubjectPublicKeyInfo under an "RSA PUBLIC KEY" label.
        let body = b64.encode(der.as_ref());
        let mut pem = String::from("-----BEGIN RSA PUBLIC KEY-----\n");
        for line in body.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap_or_default());
            pem.push('\n');
        }
        pem.push_str("-----END RSA PUBLIC KEY-----\n");
        let correlation_id = rand_id(CORRELATION_ID_LENGTH);
        let nonce = rand_id(CORRELATION_ID_NONCE_LENGTH);
        let secret_key = uuid::Uuid::new_v4().to_string();
        let mut request = client.post(format!("{api_base}/register")).json(&json!({
            "public-key": b64.encode(pem.as_bytes()),
            "secret-key": secret_key,
            "correlation-id": correlation_id,
        }));
        if !token.is_empty() {
            request = request.header("Authorization", token);
        }
        let response = request.send().await.map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        if status != 200 {
            let head: String = text.chars().take(200).collect();
            return Err(format!("registration refused (HTTP {status}): {head:?}"));
        }
        let message = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v.get("message").cloned())
            .map(|m| super::pyfmt::str_of(&m))
            .unwrap_or_default();
        if !message.to_lowercase().contains("registration successful") {
            let head: String = message.chars().take(120).collect();
            return Err(format!("unexpected registration response: {head:?}"));
        }
        let key = aws_lc_rs::rsa::OaepPrivateDecryptingKey::new(private)
            .map_err(|_| "could not prepare the RSA key".to_string())?;
        let unique_id = format!("{correlation_id}{nonce}");
        Ok(Self {
            api_base,
            host: format!("{unique_id}.{domain}"),
            correlation_id,
            secret_key,
            unique_id,
            key,
            client,
            token: token.to_string(),
            last_error: String::new(),
        })
    }

    /// `fetch`: the interactions the server holds for this canary, decrypted and attributed.
    async fn fetch(&mut self) -> Vec<Interaction> {
        let query: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("id", &self.correlation_id)
            .append_pair("secret", &self.secret_key)
            .finish();
        let mut request = self.client.get(format!("{}/poll?{query}", self.api_base));
        if !self.token.is_empty() {
            request = request.header("Authorization", &self.token);
        }
        let response = match request.send().await {
            Ok(r) => r,
            Err(e) => {
                self.last_error = format!("poll transport failure: {e}");
                return Vec::new();
            }
        };
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        if status != 200 {
            self.last_error = format!("poll failed (HTTP {status})");
            return Vec::new();
        }
        let payload: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                self.last_error = format!("poll response not JSON: {e}");
                return Vec::new();
            }
        };
        let aes_key = payload
            .get("aes_key")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let items = payload
            .get("data")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        items
            .iter()
            .filter_map(|item| {
                let raw = self.decrypt(&aes_key, item.as_str().unwrap_or_default())?;
                self.attribute(&raw)
            })
            .collect()
    }

    /// `_decrypt`: unwrap the AES key with OAEP(SHA-256), then IV || AES-CTR (or CFB).
    fn decrypt(&mut self, aes_key_b64: &str, message_b64: &str) -> Option<Map<String, Value>> {
        use aws_lc_rs::cipher::{
            DecryptingKey, DecryptionContext, UnboundCipherKey, AES_128, AES_192, AES_256,
        };
        use aws_lc_rs::iv::FixedLength;
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let (Ok(wrapped), Ok(blob)) = (b64.decode(aes_key_b64), b64.decode(message_b64)) else {
            self.last_error = "interaction not base64".into();
            return None;
        };
        if blob.len() <= 16 {
            self.last_error = "interaction shorter than one AES block".into();
            return None;
        }
        let mut out = vec![0u8; self.key.min_output_size()];
        let key = match self.key.decrypt(
            &aws_lc_rs::rsa::OAEP_SHA256_MGF1SHA256,
            &wrapped,
            &mut out,
            None,
        ) {
            Ok(key) => key.to_vec(),
            Err(_) => {
                self.last_error = "could not unwrap AES key".into();
                return None;
            }
        };
        let algorithm = match key.len() {
            16 => &AES_128,
            24 => &AES_192,
            32 => &AES_256,
            _ => {
                self.last_error = "could not unwrap AES key".into();
                return None;
            }
        };
        let (iv, ciphertext) = blob.split_at(16);
        let iv: [u8; 16] = iv.try_into().ok()?;
        for mode in [DecryptingKey::ctr, DecryptingKey::cfb128] {
            let Ok(unbound) = UnboundCipherKey::new(algorithm, &key) else {
                continue;
            };
            let Ok(cipher) = mode(unbound) else {
                continue;
            };
            let mut buf = ciphertext.to_vec();
            let Ok(plain) =
                cipher.decrypt(&mut buf, DecryptionContext::Iv128(FixedLength::from(iv)))
            else {
                continue;
            };
            let end = plain
                .iter()
                .rposition(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0))
                .map_or(0, |i| i + 1);
            let parsed = std::str::from_utf8(&plain[..end])
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(t).ok());
            if let Some(Value::Object(map)) = parsed {
                return Some(map);
            }
        }
        self.last_error = "interaction did not decrypt as CTR or CFB".into();
        None
    }

    /// `_attribute`: the label is whatever precedes this canary's unique id in the name the
    /// target queried; an interaction for another canary is ignored.
    fn attribute(&mut self, raw: &Map<String, Value>) -> Option<Interaction> {
        let field = |a: &str, b: &str| {
            raw.get(a)
                .or_else(|| raw.get(b))
                .filter(|v| super::triage::truthy(v))
                .map(super::pyfmt::str_of)
                .unwrap_or_default()
        };
        let full = field("full-id", "full_id").trim().to_lowercase();
        let mut full = full
            .split('/')
            .next()
            .unwrap_or_default()
            .trim_matches('.')
            .to_string();
        if full.matches(':').count() == 1 {
            full = full.split(':').next().unwrap_or_default().to_string();
        }
        if full.is_empty() {
            full = field("unique-id", "unique_id").trim().to_lowercase();
        }
        let Some(at) = full.find(&self.unique_id) else {
            let head: String = full.chars().take(80).collect();
            self.last_error = format!("interaction for a foreign canary ignored: {head:?}");
            return None;
        };
        let protocol = field("protocol", "protocol").trim().to_lowercase();
        let timestamp = field("timestamp", "timestamp").trim().to_string();
        Some(Interaction {
            protocol: if protocol.is_empty() {
                "unknown".into()
            } else {
                protocol
            },
            label: full[..at].trim_matches('.').to_string(),
            remote_addr: field("remote-address", "remote_address").trim().to_string(),
            timestamp: if timestamp.is_empty() {
                now_iso()
            } else {
                timestamp
            },
            raw: field("raw-request", "raw_request"),
        })
    }

    async fn deregister(self) {
        let mut request = self
            .client
            .post(format!("{}/deregister", self.api_base))
            .json(&json!({"correlation-id": self.correlation_id, "secret-key": self.secret_key}));
        if !self.token.is_empty() {
            request = request.header("Authorization", &self.token);
        }
        let _ = request.send().await;
    }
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
    let is_reply = |o: &&&Value| o.get("kind").and_then(Value::as_str) == Some("reply");
    let polls: Vec<&&Value> = scoped
        .iter()
        .filter(|o| !is_redirect(o) && !is_reply(o))
        .collect();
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
    // What the injection refutation reads of each poll (docs/verdict-record.md): the canary
    // kind, how long the poll waited, what it read, the control cxg sent to the same canary,
    // the requests that delivered the planted URL before it, and whether this run has seen
    // this target call the listener back.
    let poll_checks: Vec<Value> = polls
        .iter()
        .map(|o| {
            json!({"label": o.get("label").cloned().unwrap_or(Value::Null),
                "canary": o.get("canary").cloned().unwrap_or(Value::Null),
                "waited_s": o.get("waited_s").cloned().unwrap_or(Value::Null),
                "interactions": o.get("interactions").and_then(Value::as_array).map_or(0, Vec::len),
                "error": o.get("error").cloned().unwrap_or(json!("")),
                "control": o.get("control").cloned().unwrap_or(Value::Null),
                "delivered": o.get("delivered").cloned().unwrap_or(json!([])),
                "reached": o.get("reached").cloned().unwrap_or(Value::Bool(false))})
        })
        .collect();
    record.insert("source".into(), json!("cxg-oast-poll"));
    record.insert("pollable".into(), json!(pollable));
    record.insert("labels_polled".into(), json!(labels_polled));
    record.insert("polls".into(), json!(polls.len()));
    record.insert("interaction_count".into(), json!(interactions.len()));
    record.insert("interactions".into(), json!(interactions));
    if !poll_checks.is_empty() {
        record.insert("poll_checks".into(), json!(poll_checks));
    }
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
    let replies: Vec<Value> = scoped
        .iter()
        .filter(is_reply)
        .map(|o| {
            ["label", "url", "tls_url", "status", "secret_minted"]
                .iter()
                .map(|k| (k.to_string(), o.get(*k).cloned().unwrap_or(Value::Null)))
                .collect::<Map<String, Value>>()
                .into()
        })
        .collect();
    if !replies.is_empty() {
        record.insert("replies".into(), json!(replies));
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
    async fn a_staged_reply_carries_a_minted_secret_over_http_and_tls() {
        let config = OastConfig::Listener {
            spec: "127.0.0.1".into(),
            dns: false,
            redirect_location: None,
            redirect_status: None,
            dns_rebind_ip: None,
        };
        let mut session = Session::open(&config).await;
        let tls = session.tls_host.clone().expect("the listener answers TLS");
        assert!(session.reply("x", &json!({"status": 99})).is_err());
        assert!(session
            .reply("x", &json!({"headers": {"bad:name": "v"}}))
            .is_err());
        let (record, secret) = session
            .reply(
                "Login",
                &json!({"body": "{\"token\":\"__CXG_SECRET__\"}", "headers": {"X-Kind": "t"}}),
            )
            .unwrap();
        let secret = secret.expect("a secret is minted for the placeholder");
        assert!(secret.starts_with("cxgsecret"));
        assert_eq!(record["secret_minted"], true);
        assert!(!Value::Object(record.clone()).to_string().contains(&secret));
        assert_eq!(record["tls_url"], format!("https://{tls}/login"));
        let (_, none) = session.reply("plain", &json!({"body": "ok"})).unwrap();
        assert!(none.is_none());

        // A client that trusts any certificate gets the secret over TLS, and cxg records it.
        let trusting = reqwest::Client::builder()
            .no_proxy()
            .tls_danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        let got = trusting
            .get(format!("https://{tls}/login/api"))
            .send()
            .await
            .unwrap();
        assert_eq!(got.headers()["x-kind"], "t");
        assert_eq!(
            got.text().await.unwrap(),
            format!("{{\"token\":\"{secret}\"}}")
        );
        let plain = reqwest::Client::builder().no_proxy().build().unwrap();
        plain
            .get(format!("http://{}/login", session.host))
            .send()
            .await
            .unwrap();
        assert_eq!(session.replies_served("login"), 2);

        // A verifying client aborts the handshake: nothing is served or recorded over TLS.
        assert!(plain
            .get(format!("https://{tls}/login"))
            .send()
            .await
            .is_err());
        let seen = session.poll("login", Duration::from_secs(5)).await;
        let protocols: Vec<&str> = seen.iter().map(|i| i.protocol.as_str()).collect();
        assert_eq!(
            protocols.iter().filter(|p| **p == "https").count(),
            1,
            "{protocols:?}"
        );
        assert_eq!(
            protocols.iter().filter(|p| **p == "http").count(),
            1,
            "{protocols:?}"
        );
        assert_eq!(session.replies_served("login"), 2);
        session.close();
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

    /// A stand-in interactsh server: registers a key, then answers polls with the queued
    /// interactions encrypted to it the way interactsh does (OAEP-wrapped AES-256-CTR).
    #[derive(Default)]
    struct FakeServer {
        public: Option<Vec<u8>>,
        id: String,
        secret: String,
        queued: Vec<Value>,
        deregistered: bool,
    }

    async fn fake_interactsh(refuse: bool) -> (String, Arc<Mutex<FakeServer>>) {
        use base64::Engine as _;
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", tcp.local_addr().unwrap());
        let state = Arc::new(Mutex::new(FakeServer::default()));
        let shared = state.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let state = shared.clone();
                tokio::spawn(async move {
                    let mut data = Vec::new();
                    let mut buf = [0u8; 8192];
                    let (head, body) = loop {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        data.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&data).to_string();
                        if let Some((head, body)) = text.split_once("\r\n\r\n") {
                            let length = head
                                .lines()
                                .find_map(|l| {
                                    l.to_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            if body.len() >= length {
                                break (head.to_string(), body.to_string());
                            }
                        }
                    };
                    let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let (code, reply) = if refuse {
                        (503, json!({"error": "busy"}))
                    } else if target == "/register" {
                        let v: Value = serde_json::from_str(&body).unwrap();
                        let pem = String::from_utf8(
                            base64::engine::general_purpose::STANDARD
                                .decode(v["public-key"].as_str().unwrap())
                                .unwrap(),
                        )
                        .unwrap();
                        assert!(pem.starts_with("-----BEGIN RSA PUBLIC KEY-----\n"));
                        let der: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
                        let mut st = state.lock().unwrap();
                        st.public = Some(
                            base64::engine::general_purpose::STANDARD
                                .decode(der)
                                .unwrap(),
                        );
                        st.id = v["correlation-id"].as_str().unwrap().into();
                        st.secret = v["secret-key"].as_str().unwrap().into();
                        (200, json!({"message": "registration successful"}))
                    } else if target.starts_with("/poll?") {
                        let mut st = state.lock().unwrap();
                        let want = format!("/poll?id={}&secret={}", st.id, st.secret);
                        if target != want {
                            (401, json!({"error": "bad secret"}))
                        } else {
                            use aws_lc_rs::cipher::{
                                DecryptionContext, EncryptingKey, UnboundCipherKey, AES_256,
                            };
                            let aes = random_bytes::<32>();
                            let public = aws_lc_rs::rsa::PublicEncryptingKey::from_der(
                                st.public.as_ref().unwrap(),
                            )
                            .unwrap();
                            let oaep =
                                aws_lc_rs::rsa::OaepPublicEncryptingKey::new(public).unwrap();
                            let mut wrapped = vec![0u8; oaep.ciphertext_size()];
                            let wrapped = oaep
                                .encrypt(
                                    &aws_lc_rs::rsa::OAEP_SHA256_MGF1SHA256,
                                    &aes,
                                    &mut wrapped,
                                    None,
                                )
                                .unwrap()
                                .to_vec();
                            let items: Vec<String> = std::mem::take(&mut st.queued)
                                .iter()
                                .map(|i| {
                                    let key = EncryptingKey::ctr(
                                        UnboundCipherKey::new(&AES_256, &aes).unwrap(),
                                    )
                                    .unwrap();
                                    let mut buf = i.to_string().into_bytes();
                                    let ctx = key.encrypt(&mut buf).unwrap();
                                    let DecryptionContext::Iv128(iv) = ctx else {
                                        panic!("iv")
                                    };
                                    let mut blob = iv.as_ref().to_vec();
                                    blob.extend_from_slice(&buf);
                                    base64::engine::general_purpose::STANDARD.encode(blob)
                                })
                                .collect();
                            (
                                200,
                                json!({"data": items, "aes_key": base64::engine::general_purpose::STANDARD.encode(wrapped)}),
                            )
                        }
                    } else if target == "/deregister" {
                        state.lock().unwrap().deregistered = true;
                        (200, json!({"message": "ok"}))
                    } else {
                        (404, json!({}))
                    };
                    let text = reply.to_string();
                    let _ = stream
                        .write_all(
                            format!(
                                "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                                text.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        (base, state)
    }

    #[tokio::test]
    async fn an_interactsh_canary_is_registered_polled_and_deregistered() {
        let (refusing, _) = fake_interactsh(true).await;
        let (base, server) = fake_interactsh(false).await;
        let mut session = Session::interactsh(&[refusing.clone(), base.clone()], "").await;
        assert!(session.pollable, "{}", session.reason);
        assert_eq!(session.url_mode, UrlMode::Subdomain);
        assert_eq!(
            session.reason,
            "interactsh canary registered with 127.0.0.1"
        );
        let unique = session.host.split('.').next().unwrap().to_string();
        assert_eq!(unique.len(), 33);
        assert!(unique.starts_with(|c: char| c.is_ascii_lowercase()));
        assert!(session.host.ends_with(".127.0.0.1"));
        server.lock().unwrap().queued = vec![
            json!({"protocol": "DNS", "full-id": format!("ssrf-1.{unique}.127.0.0.1"),
                   "remote-address": "203.0.113.7", "timestamp": "2026-12-10T01:02:03Z",
                   "raw-request": "q"}),
            json!({"protocol": "http", "full-id": "someone-else.zzzz",
                   "remote-address": "203.0.113.8"}),
        ];
        let seen = session.poll("ssrf-1", Duration::from_secs(5)).await;
        assert_eq!(
            seen.len(),
            1,
            "{:?}",
            session.interactsh.as_ref().map(|s| &s.last_error)
        );
        assert_eq!(seen[0].protocol, "dns");
        assert_eq!(seen[0].remote_addr, "203.0.113.7");
        assert_eq!(
            session.interactsh.as_ref().unwrap().last_error,
            "interaction for a foreign canary ignored: \"someone-else.zzzz\""
        );
        session.shutdown().await;
        assert!(server.lock().unwrap().deregistered);
        assert!(!session.pollable);

        let refused = Session::interactsh(std::slice::from_ref(&refusing), "").await;
        assert!(!refused.pollable);
        assert!(refused
            .reason
            .starts_with("OAST readback unavailable: no interactsh server accepted registration"));
        assert!(refused.reason.contains("HTTP 503"), "{}", refused.reason);
    }

    #[test]
    fn servers_split_as_in_python() {
        assert_eq!(
            split_server("oast.pro"),
            ("https://oast.pro".into(), "oast.pro".into())
        );
        assert_eq!(
            split_server(" http://OAST.Example.internal:8080/x/ "),
            (
                "http://OAST.Example.internal:8080".into(),
                "oast.example.internal".into()
            )
        );
        let id = rand_id(20);
        assert_eq!(id.len(), 20);
        assert!(id.bytes().all(|b| ID_ALPHABET.contains(&b)));
    }

    // @comment -- "Pins the automatic canary: a loopback listener for a target on this machine, none for any other target, and never a public service chosen for the operator."
    #[test]
    fn a_canary_starts_on_its_own_only_for_a_target_on_this_machine() {
        assert_eq!(
            automatic("http://127.0.0.1:8000/", false),
            Automatic::NotNeeded
        );
        for local in [
            "http://127.0.0.1:8000/",
            "http://localhost:3000",
            "https://[::1]:8443/x",
            "http://127.4.5.6/",
            "cli:///opt/app/bin/client",
        ] {
            match automatic(local, true) {
                Automatic::Listener {
                    config: OastConfig::Listener { spec, dns, .. },
                    reason,
                } => {
                    assert_eq!(spec, "127.0.0.1", "{local}");
                    assert!(!dns);
                    assert!(reason.contains("127.0.0.1"), "{reason}");
                }
                other => panic!("{local}: {other:?}"),
            }
        }
        for elsewhere in [
            "https://uat.example.com/",
            "http://10.0.0.5:8080/",
            "http://localhost.example.com/",
            "http://127.0.0.1.nip.io/",
            "not a url",
        ] {
            match automatic(elsewhere, true) {
                Automatic::Unreachable { reason } => {
                    assert!(reason.contains("--oast-listener"), "{reason}");
                    assert!(reason.contains("--oast-interactsh"), "{reason}");
                    assert!(reason.contains("third party"), "{reason}");
                }
                other => panic!("{elsewhere}: {other:?}"),
            }
        }
    }
}
