//! The scope file and its guard (`pentest/scope.py`): what a run may send, how much,
//! and when it must stop.
//!
//! `ScopeConfig::load` reads `--scope-file` the way `ScopeConfig.load` does and refuses
//! the run on every way of failing to read one that was given; no flag is a run on the
//! documented defaults. `ScopeGuard` answers before every request the engine sends:
//! request budgets, the method allowlist, destructive paths, the URL lists and the
//! in-scope hosts, then paces requests and halts the run on a 5xx streak.
//! `tests/scope_guard_parity.rs` holds both to the Python answers.
//!
//! @comment -- "This is the operator's declared bound for the run (D7: enforce what was declared). A scope file cxg cannot read refuses the run; it never falls back to defaults, because the operator would believe a bound was in force that was not. Every request the native runtime sends is checked here first, so a kit cannot spend past the budgets or reach a path or method the file rules out."

use regex::{Regex, RegexBuilder};
use serde_yaml::Value as Yaml;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::policy::budget_path;

const DEFAULT_DESTRUCTIVE_PATTERNS: &[&str] = &[
    r"/delete[-_]?all\b",
    r"/wipe\b",
    r"/purge\b",
    r"/drop[-_]?(?:db|database|table|all)\b",
    r"/reset[-_]?(?:all|db|database)\b",
    r"/destroy[-_]?all\b",
    r"/admin/(?:teardown|format|nuke)\b",
    r"/__truncate__\b",
    r"/factory[-_]?reset\b",
];

const DEFAULT_MUTATING_METHODS: &[&str] = &["DELETE", "PUT", "PATCH"];

/// Every key a scope file may hold: the fields of `ScopeConfig` in `pentest/scope.py`.
const KNOWN_KEYS: &[&str] = &[
    "target",
    "url_allowlist",
    "url_blocklist",
    "method_allowlist",
    "destructive_patterns",
    "destructive_ok",
    "max_requests_per_endpoint",
    "max_requests_total",
    "five_xx_streak_threshold",
    "request_interval_seconds",
    "authorization_attestation",
    "host_allowlist",
    "max_socket_connections",
    "disposable_host_grants",
    "brute_force_min_attempts",
];

/// The resolved bounds for one run.
#[derive(Debug, Clone)]
pub struct ScopeConfig {
    /// The run's target; its host is always in scope.
    pub target: String,
    /// When set, a request must match one of these patterns.
    pub url_allowlist: Vec<String>,
    /// A request matching any of these is refused.
    pub url_blocklist: Vec<String>,
    /// The methods a request may use.
    pub method_allowlist: Vec<String>,
    /// Whether the file named the methods; an explicit list is a bound consent cannot widen.
    pub method_allowlist_explicit: bool,
    /// Paths refused without destructive consent (case-insensitive).
    pub destructive_patterns: Vec<String>,
    /// Destructive consent.
    pub destructive_ok: bool,
    /// Requests allowed per method and grouped path.
    pub max_requests_per_endpoint: f64,
    /// Requests allowed in the whole run.
    pub max_requests_total: f64,
    /// Consecutive 5xx responses that halt the run.
    pub five_xx_streak_threshold: f64,
    /// Minimum spacing between requests.
    pub request_interval_seconds: f64,
    /// The operator's written authorization, recorded in the audit log.
    pub authorization_attestation: String,
    /// Hosts in scope beside the target's.
    pub host_allowlist: Vec<String>,
    /// Raw connections allowed in the whole run.
    pub max_socket_connections: f64,
    /// Attempts a lockout probe must make before its claim is bounded.
    pub brute_force_min_attempts: f64,
}

impl ScopeConfig {
    /// The built-in defaults, `ScopeConfig(destructive_ok=...)`.
    pub fn defaults(destructive_ok: bool) -> Self {
        Self {
            target: String::new(),
            url_allowlist: Vec::new(),
            url_blocklist: Vec::new(),
            method_allowlist: ["GET", "POST", "HEAD", "OPTIONS"]
                .map(String::from)
                .to_vec(),
            method_allowlist_explicit: false,
            destructive_patterns: DEFAULT_DESTRUCTIVE_PATTERNS
                .iter()
                .map(|p| p.to_string())
                .collect(),
            destructive_ok,
            max_requests_per_endpoint: 30.0,
            max_requests_total: 1500.0,
            five_xx_streak_threshold: 8.0,
            request_interval_seconds: 0.1,
            authorization_attestation: String::new(),
            host_allowlist: Vec::new(),
            max_socket_connections: 20.0,
            brute_force_min_attempts: 20.0,
        }
    }

    /// `ScopeConfig.load`: the defaults when no file was given, the file's bounds when
    /// one was, and the complete operator-facing refusal on every way of failing to read it.
    pub fn load(path: Option<&Path>, destructive_ok: bool) -> Result<Self, String> {
        let mut cfg = Self::defaults(destructive_ok);
        let Some(path) = path else {
            return Ok(cfg);
        };
        let shown = path.display().to_string();
        if shown.is_empty() {
            return Err(refusal(
                "''",
                "was given an empty value, which names no file (an unset shell variable, e.g. --scope-file \"$SCOPE\", produces exactly this)",
            ));
        }
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(refusal(&shown, "no such file or directory"))
            }
            Err(e) => return Err(refusal(&shown, &format!("could not be read: {e}"))),
        };
        let raw = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => return Err(refusal(&shown, &format!("could not be read: {e}"))),
        };
        let data: Yaml = match serde_yaml::from_str(&raw) {
            Ok(v) => v,
            Err(e) => return Err(refusal(&shown, &format!("is not valid YAML: {e}"))),
        };
        let mut data = data;
        if let Err(e) = data.apply_merge() {
            return Err(refusal(&shown, &format!("is not valid YAML: {e}")));
        }
        let map = match data {
            Yaml::Mapping(m) => m,
            Yaml::Null => return Err(refusal(&shown, "is empty")),
            other => {
                let kind = match other {
                    Yaml::Sequence(_) => "list",
                    Yaml::String(_) => "str",
                    Yaml::Bool(_) => "bool",
                    Yaml::Number(n) if n.is_f64() => "float",
                    Yaml::Number(_) => "int",
                    _ => "value",
                };
                return Err(refusal(
                    &shown,
                    &format!("is a YAML {kind}, not a mapping of settings"),
                ));
            }
        };
        // @comment -- "A key cxg does not know is a bound the operator believes is in force and is not (a misspelt url_allowlist ran unbounded), so it refuses the run; pentest/scope.py refuses the same words."
        if let Some(unknown) = map
            .keys()
            .find(|k| !k.as_str().is_some_and(|k| KNOWN_KEYS.contains(&k)))
        {
            let named = match unknown.as_str() {
                Some(name) => name.to_string(),
                None => serde_yaml::to_string(unknown)
                    .unwrap_or_default()
                    .trim()
                    .to_string(),
            };
            return Err(refusal(
                &shown,
                &format!("has a key cxg does not know: \"{named}\""),
            ));
        }
        for (key, value) in &map {
            let Some(key) = key.as_str() else { continue };
            let bad = |what: &str| refusal(&shown, &format!("{key} must be {what}"));
            match key {
                "target" => cfg.target = text(value).ok_or_else(|| bad("a string"))?,
                "authorization_attestation" => {
                    cfg.authorization_attestation = text(value).ok_or_else(|| bad("a string"))?
                }
                "url_allowlist" => {
                    cfg.url_allowlist = strings(value).ok_or_else(|| bad("a list of strings"))?
                }
                "url_blocklist" => {
                    cfg.url_blocklist = strings(value).ok_or_else(|| bad("a list of strings"))?
                }
                "destructive_patterns" => {
                    cfg.destructive_patterns =
                        strings(value).ok_or_else(|| bad("a list of strings"))?
                }
                // `ScopeGuard` reads a null host_allowlist as empty (`or []`); a null pattern
                // list is one it cannot compile at all, so those are refused.
                "host_allowlist" if value.is_null() => cfg.host_allowlist = Vec::new(),
                "host_allowlist" => {
                    cfg.host_allowlist = strings(value).ok_or_else(|| bad("a list of strings"))?
                }
                "method_allowlist" => {
                    cfg.method_allowlist = strings(value)
                        .filter(|m| m.iter().all(|m| !m.trim().is_empty()))
                        .ok_or_else(|| {
                            refusal(
                                &shown,
                                "method_allowlist must be a list of non-empty method names",
                            )
                        })?
                }
                "destructive_ok" => {
                    cfg.destructive_ok = boolean(value).ok_or_else(|| bad("true or false"))?
                }
                "max_requests_per_endpoint" => {
                    cfg.max_requests_per_endpoint = number(value).ok_or_else(|| bad("a number"))?
                }
                "max_requests_total" => {
                    cfg.max_requests_total = number(value).ok_or_else(|| bad("a number"))?
                }
                "five_xx_streak_threshold" => {
                    cfg.five_xx_streak_threshold = number(value).ok_or_else(|| bad("a number"))?
                }
                "request_interval_seconds" => {
                    cfg.request_interval_seconds = number(value).ok_or_else(|| bad("a number"))?
                }
                "max_socket_connections" => {
                    cfg.max_socket_connections = number(value).ok_or_else(|| bad("a number"))?
                }
                "brute_force_min_attempts" => {
                    cfg.brute_force_min_attempts = number(value).ok_or_else(|| bad("a number"))?
                }
                // `disposable_host_grants` is read by the Python engine alone.
                _ => {}
            }
        }
        cfg.method_allowlist_explicit = map.contains_key("method_allowlist");
        for (name, patterns) in [
            ("url_allowlist", &cfg.url_allowlist),
            ("url_blocklist", &cfg.url_blocklist),
            ("destructive_patterns", &cfg.destructive_patterns),
        ] {
            for p in patterns {
                if let Err(e) = Regex::new(p) {
                    return Err(refusal(
                        &shown,
                        &format!(
                            "{name} pattern {p:?} is not a regular expression cxg can read: {e}"
                        ),
                    ));
                }
            }
        }
        Ok(cfg)
    }
}

/// `scope._scope_file_refusal`: the path, the reason and the next action.
pub fn refusal(path: &str, reason: &str) -> String {
    format!(
        "--scope-file {path} {reason}.\n    Refusing to run: a scope file bravos-cxg cannot read is not the same as no scope file, and a scan must not proceed on default bounds while the operator believes theirs are in force.\n    A scope file is a YAML mapping of scope settings, for example:\n        method_allowlist: [GET, POST]\n        host_allowlist: [api.example.com]\n        max_requests_total: 500\n    Write a fully-commented starting point with: bravos-cxg pentest scope-init -o scope.yaml\n    Or omit --scope-file to run on bravos-cxg's built-in defaults."
    )
}

fn text(v: &Yaml) -> Option<String> {
    match v {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Null => Some(String::new()),
        Yaml::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn strings(v: &Yaml) -> Option<Vec<String>> {
    match v {
        Yaml::Sequence(items) => items
            .iter()
            .map(|i| i.as_str().map(str::to_string))
            .collect(),
        _ => None,
    }
}

// PyYAML reads YAML 1.1, where yes/no/on/off are booleans too.
fn boolean(v: &Yaml) -> Option<bool> {
    match v {
        Yaml::Bool(b) => Some(*b),
        Yaml::String(s) => match s.to_ascii_lowercase().as_str() {
            "yes" | "on" | "true" | "y" => Some(true),
            "no" | "off" | "false" | "n" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn number(v: &Yaml) -> Option<f64> {
    match v {
        Yaml::Number(n) => n.as_f64(),
        Yaml::Bool(b) => Some(f64::from(u8::from(*b))),
        _ => None,
    }
}

/// `scope._host_of`: `None` when the value has no authority, the lowercased host otherwise.
pub fn host_of(value: &str) -> Option<String> {
    let value = value.trim();
    let netloc = match value.find("//") {
        Some(i)
            if value[..i].is_empty()
                || value[..i].ends_with(':') && valid_scheme(&value[..i - 1]) =>
        {
            let rest = &value[i + 2..];
            &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())]
        }
        _ => return None,
    };
    if netloc.is_empty() {
        return None;
    }
    let host_port = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    Some(host.to_lowercase())
}

fn valid_scheme(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// `response_policy.retry_after_seconds`: delay-seconds or an HTTP date.
pub fn retry_after_seconds(value: &str, now_unix: f64) -> Option<f64> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse::<f64>().ok();
    }
    let date = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    Some((date.timestamp() as f64 - now_unix).max(0.0))
}

#[derive(Debug)]
struct State {
    per_endpoint: HashMap<String, u64>,
    total: u64,
    five_xx_streak: u64,
    socket_connections: u64,
    next_request_at: Instant,
    cooldown_until: Instant,
    rate_limit_streak: i32,
}

/// `scope.ScopeGuard`: one per run.
#[derive(Debug)]
pub struct ScopeGuard {
    /// The bounds this guard enforces.
    pub cfg: ScopeConfig,
    allow: Vec<Regex>,
    block: Vec<Regex>,
    destructive: Vec<Regex>,
    hosts: BTreeSet<String>,
    state: Mutex<State>,
}

impl ScopeGuard {
    /// Compiles the bounds. `load` has already refused a pattern that does not compile.
    pub fn new(cfg: ScopeConfig) -> Self {
        let compile = |p: &String, ci: bool| {
            RegexBuilder::new(p)
                .case_insensitive(ci)
                .build()
                .unwrap_or_else(|_| Regex::new(r"[^\s\S]").expect("never matches"))
        };
        let mut hosts = BTreeSet::new();
        let target = cfg.target.trim().to_string();
        let mut target_host = host_of(&target);
        if target_host.is_none() && !target.is_empty() {
            target_host = host_of(&format!("//{target}"));
        }
        if let Some(h) = target_host.filter(|h| !h.is_empty()) {
            hosts.insert(h);
        }
        for extra in &cfg.host_allowlist {
            let name = extra.trim().to_lowercase();
            if !name.is_empty() {
                hosts.insert(name);
            }
        }
        let now = Instant::now();
        Self {
            allow: cfg
                .url_allowlist
                .iter()
                .map(|p| compile(p, false))
                .collect(),
            block: cfg
                .url_blocklist
                .iter()
                .map(|p| compile(p, false))
                .collect(),
            destructive: cfg
                .destructive_patterns
                .iter()
                .map(|p| compile(p, true))
                .collect(),
            hosts,
            state: Mutex::new(State {
                per_endpoint: HashMap::new(),
                total: 0,
                five_xx_streak: 0,
                socket_connections: 0,
                next_request_at: now,
                cooldown_until: now,
                rate_limit_streak: 0,
            }),
            cfg,
        }
    }

    /// `check_request`: budgets, method, destructive paths, then the URL lists. An
    /// allowed request is counted.
    pub fn check_request(&self, method: &str, path: &str) -> Result<(), String> {
        self.check_request_at(method, path, None)
    }

    /// `check_request`, with the operation a request names inside its body counted as part of
    /// its endpoint: a JSON-RPC node answers every method at one URL, and `eth_call` and
    /// `eth_sendRawTransaction` are different endpoints for the per-endpoint budget.
    pub fn check_request_at(
        &self,
        method: &str,
        path: &str,
        operation: Option<&str>,
    ) -> Result<(), String> {
        let method = method.to_uppercase();
        let norm = budget_path(path);
        let policy_path = policy_path(path);
        let candidates = [path, policy_path.as_str()];
        let mut st = self.state.lock().expect("scope guard");
        if st.total as f64 >= self.cfg.max_requests_total {
            return Err(format!(
                "max_requests_total={} exhausted",
                pynum(self.cfg.max_requests_total)
            ));
        }
        let key = match operation {
            Some(op) => format!("{method} {norm} {op}"),
            None => format!("{method} {norm}"),
        };
        let current = st.per_endpoint.get(&key).copied().unwrap_or(0);
        if current as f64 >= self.cfg.max_requests_per_endpoint {
            return Err(format!(
                "per-endpoint budget exhausted ({current}/{} for {key})",
                pynum(self.cfg.max_requests_per_endpoint)
            ));
        }
        if !self
            .cfg
            .method_allowlist
            .iter()
            .any(|m| m.to_uppercase() == method)
        {
            if self.cfg.method_allowlist_explicit {
                return Err(format!("method {method} is outside method_allowlist"));
            }
            if DEFAULT_MUTATING_METHODS.contains(&method.as_str()) && !self.cfg.destructive_ok {
                return Err(format!(
                    "method {method} blocked by default; pass --destructive-ok or add to method_allowlist"
                ));
            }
        }
        for (rx, pattern) in self.destructive.iter().zip(&self.cfg.destructive_patterns) {
            if candidates.iter().any(|c| rx.is_match(c)) && !self.cfg.destructive_ok {
                return Err(format!("destructive path pattern matched: {pattern}"));
            }
        }
        for (rx, pattern) in self.block.iter().zip(&self.cfg.url_blocklist) {
            if candidates.iter().any(|c| rx.is_match(c)) {
                return Err(format!("url_blocklist match: {pattern}"));
            }
        }
        if !self.allow.is_empty()
            && !self
                .allow
                .iter()
                .any(|rx| candidates.iter().any(|c| rx.is_match(c)))
        {
            return Err("no url_allowlist pattern matched".into());
        }
        st.per_endpoint.insert(key, current + 1);
        st.total += 1;
        Ok(())
    }

    fn in_scope(&self) -> String {
        let names: Vec<String> = self.hosts.iter().map(|h| format!("'{h}'")).collect();
        format!("[{}]", names.join(", "))
    }

    /// `check_url`: the host is one this run is authorised against, then `check_request`.
    pub fn check_url(&self, method: &str, url: &str) -> Result<(), String> {
        self.check_url_at(method, url, None)
    }

    /// `check_url`, with the operation the request names counted as part of its endpoint
    /// (see [`Self::check_request_at`]).
    pub fn check_url_at(
        &self,
        method: &str,
        url: &str,
        operation: Option<&str>,
    ) -> Result<(), String> {
        let trimmed = url.trim();
        if let Some((scheme, rest)) = trimmed.split_once(':').filter(|(s, _)| valid_scheme(s)) {
            let lower = scheme.to_lowercase();
            if lower != "http" && lower != "https" {
                return Err(format!("unsupported HTTP URL scheme: {scheme}"));
            }
            let netloc = rest
                .strip_prefix("//")
                .map(|r| &r[..r.find(['/', '?', '#']).unwrap_or(r.len())]);
            let Some(netloc) = netloc.filter(|n| !n.is_empty()) else {
                return Err("absolute HTTP URL requires a hostname".into());
            };
            let host_port = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
            let port = match host_port.rfind(']') {
                Some(i) => host_port[i + 1..].strip_prefix(':'),
                None => host_port.split_once(':').map(|(_, p)| p),
            };
            if let Some(port) = port.filter(|p| !p.is_empty()) {
                match port.parse::<u32>() {
                    Ok(0) => return Err("HTTP URL port is out of range".into()),
                    Ok(n) if n < 65536 => {}
                    Ok(_) => return Err("invalid HTTP URL: Port out of range 0-65535".into()),
                    Err(_) => {
                        return Err(format!(
                            "invalid HTTP URL: Port could not be cast to integer value as {port:?}"
                        ))
                    }
                }
            }
        }
        if let Some(host) = host_of(url) {
            if self.hosts.is_empty() {
                return Err(format!(
                    "no in-scope host is configured for this run, so '{url}' cannot be shown to be in scope. Set a --target with a hostname, or list the host under host_allowlist in scope.yaml."
                ));
            }
            if host.is_empty() || !self.hosts.contains(&host) {
                return Err(format!(
                    "host '{host}' is out of scope: this run is authorised against {}. Requests that leave the browser are not bound by the same-origin policy, so cxg contains them itself. Add the host to host_allowlist in scope.yaml if it is in fact in scope for this engagement.",
                    self.in_scope()
                ));
            }
        }
        self.check_request_at(method, url, operation)
    }

    /// `check_socket`: an in-scope host and the connection budget.
    pub fn check_socket(&self, host: &str, port: u16) -> Result<(), String> {
        let name = host.trim().to_lowercase();
        if self.hosts.is_empty() {
            return Err(format!(
                "no in-scope host is configured for this run, so a socket to '{name}' cannot be shown to be in scope."
            ));
        }
        if !self.hosts.contains(&name) {
            return Err(format!(
                "host '{name}' is out of scope for a raw socket: this run is authorised against {}.",
                self.in_scope()
            ));
        }
        if port == 0 {
            return Err(format!("port {port} is out of range"));
        }
        let mut st = self.state.lock().expect("scope guard");
        if st.socket_connections as f64 >= self.cfg.max_socket_connections {
            return Err(format!(
                "max_socket_connections={} exhausted",
                pynum(self.cfg.max_socket_connections)
            ));
        }
        st.socket_connections += 1;
        Ok(())
    }

    /// `wait_for_request`: requests are spaced by `request_interval_seconds` and held
    /// through any cooldown a 429 or a `Retry-After` asked for.
    pub async fn wait_for_request(&self) {
        loop {
            let delay = {
                let mut st = self.state.lock().expect("scope guard");
                let now = Instant::now();
                let until = st.next_request_at.max(st.cooldown_until);
                if until <= now {
                    st.next_request_at =
                        now + Duration::from_secs_f64(self.cfg.request_interval_seconds.max(0.0));
                    return;
                }
                until - now
            };
            tokio::time::sleep(delay.min(Duration::from_secs(60))).await;
        }
    }

    /// `observe_http_response`'s cooldown half: a 429 backs off exponentially, a
    /// `Retry-After` is never shortened, and a success resets the streak.
    pub fn observe(&self, status: u16, retry_after: Option<&str>) {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        let mut retry = retry_after.and_then(|v| retry_after_seconds(v, now_unix));
        let mut st = self.state.lock().expect("scope guard");
        if status == 429 {
            st.rate_limit_streak = (st.rate_limit_streak + 1).min(7);
            let backoff = 60f64.min(2f64.powi(st.rate_limit_streak - 1));
            retry = Some(backoff.max(retry.unwrap_or(0.0)));
        } else if (200..400).contains(&status) {
            st.rate_limit_streak = 0;
        }
        if let Some(r) = retry {
            let until = Instant::now() + Duration::from_secs_f64(r.clamp(0.0, 86_400.0));
            st.cooldown_until = st.cooldown_until.max(until);
        }
    }

    /// `record_response`: the reason to halt the run once the 5xx streak reaches its threshold.
    pub fn record_response(&self, status: u16) -> Result<(), String> {
        let mut st = self.state.lock().expect("scope guard");
        if (500..600).contains(&status) {
            st.five_xx_streak += 1;
        } else {
            st.five_xx_streak = 0;
        }
        if st.five_xx_streak as f64 >= self.cfg.five_xx_streak_threshold {
            return Err(format!(
                "5xx streak threshold reached ({} consecutive 5xx responses). Likely WAF block, lockout, or server overload. Halting scan.",
                st.five_xx_streak
            ));
        }
        Ok(())
    }

    /// `stats`: the counts the audit footer records.
    pub fn stats(&self) -> serde_json::Value {
        let st = self.state.lock().expect("scope guard");
        let mut per: Vec<(&String, &u64)> = st.per_endpoint.iter().collect();
        per.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let top: serde_json::Map<String, serde_json::Value> = per
            .into_iter()
            .take(20)
            .map(|(k, v)| (k.clone(), serde_json::json!(v)))
            .collect();
        serde_json::json!({
            "total_requests": st.total,
            "distinct_endpoints": st.per_endpoint.len(),
            "five_xx_streak": st.five_xx_streak,
            "socket_connections": st.socket_connections,
            "per_endpoint": top,
        })
    }
}

fn policy_path(path: &str) -> String {
    let rest = match path.find("//") {
        Some(i) if path[..i].is_empty() || path[..i].ends_with(':') => {
            let after = &path[i + 2..];
            &after[after.find(['/', '?', '#']).unwrap_or(after.len())..]
        }
        _ => path,
    };
    let rest = rest.split('#').next().unwrap_or("");
    let (p, q) = rest.split_once('?').unwrap_or((rest, ""));
    let mut out = if p.is_empty() {
        "/".to_string()
    } else {
        p.to_string()
    };
    if !q.is_empty() {
        out.push('?');
        out.push_str(q);
    }
    out
}

// Python formats a whole float as `1500.0` and an int as `1500`; a scope file's ints arrive
// here as floats, so print a whole number without the fraction, as the int it was written as.
fn pynum(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}
