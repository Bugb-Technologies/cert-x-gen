//! Native kit runtime (D15): an existing Bravos JS kit runs in Node with no browser,
//! and cxg makes every request the kit asks for.
//!
//! The default engine for JS kits; `select` sends a run it cannot do as the Python engine
//! would to the Python engine instead (D16). It writes the same `report.json` and
//! `audit.jsonl` the Python engine writes, so `scan_probes` and Bravos read a native
//! run exactly as they read a Python one. The verdict checks are ports of
//! `pentest/mutator.py` and `pentest/js_engine.py`; a check not yet ported leaves its
//! findings ambiguous, never confirmed or refuted.
//!
//! @comment -- "Every request a kit makes through cxg is an RPC to this process, sent through the scope route when one is running and held to the target origin when none is. The kit runs in a node:vm context with no require, import, process, fetch or XMLHttpRequest, which catches a kit that reaches for the network by mistake. It is not a boundary against a hostile kit, so kits are reviewed before they run, as every template is."

pub mod android;
pub mod app;
pub mod chain;
pub mod class_oracle;
pub mod dns;
pub mod endpoint;
pub mod exchange;
pub mod excluded_records;
pub mod grpc;
pub mod identity;
pub mod kit;
pub mod kit_assertions;
pub mod marker;
pub mod missing_authn;
pub mod oast;
pub mod oracle_bind;
pub mod policy;
pub mod preflight;
pub mod program;
pub mod pyfmt;
pub mod race;
pub mod scope_guard;
pub mod select;
pub mod socket;
pub mod sqli_oracle;
pub mod sse;
pub mod ssh;
pub mod triage;
pub mod ws;

use crate::auth::AuthStore;
use crate::error::{Error, Result};
use kit::{Kit, ANONYMOUS_IDENTITY, NATIVE_CAPABILITIES};
use policy::{budget_path, ResponseClassifier};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const RUNNER: &str = include_str!("runner.mjs");

/// The switch that forces an engine: `native` or `python` (see `select`).
pub const SWITCH: &str = "CXG_KIT_RUNTIME";

const PRIVESC_LIKE_CLASSES: &[&str] = &[
    "idor",
    "privilege_escalation",
    "rate_limit_bypass",
    "users_api",
    "records_api",
    "transactions_api",
    "sensitive_data_exposure",
    "security_events_api",
    "service_health_api",
    "stats_api",
    "metrics_info_disclosure",
    "csrf",
    "session_replay",
];

const TITLE_MAX: usize = 240;
const BODY_CAP: usize = 8 * 1024 * 1024;
/// `JsEngine._BODY_OBS_MAX_CHARS`: characters kept from one body for overlap matching.
const BODY_OBS_MAX_CHARS: usize = 1_000_000;
/// `JsEngine.RACE_MAX_BATCH`: requests one `cxg.race` batch may fire at once.
const RACE_MAX_BATCH: usize = 64;
/// `JsEngine.RACE_RUN_TIMEOUT_S`: how long one batch may take, connect to last byte.
const RACE_RUN_TIMEOUT: Duration = Duration::from_secs(15);

/// One native run against one target.
#[derive(Debug, Clone)]
pub struct NativeRun {
    /// The HTTP(S) target.
    pub target: String,
    /// Staged kit files.
    pub kits: Vec<PathBuf>,
    /// Saved profile names (`--auth`).
    pub auth: Vec<String>,
    /// Profile store (`--auth-dir`).
    pub auth_dir: Option<PathBuf>,
    /// Where `report.json` and `audit.jsonl` go.
    pub session: PathBuf,
    /// The scope route, or the operator's proxy.
    pub proxy: Option<String>,
    /// Per-kit ceiling.
    pub template_timeout: Duration,
    /// The OAST canary the operator asked for (`--oast`, `--oast-listener`, ...), or the
    /// listener cxg chose on its own (`oast::automatic`).
    pub oast: Option<oast::OastConfig>,
    /// Where the run's canary came from, for the report's `oast_canary`: `{origin, detail}`,
    /// with origin `operator`, `automatic` or `none`; `None` when no kit planted one and the
    /// operator named none.
    pub oast_canary: Option<Value>,
    /// `--destructive-ok`: a kit naming a destructive route is not refused for it.
    pub destructive_ok: bool,
    /// `--scope-file`: the operator's bounds; `None` runs on the documented defaults.
    pub scope_file: Option<PathBuf>,
    /// `--attestation`: the operator's written authorization, recorded in the audit log.
    pub attestation: Option<String>,
    /// `--codebase`: where `whitebox/findings.sarif`, the threat model a kit's exposure
    /// identity is checked against, is read from.
    pub codebase: PathBuf,
    /// The program a `cli://` run targets; `None` for an HTTP(S) target. With a program,
    /// `target` is its `cli://` spelling and the HTTP primitives are refused.
    pub program: Option<program::Program>,
    /// `--grpc-descriptor-set`: the operator's protoc output, for typed `cxg.grpc` messages.
    pub grpc_descriptor_set: Option<PathBuf>,
    /// Whether `cxg.grpc` may ask a service to describe itself (`--no-grpc-reflection` off).
    pub grpc_reflection: bool,
}

struct Member {
    name: String,
    label: Option<String>,
    tier: Option<i64>,
    persona: Option<String>,
    cohort: Option<String>,
    anonymous: bool,
    store: Option<crate::auth::Profile>,
    dead: Option<String>,
}

impl Member {
    fn descriptor(&self, index: usize) -> Value {
        json!({"name": self.name, "label": self.label, "index": index, "tier": self.tier,
            "tierSource": self.tier.map(|_| "operator"), "persona": self.persona, "cohort": self.cohort})
    }

    fn headers(&self, url: &str) -> BTreeMap<String, String> {
        let Some(profile) = &self.store else {
            return BTreeMap::new();
        };
        let parsed = url::Url::parse(url).ok();
        let identity = profile.identity(parsed.as_ref());
        identity
            .get("headers")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// The bearer token in an identity's `Authorization` header, which is what `__CXG_TOKEN__`
/// stands for on a channel that carries no HTTP headers.
fn bearer_of(headers: &BTreeMap<String, String>) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, v)| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

struct Audit(std::fs::File);

impl Audit {
    #[allow(clippy::too_many_arguments)]
    fn request(
        &mut self,
        identity: &str,
        template: &str,
        method: &str,
        url: &str,
        status: u16,
        ms: f64,
        blocked: &str,
        failure: &str,
        actor: &str,
        purpose: &str,
    ) {
        let mut row = json!({"_event": if blocked.is_empty() { "request" } else { "blocked" },
            "ts": now(), "identity": identity, "template_id": template,
            "method": method.to_uppercase(), "url": url, "status": status,
            "duration_ms": (ms * 10.0).round() / 10.0,
            "blocked_reason": if blocked.is_empty() { Value::Null } else { json!(blocked) },
            "actor": actor, "purpose": purpose});
        if !failure.is_empty() {
            row["failure_reason"] = json!(failure);
        }
        self.write(row);
    }

    fn write(&mut self, row: Value) {
        let _ = writeln!(self.0, "{row}");
    }
}

/// A bound from the scope file as the Python audit header writes it: whole numbers as ints.
fn pyfmt_number(n: f64) -> Value {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        json!(n as i64)
    } else {
        json!(n)
    }
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// `bridge.resolve_http_url`: a relative path keeps the target's prefix, and dot
/// segments (percent-encoded ones included) are resolved before scope is checked.
pub fn resolve_http_url(target: &str, value: &str) -> String {
    let value = value.trim().replace('\\', "/");
    let absolute = value.starts_with("//") || url::Url::parse(&value).is_ok();
    let resolved = if absolute {
        match url::Url::parse(target).and_then(|t| t.join(&value)) {
            Ok(u) => u.to_string(),
            Err(_) => return value,
        }
    } else {
        format!(
            "{}{}",
            target.trim_end_matches('/'),
            if value.starts_with('/') {
                value.clone()
            } else {
                format!("/{value}")
            }
        )
    };
    let Ok(mut url) = url::Url::parse(&resolved) else {
        return resolved;
    };
    url.set_fragment(None);
    url.to_string()
}

/// `scheme://host:port`, the port always written: the origin a delivery went to, as
/// `js_engine._origin_label` writes it.
fn origin_label(url: &str) -> Option<String> {
    origin(url).map(|(scheme, host, port)| format!("{scheme}://{host}:{port}"))
}

/// Marks each OAST poll of one dispatch with whether this target was shown to reach the
/// listener: an origin a planted URL was delivered to, whose callback some poll of this run
/// has read, this dispatch's included. `js_engine._mark_oast_reach` is the twin.
// @comment -- "A control call proves the listener is live, not that the target can reach it; a flawed target that cannot reach the listener is silent too. So a silent poll refutes only where this run has seen a callback from the same target, and `reached` is the engine's record of that."
fn mark_oast_reach(polls: &mut [Value], reached: &mut BTreeSet<String>) {
    let is_poll = |o: &Value| {
        !matches!(
            o.get("kind").and_then(Value::as_str),
            Some("redirect" | "reply")
        )
    };
    let origins = |o: &Value| -> Vec<String> {
        o.get("delivered")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|d| d.get("origin").and_then(Value::as_str).map(String::from))
            .collect()
    };
    for o in polls.iter().filter(|o| is_poll(o)) {
        if o.get("interactions")
            .and_then(Value::as_array)
            .is_some_and(|i| !i.is_empty())
        {
            reached.extend(origins(o));
        }
    }
    for o in polls.iter_mut().filter(|o| is_poll(o)) {
        let hit = origins(o).iter().any(|x| reached.contains(x));
        o["reached"] = json!(hit);
    }
}

fn origin(url: &str) -> Option<(String, String, u16)> {
    let u = url::Url::parse(url).ok()?;
    Some((
        u.scheme().to_lowercase(),
        u.host_str()?.to_lowercase(),
        u.port_or_known_default()?,
    ))
}

/// The readback's `field`, read from its JSON body as `JsEngine._extract_field` does
/// (`None` when the body is not JSON or no field was named).
fn readback_field(response: &Value, field: &str) -> Value {
    if field.is_empty() {
        return Value::Null;
    }
    let body: Value = response["body_text"]
        .as_str()
        .and_then(|t| serde_json::from_str(t).ok())
        .unwrap_or(Value::Null);
    class_oracle::extract_field(&body, field)
}

/// `JsEngine._request_observation`'s request key.
fn request_key(
    transport: &str,
    method: &str,
    url: &str,
    body: &Value,
    headers: &Map<String, Value>,
) -> String {
    let body = match body {
        Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| body.clone()),
        other => other.clone(),
    };
    let comparable: Map<String, Value> = headers
        .iter()
        .map(|(k, v)| (k.to_lowercase(), v.clone()))
        .filter(|(k, _)| k != "authorization" && k != "cookie")
        .collect();
    let material = py_json(&json!([
        transport,
        method.to_uppercase(),
        url,
        body,
        comparable,
        Value::Null
    ]));
    hex::encode(Sha256::digest(material.as_bytes()))
}

/// The call a request makes, whoever makes it: `request_key` without the parts a JSON-RPC
/// client numbers per call (`id`) or a server hands out per session (`Mcp-Session-Id`).
/// Two identities that ask a tool for the same thing share it.
fn call_key(
    transport: &str,
    method: &str,
    url: &str,
    body: &Value,
    headers: &Map<String, Value>,
) -> String {
    let mut body = match body {
        Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| body.clone()),
        other => other.clone(),
    };
    if let Some(o) = body.as_object_mut().filter(|o| o.contains_key("jsonrpc")) {
        o.remove("id");
    }
    let headers: Map<String, Value> = headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("mcp-session-id"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    request_key(transport, method, url, &body, &headers)
}

/// The request text a kit sent, as the assertion check reads it.
fn sent_text(url: &str, body: &Value) -> String {
    match body {
        Value::Null => url.to_string(),
        Value::String(s) => format!("{url}\n{s}"),
        other => format!("{url}\n{other}"),
    }
}

/// `json.dumps(value, sort_keys=True)`: `", "` and `": "` separators, ASCII-escaped.
pub(crate) fn py_json(value: &Value) -> String {
    let mut out = String::new();
    write_py(value, &mut out);
    out
}

fn write_py(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_py(&Value::String((*k).clone()), out);
                out.push_str(": ");
                write_py(&map[*k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_py(v, out);
            }
            out.push(']');
        }
        Value::String(s) => {
            out.push('"');
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    '\u{8}' => out.push_str("\\b"),
                    '\u{c}' => out.push_str("\\f"),
                    c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                        let mut buf = [0u16; 2];
                        for unit in c.encode_utf16(&mut buf) {
                            out.push_str(&format!("\\u{unit:04x}"));
                        }
                    }
                    c => out.push(c),
                }
            }
            out.push('"');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn discard_template_stamps(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|k, _| {
                !(k.starts_with("_cxg_") || k == "oracle_routed_from" || k == "original_claim")
            });
            for v in map.values_mut() {
                discard_template_stamps(v);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(discard_template_stamps),
        _ => {}
    }
}

/// Nanoseconds since the Unix epoch, now.
fn unix_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// `reply` with every sealed value replaced by `__CXG_SEALED__`: a number equal to one
/// becomes the placeholder string, and inside any string the value is replaced as it reads
/// raw and as it reads JSON-escaped (a response body carried as text), the escaped form
/// first. The reply stays valid JSON whatever was sealed.
fn mask_sealed_values(reply: &mut Value, sealed: &[SealedValue]) {
    if sealed.is_empty() {
        return;
    }
    match reply {
        Value::String(text) => {
            for s in sealed.iter().filter(|s| !s.value.is_empty()) {
                let encoded = serde_json::to_string(&s.value).unwrap_or_default();
                let escaped = &encoded[1..encoded.len() - 1];
                if text.contains(escaped) || text.contains(&s.value) {
                    *text = text
                        .replace(escaped, SEALED_PLACEHOLDER)
                        .replace(&s.value, SEALED_PLACEHOLDER);
                }
            }
        }
        Value::Number(n) => {
            let shown = n.to_string();
            if sealed.iter().any(|s| s.value == shown) {
                *reply = Value::String(SEALED_PLACEHOLDER.into());
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|i| mask_sealed_values(i, sealed)),
        Value::Object(map) => map.values_mut().for_each(|i| mask_sealed_values(i, sealed)),
        _ => {}
    }
}

/// Each `(key, value)` in `v` whose key is in `keys` and whose value is a string or number.
fn collect_keyed_strings(v: &Value, keys: &[String], out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(map) => {
            for (k, item) in map {
                if keys.iter().any(|want| want == k) {
                    match item {
                        Value::String(s) => out.push((k.clone(), s.clone())),
                        Value::Number(n) => out.push((k.clone(), n.to_string())),
                        _ => {}
                    }
                }
                collect_keyed_strings(item, keys, out);
            }
        }
        Value::Array(items) => items
            .iter()
            .for_each(|i| collect_keyed_strings(i, keys, out)),
        _ => {}
    }
}

/// `JsEngine._stamp_reserved`.
fn stamp_reserved(f: &mut Map<String, Value>, key: &str, value: Value) {
    if let Some(Value::Object(ev)) = f.get_mut("evidence") {
        ev.remove(key);
    }
    if !triage::truthy(&value) {
        return;
    }
    let ev_raw = f.get("evidence").cloned().unwrap_or(Value::Null);
    let mut ev = if !triage::truthy(&ev_raw) {
        if f.get("confirmed") == Some(&Value::Bool(true)) {
            return;
        }
        Map::new()
    } else if let Value::Object(o) = ev_raw {
        o
    } else {
        let mut m = Map::new();
        m.insert("_raw_evidence".into(), json!(py_str(&ev_raw)));
        m
    };
    ev.insert(key.into(), value);
    f.insert("evidence".into(), Value::Object(ev));
}

fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// One `cxg.raw` / `cxg.rawAs` call, as the runner sent it.
struct RawRequest<'a> {
    template: &'a str,
    idx: usize,
    method: &'a str,
    path: &'a str,
    body: Value,
    headers: Map<String, Value>,
    max_redirects: i64,
    multipart: Value,
    /// The operation the body names, counted as part of the endpoint for the per-endpoint
    /// budget (a JSON-RPC method); `None` for an ordinary request.
    operation: Option<String>,
}

/// What the app answered to one request an engine check sent: the facts the injection
/// refutation reads (docs/verdict-record.md, "Refuting an injection test"). A request that
/// got no answer has status 0.
fn answer_of(result: &Value, arm: &str, identity: &str) -> Value {
    json!({"arm": arm, "status": result.get("status").and_then(Value::as_u64).unwrap_or(0),
        "redirected": result.get("redirected").cloned().unwrap_or(Value::Bool(true)),
        "response_class": result.get("response_class").cloned().unwrap_or(json!("")),
        "rate_limited": result.get("rate_limited").cloned().unwrap_or(Value::Bool(true)),
        "identity": identity})
}

/// The same answer, named for the arm that sent it.
fn with_arm(mut answer: Value, arm: &str) -> Value {
    answer["arm"] = json!(arm);
    answer
}

/// `js_engine._normalise_multipart` plus the framing Playwright does: a string is a form
/// field, `{name, mimeType, buffer}` is a file whose buffer is base64.
fn multipart_body(multipart: &Value) -> std::result::Result<(String, Vec<u8>), String> {
    use base64::Engine as _;
    let Value::Object(fields) = multipart else {
        return Err(format!(
            "invalid multipart: expected an object of field -> value, got {}",
            py_type(multipart)
        ));
    };
    let boundary = format!("----cxg{}", uuid::Uuid::new_v4().simple());
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut out: Vec<u8> = Vec::new();
    for (name, value) in fields {
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        match value {
            Value::String(text) => {
                out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{}\"\r\n\r\n",
                        quote(name)
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(text.as_bytes());
            }
            Value::Object(file) => {
                let missing: Vec<&str> = ["name", "mimeType", "buffer"]
                    .into_iter()
                    .filter(|k| !file.contains_key(*k))
                    .collect();
                if !missing.is_empty() {
                    return Err(format!(
                        "invalid multipart field '{name}': a file part needs name, mimeType and buffer (missing: {})",
                        missing.join(", ")
                    ));
                }
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(py_str(&file["buffer"]))
                    .map_err(|e| {
                        format!(
                            "invalid multipart field '{name}': buffer must be a base64 string (JS cannot pass raw bytes across the binding, so use btoa(...)); could not decode: {e}"
                        )
                    })?;
                out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{}\"; filename=\"{}\"\r\nContent-Type: {}\r\n\r\n",
                        quote(name),
                        quote(&py_str(&file["name"])),
                        py_str(&file["mimeType"])
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(&bytes);
            }
            other => {
                return Err(format!(
                    "invalid multipart field '{name}': expected a string or {{name, mimeType, buffer}}, got {}",
                    py_type(other)
                ))
            }
        }
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok((format!("multipart/form-data; boundary={boundary}"), out))
}

/// Python's `type(v).__name__` for a JSON value, for the messages that name one.
fn py_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

struct Engine<'a> {
    run: &'a NativeRun,
    roster: Vec<Member>,
    client: reqwest::Client,
    /// Follows no redirect: the missing-authentication replay judges a login redirect itself.
    oracle_client: reqwest::Client,
    audit: Audit,
    classifier: ResponseClassifier,
    observations: Vec<Value>,
    /// The next id handed to a kit for one of its own requests (`request_id`), so a
    /// kit-declared assertion can name the exact request it is about.
    next_request_id: u64,
    /// Request and response text by request id, read only to check a kit's assertions.
    request_bodies: HashMap<u64, kit_assertions::Exchange>,
    actors: Vec<String>,
    /// `JsEngine._body_observations`, for every channel: each part a routed identity received.
    received: Vec<exchange::Received>,
    /// Exchanges held per channel other than HTTP (HTTP's is `total_requests`).
    exchanges: BTreeMap<&'static str, u64>,
    failures: Vec<Value>,
    liveness: HashMap<String, Value>,
    total_requests: u64,
    /// `JsEngine._sqli_observations`: every SQL-injection oracle record, with its request.
    sqli_observations: Vec<Value>,
    /// `JsEngine._class_oracle_observations`: every `cxg.oracle` record as
    /// `{reserved_key, record, request}`.
    class_oracle_observations: Vec<Value>,
    /// `JsEngine._race_observations`: `{method, path, status, batch}` per fired race request.
    race_observations: Vec<Value>,
    /// `JsEngine._race_readbacks`: the engine's readback after each race batch.
    race_readbacks: Vec<Value>,
    race_batch_seq: u64,
    /// The run's canary (`JsEngine.oast_session`), if the operator asked for one.
    oast: Option<oast::Session>,
    /// `JsEngine.oast_host`: what `cxg.oast.url()` plants under.
    oast_host: String,
    /// `JsEngine._oast_observations`: every poll and staged redirect.
    oast_observations: Vec<Value>,
    /// The origins this run has seen a planted URL delivered to and called back from.
    oast_reached: BTreeSet<String>,
    /// `JsEngine.scope`: the operator's bounds, consulted before every request.
    scope: scope_guard::ScopeGuard,
    /// Set when the guard halts the run; every later request is refused.
    hard_kill: Option<String>,
    /// The home cxg made for the kit now running against a program target.
    program_home: Option<PathBuf>,
    /// The desktop app instances the running kit has, one per identity it evaluated as.
    apps: HashMap<usize, app::Instance>,
    /// An Android app target's data as it was before the running kit, put back when it ends.
    android_lease: Option<android::Lease>,
    /// The probe app cxg installed (or found, matching its pin) for `cxg.app.probe`, removed
    /// when the run ends if cxg installed it.
    android_probe: Option<android::Probe>,
    /// What `cxg.app.storage` found of each template's markers in an Android app's private
    /// data, each record carrying its `template_id`.
    stored_markers: Vec<Value>,
    /// The template of each `cxg.app.storage` read that completed, in order.
    storage_reads: Vec<String>,
    /// Where `cxg.ssh` keeps the run's known_hosts and each call's key, owner-only.
    ssh_work: Option<tempfile::TempDir>,
    /// JSON-RPC request ids for `cxg.chain`, so each call in the run has its own.
    chain_rpc_id: u64,
    /// Every `cxg.cli.run` cxg performed: what it ran and how the process ended.
    process_observations: Vec<Value>,
    /// Every `cxg.file.read`: the file's path, mode and digest as cxg read it.
    file_observations: Vec<Value>,
    /// `(label, secret)` for each secret cxg minted into a staged canary reply. Never shown
    /// to a kit, a report or the audit log.
    minted_secrets: Vec<(String, String)>,
    /// Values cxg sealed out of a response (`seal` on `cxg.fetch`): kept here, shown to the
    /// kit only as `__CXG_SEALED__`.
    sealed: Vec<SealedValue>,
    /// Markers cxg minted for kits (`cxg.marker.mint`), and where each came back.
    markers: Vec<marker::Marker>,
    /// `cxg.socket` UDP hosts, resolved once on first use and held for the run, as the scope
    /// route holds a declared name to the addresses it had when the run started.
    udp_pins: BTreeMap<String, Vec<std::net::SocketAddr>>,
    /// `--grpc-descriptor-set`: the operator's protoc output, or why it could not be read.
    grpc_set: Option<std::result::Result<prost_reflect::DescriptorPool, String>>,
    /// Types the services described about themselves over reflection.
    grpc_reflected: prost_reflect::DescriptorPool,
    /// What reflection answered per `(host, port, service)`, so a service with no
    /// reflection is asked once, not on every call.
    grpc_reflect_notes: HashMap<(String, u16, String), String>,
}

/// A value cxg took out of a response before the kit saw it.
#[derive(Debug, Clone)]
struct SealedValue {
    label: String,
    value: String,
    template: String,
    /// The value was already in something an identity received before cxg sealed it.
    seen_before: bool,
    claims: u64,
    matched: bool,
}

/// What a kit sees in place of a sealed value.
pub const SEALED_PLACEHOLDER: &str = "__CXG_SEALED__";

/// A value shorter than this is not sealed: masking it would rewrite unrelated text.
const SEAL_MIN_CHARS: usize = 8;

impl Engine<'_> {
    fn index_of(&self, name: &str) -> Option<usize> {
        self.roster.iter().position(|m| m.name == name)
    }

    fn actor_entry(&self, name: &str) -> Option<Value> {
        let index = self.index_of(name)?;
        let m = &self.roster[index];
        Some(
            json!({"profile": m.name, "label": m.label.clone().unwrap_or_default(), "tier": m.tier, "index": index}),
        )
    }

    /// `ScopeGuard.check_url`, refused outright once the run is halting.
    fn scope_check(&self, method: &str, url: &str) -> std::result::Result<(), String> {
        self.scope_check_at(method, url, None)
    }

    fn scope_check_at(
        &self,
        method: &str,
        url: &str,
        operation: Option<&str>,
    ) -> std::result::Result<(), String> {
        if let Some(reason) = &self.hard_kill {
            return Err(format!("the run was halted: {reason}"));
        }
        self.scope.check_url_at(method, url, operation)
    }

    /// `JsEngine._observe_http_response`'s scope half: the 5xx breaker, then the cooldown.
    fn settle(&mut self, status: u16, headers: &BTreeMap<String, String>) {
        if let Err(reason) = self.scope.record_response(status) {
            if self.hard_kill.is_none() {
                println!("  ⛔ HARD KILL: {reason}");
                self.hard_kill = Some(reason);
            }
            return;
        }
        self.scope
            .observe(status, headers.get("retry-after").map(String::as_str));
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch(
        &mut self,
        template: &str,
        idx: usize,
        transport: &str,
        method: &str,
        path: &str,
        body: Value,
        headers: Map<String, Value>,
    ) -> Value {
        let url = resolve_http_url(&self.run.target, path);
        let profile = self.roster[idx].name.clone();
        let blocked = |reason: &str| {
            json!({"status": 0, "headers": {}, "body_text": "", "body_json": null,
                "blocked": true, "blocked_reason": reason})
        };
        if self.run.proxy.is_none() && origin(&url) != origin(&self.run.target) {
            let reason = "scope: the URL is outside the target origin";
            self.audit.request(
                &profile, template, method, &url, 0, 0.0, reason, "", "template", "probe",
            );
            return blocked(reason);
        }
        if let Err(reason) = self.scope_check(method, &url) {
            self.audit.request(
                &profile, template, method, &url, 0, 0.0, &reason, "", "template", "probe",
            );
            return blocked(&format!("scope: {reason}"));
        }
        self.scope.wait_for_request().await;
        self.actors.push(profile.clone());
        let mut send_headers = self.roster[idx].headers(&url);
        for (k, v) in &headers {
            send_headers.retain(|existing, _| !existing.eq_ignore_ascii_case(k));
            let v = py_str(v);
            if !v.is_empty() {
                send_headers.insert(k.clone(), v);
            }
        }
        let body_text = match &body {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            other => {
                if !send_headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("content-type"))
                {
                    send_headers.insert("Content-Type".into(), "application/json".into());
                }
                Some(other.to_string())
            }
        };
        let Ok(verb) = reqwest::Method::from_bytes(method.as_bytes()) else {
            return blocked("invalid HTTP method");
        };
        let mut request = self.client.request(verb, &url);
        for (k, v) in &send_headers {
            request = request.header(k.as_str(), v.as_str());
        }
        if let Some(text) = body_text {
            request = request.body(text);
        }
        let started = Instant::now();
        let sent_unix_ns = unix_ns();
        self.total_requests += 1;
        let response = match request.send().await {
            Ok(r) => r,
            Err(e) => {
                let ms = started.elapsed().as_secs_f64() * 1000.0;
                let reason = format!("request failed: {e}");
                self.audit.request(
                    &profile, template, method, &url, 0, ms, "", &reason, "template", "probe",
                );
                self.failures.push(
                    json!({"template": template, "method": method, "url": url, "reason": reason}),
                );
                return json!({"status": 0, "headers": {}, "body_text": "", "body_json": null,
                    "error": reason});
            }
        };
        let received_unix_ns = unix_ns();
        let status = response.status().as_u16();
        let final_url = response.url().to_string();
        let mut response_headers = BTreeMap::new();
        for (k, v) in response.headers() {
            response_headers.insert(
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            );
        }
        let refused = response_headers
            .get("x-cxg-scope")
            .is_some_and(|v| v.eq_ignore_ascii_case("refused"));
        let bytes = response.bytes().await.unwrap_or_default();
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        if refused {
            let reason = format!(
                "scope: {}",
                String::from_utf8_lossy(&bytes[..bytes.len().min(300)]).trim()
            );
            self.audit.request(
                &profile, template, method, &url, 0, ms, &reason, "", "template", "probe",
            );
            return blocked(&reason);
        }
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(BODY_CAP)]).into_owned();
        self.audit.request(
            &profile, template, method, &url, status, ms, "", "", "template", "probe",
        );
        self.settle(status, &response_headers);
        let class = self
            .classifier
            .classify(status, &response_headers, &text, &url);
        let path_only = url.split('?').next().unwrap_or_default().to_string();
        let request_id = self.next_request_id;
        self.next_request_id += 1;
        self.request_bodies.insert(
            request_id,
            kit_assertions::Exchange {
                sent: sent_text(&url, &body),
                received: text.chars().take(BODY_OBS_MAX_CHARS).collect(),
            },
        );
        self.observations.push(json!({
            "request_id": request_id,
            "profile": profile, "url": url, "status": status, "transport": transport,
            "method": method.to_uppercase(),
            "request_key": request_key(transport, method, &url, &body, &headers),
            "call_key": call_key(transport, method, &url, &body, &headers),
            "redirected": final_url != url,
            "response_class": class.response_class, "response_reason": class.response_reason,
            "rate_limited": class.rate_limited, "path": path_only, "bytes": text.len(),
        }));
        if !text.is_empty() {
            let kept: String = text.chars().take(BODY_OBS_MAX_CHARS).collect();
            self.received.push(exchange::Received {
                identity: profile.clone(),
                channel: exchange::HTTP,
                text: kept,
                sha256: None,
            });
        }
        let body_json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        json!({"request_id": request_id, "status": status, "headers": response_headers, "body_text": text,
            "body_json": body_json, "url": url, "final_url": final_url,
            "response_class": class.response_class, "response_reason": class.response_reason,
            "rate_limited": class.rate_limited,
            // When cxg sent the request and when the response's headers arrived, in
            // nanoseconds since the epoch, as strings (a JS number cannot hold them exactly).
            "timing": {"sent_unix_ns": sent_unix_ns.to_string(),
                "received_unix_ns": received_unix_ns.to_string()}})
    }

    // @comment -- "A sealed value is taken out of a response before the kit sees it and every later reply to the kit masks it, so a kit that names it later found it some other way than reading it: that is what makes a predicted secret proof."
    /// `seal` on `cxg.fetch`: take the string value of each named JSON key (at any depth) out
    /// of `result` and keep it. `received_before` is how many received texts predate this
    /// response, to tell whether the value was already seen.
    fn seal(
        &mut self,
        template: &str,
        result: &mut Value,
        keys: &[String],
        received_before: usize,
    ) {
        if keys.is_empty() {
            return;
        }
        let mut found = Vec::new();
        collect_keyed_strings(&result["body_json"], keys, &mut found);
        let mut records = Vec::new();
        for (key, value) in found {
            if value.chars().count() < SEAL_MIN_CHARS
                || self.sealed.iter().any(|s| s.value == value)
            {
                continue;
            }
            let taken = self
                .sealed
                .iter()
                .filter(|s| s.label == key || s.label.starts_with(&format!("{key}#")))
                .count();
            let label = if taken == 0 {
                key.clone()
            } else {
                format!("{key}#{}", taken + 1)
            };
            let seen_before = self.received[..received_before.min(self.received.len())]
                .iter()
                .any(|r| r.text.contains(&value));
            let digest = program::sha256_hex(value.as_bytes());
            self.audit.write(
                json!({"_event": "sealed", "ts": now(), "template_id": template,
                "label": label, "sha256": digest, "length": value.chars().count()}),
            );
            records
                .push(json!({"label": label, "sha256": digest, "length": value.chars().count()}));
            self.sealed.push(SealedValue {
                label,
                value,
                template: template.to_string(),
                seen_before,
                claims: 0,
                matched: false,
            });
        }
        if let Some(o) = result.as_object_mut() {
            o.insert("sealed".into(), Value::Array(records));
        }
    }

    /// `cxg.sealed.claim(label, value)`: does the kit's value equal the sealed one?
    fn sealed_claim(
        &mut self,
        template: &str,
        label: &Value,
        value: &Value,
    ) -> std::result::Result<Value, String> {
        let (Some(label), Some(value)) = (label.as_str(), value.as_str()) else {
            return Err("cxg.sealed.claim(label, value): label and value must be strings".into());
        };
        let Some(entry) = self.sealed.iter_mut().find(|s| s.label == label) else {
            return Err(format!(
                "cxg.sealed.claim: nothing was sealed under {label:?}"
            ));
        };
        entry.claims += 1;
        let matched = entry.value == value;
        entry.matched |= matched;
        self.audit.write(
            json!({"_event": "sealed_claim", "ts": now(), "template_id": template,
            "label": label, "matched": matched, "claims": entry.claims}),
        );
        Ok(json!({"label": label, "matched": matched}))
    }

    /// `cxg.marker.mint(label)`: a fresh marker for this template, or the one it already
    /// minted under that label.
    fn marker_mint(&mut self, template: &str, label: &Value) -> std::result::Result<Value, String> {
        let Some(label) = label.as_str().filter(|l| !l.trim().is_empty()) else {
            return Err("cxg.marker.mint(label): label must be a non-empty string".into());
        };
        if let Some(m) = self
            .markers
            .iter()
            .find(|m| m.template == template && m.label == label)
        {
            return Ok(m.reply());
        }
        let m = marker::Marker::mint(template, label);
        self.audit
            .write(json!({"_event": "marker_minted", "ts": now(),
            "template_id": template, "label": label, "marker": m.value}));
        let reply = m.reply();
        self.markers.push(m);
        Ok(reply)
    }

    /// Before an operation runs: mark every marker of `template` the operation sends whole.
    /// Returns which ones it carried.
    fn markers_sent(&mut self, template: &str, msg: &Value) -> Vec<usize> {
        let op = msg["op"].as_str().unwrap_or_default();
        if marker::LOCAL_OPS.contains(&op) {
            return Vec::new();
        }
        let text = msg.to_string();
        let mut carried = Vec::new();
        for (i, m) in self.markers.iter_mut().enumerate() {
            if m.template == template && marker::carried(&m.value, &text) {
                m.sent = true;
                if !m.sent_by.iter().any(|o| o == op) {
                    m.sent_by.push(op.to_string());
                }
                carried.push(i);
            }
        }
        carried
    }

    /// After an operation ran: where what one identity received on one channel is a stream of
    /// JSON events, also record what the stream spells out (`exchange::joined_stream`), so the
    /// proof rules read a streamed answer as its text and not as the pieces it came in.
    fn join_streams(&mut self, from: usize) {
        let from = from.min(self.received.len());
        let mut groups: Vec<(String, &'static str)> = Vec::new();
        for r in &self.received[from..] {
            if !groups
                .iter()
                .any(|(i, c)| *i == r.identity && *c == r.channel)
            {
                groups.push((r.identity.clone(), r.channel));
            }
        }
        for (identity, channel) in groups {
            let parts: Vec<&str> = self.received[from..]
                .iter()
                .filter(|r| r.identity == identity && r.channel == channel)
                .map(|r| r.text.as_str())
                .collect();
            if let Some(text) = exchange::joined_stream(&parts) {
                self.received.push(exchange::Received {
                    identity,
                    channel,
                    text: text.chars().take(BODY_OBS_MAX_CHARS).collect(),
                    sha256: None,
                });
            }
        }
    }

    /// After an operation ran: record every marker of `template` that came back in what an
    /// identity received during it.
    fn markers_returned(&mut self, template: &str, op: &str, from: usize, carried: &[usize]) {
        let received = &self.received[from.min(self.received.len())..];
        for (i, m) in self.markers.iter_mut().enumerate() {
            if m.template != template {
                continue;
            }
            for part in received
                .iter()
                .filter(|r| marker::returned(&m.value, &r.text))
            {
                let back = json!({"identity": part.identity, "channel": part.channel, "op": op,
                    "sent_by_this_exchange": carried.contains(&i), "derived": !m.sent});
                self.audit
                    .write(json!({"_event": "marker_returned", "ts": now(),
                    "template_id": template, "label": m.label, "identity": part.identity,
                    "channel": part.channel, "derived": !m.sent}));
                m.returns.push(back);
            }
        }
    }

    /// Every reply to the kit passes here: a sealed value becomes `__CXG_SEALED__`.
    fn mask_sealed(&self, mut reply: Value) -> Value {
        mask_sealed_values(&mut reply, &self.sealed);
        reply
    }

    // @comment -- "A WebSocket is held to the same bounds as every request: its http(s) form passes the target-origin check and the scope guard before cxg opens anything, and with a scope route running the socket is opened through its CONNECT."
    // @comment -- "__CXG_TOKEN__ is put in only on the wire: the URL and messages cxg audits, records and hands back are the kit's own text, so the identity's bearer token reaches no report, audit row or kit."
    /// `cxg.ws.exchange` / `cxg.ws.exchangeAs`: one WebSocket exchange as identity `idx`.
    async fn ws(&mut self, template: &str, idx: usize, args: &Value) -> Value {
        let profile = self.roster[idx].name.clone();
        let given = args.get("url").map(py_str).unwrap_or_default();
        let url = ws::ws_url(&self.run.target, &given);
        let check = ws::http_form(&url);
        let scripted = args.get("script").is_some_and(|v| !v.is_null());
        let blocked = |reason: &str| {
            let mut out = ws::not_opened("", scripted).to_value();
            out["blocked"] = json!(true);
            out["blocked_reason"] = json!(reason);
            out
        };
        if self.run.proxy.is_none() && origin(&check) != origin(&self.run.target) {
            let reason = "scope: the URL is outside the target origin";
            self.audit.request(
                &profile, template, "WS", &url, 0, 0.0, reason, "", "template", "probe",
            );
            return blocked(reason);
        }
        if let Err(reason) = self.scope_check("GET", &check) {
            self.audit.request(
                &profile, template, "WS", &url, 0, 0.0, &reason, "", "template", "probe",
            );
            return blocked(&format!("scope: {reason}"));
        }
        let spec = match ws::spec(args) {
            Ok(spec) => spec,
            Err(reason) => return ws::not_opened(reason, scripted).to_value(),
        };
        let headers = self.roster[idx].headers(&check);
        let token = bearer_of(&headers);
        let wants_token = given.contains(ws::TOKEN_PLACEHOLDER)
            || spec
                .messages
                .iter()
                .chain(spec.script.iter().flatten().filter_map(|step| match step {
                    ws::Step::Send(v) => Some(v),
                    ws::Step::Expect(..) => None,
                }))
                .any(|v| ws::wire_text(v).contains(ws::TOKEN_PLACEHOLDER));
        if wants_token && token.is_none() {
            return ws::not_opened(
                format!(
                    "identity {profile} has no bearer token to put in place of {}",
                    ws::TOKEN_PLACEHOLDER
                ),
                scripted,
            )
            .to_value();
        }
        let mut send_headers: Vec<(String, String)> = headers.into_iter().collect();
        if !send_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("origin"))
        {
            if let Some((scheme, host, port)) = origin(&self.run.target) {
                let default =
                    (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
                let shown = if default {
                    format!("{scheme}://{host}")
                } else {
                    format!("{scheme}://{host}:{port}")
                };
                send_headers.push(("Origin".into(), shown));
            }
        }
        self.scope.wait_for_request().await;
        self.actors.push(profile.clone());
        *self.exchanges.entry(exchange::WEBSOCKET).or_default() += 1;
        let expand = |text: &str| match &token {
            Some(t) => text.replace(ws::TOKEN_PLACEHOLDER, t),
            None => text.to_string(),
        };
        let started = Instant::now();
        let outcome = ws::exchange(
            &url,
            &send_headers,
            &spec,
            self.run.proxy.as_deref(),
            &expand,
        )
        .await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let failure = if outcome.opened {
            String::new()
        } else {
            outcome.error.clone()
        };
        self.audit.request(
            &profile,
            template,
            "WS",
            &url,
            if outcome.opened { 200 } else { 0 },
            ms,
            "",
            &failure,
            "template",
            "probe",
        );
        if let Some(status) = outcome.handshake_status {
            self.settle(status, &BTreeMap::new());
        }
        for frame in &outcome.frames {
            let text = match &frame.value {
                Value::String(s) => s.clone(),
                _ => String::from_utf8_lossy(&frame.bytes).into_owned(),
            };
            if text.is_empty() {
                continue;
            }
            self.received.push(exchange::Received {
                identity: profile.clone(),
                channel: exchange::WEBSOCKET,
                text: text.chars().take(BODY_OBS_MAX_CHARS).collect(),
                sha256: Some(hex::encode(Sha256::digest(&frame.bytes))),
            });
        }
        let mut out = outcome.to_value();
        out["url"] = json!(url);
        out
    }

    // @comment -- "A socket is held to the run's declared hosts and its connection budget by ScopeGuard.check_socket before anything opens; a TCP socket goes through the scope route's CONNECT when one runs, and a UDP host is resolved once and held to those addresses for the run, so a name that later resolves elsewhere is not followed."
    // @comment -- "__CXG_TOKEN__ is put in only on the wire: the steps, audit row and exchange record keep the kit's own bytes, so the identity's bearer token reaches no report or kit."
    /// `cxg.socket.send` / `exchange` and their `As` forms: raw bytes as identity `idx`.
    async fn socket(&mut self, template: &str, idx: usize, op: &str, args: &Value) -> Value {
        let profile = self.roster[idx].name.clone();
        let spec = match socket::spec(op, args) {
            Ok(spec) => spec,
            Err(reason) => return socket::not_opened(&reason, op == "exchange"),
        };
        let target = url::Url::parse(&self.run.target).ok();
        let host = spec
            .host
            .clone()
            .or_else(|| {
                target
                    .as_ref()
                    .and_then(|u| u.host_str())
                    .map(|h| h.trim_matches(['[', ']']).to_string())
            })
            .unwrap_or_default();
        let port = spec
            .port
            .or_else(|| target.as_ref().and_then(url::Url::port))
            .unwrap_or(if spec.tls { 443 } else { 80 });
        let scheme = if spec.udp { "udp" } else { "socket" };
        let shown = format!("{scheme}://{host}:{port}");
        let method = if spec.udp { "UDP" } else { "SOCKET" };
        let blocked = |reason: &str| {
            let mut out = socket::not_opened("", spec.exchange);
            out.as_object_mut().map(|o| o.remove("error"));
            out["blocked"] = json!(true);
            out["blocked_reason"] = json!(reason);
            out
        };
        let check = match &self.hard_kill {
            Some(reason) => Err(format!("the run was halted: {reason}")),
            None => self.scope.check_socket(&host, port),
        };
        if let Err(reason) = check {
            self.audit.request(
                &profile, template, method, &shown, 0, 0.0, &reason, "", "template", "probe",
            );
            return blocked(&reason);
        }
        let headers = self.roster[idx].headers(&format!(
            "{}://{}:{port}/",
            if spec.tls { "https" } else { "http" },
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            }
        ));
        let token = bearer_of(&headers);
        let placeholder = ws::TOKEN_PLACEHOLDER.as_bytes();
        let wants_token = spec.steps.iter().any(|s| match s {
            socket::Step::Send(b) => b.windows(placeholder.len()).any(|w| w == placeholder),
            _ => false,
        });
        if wants_token && token.is_none() {
            return socket::not_opened(
                &format!(
                    "identity {profile} has no bearer token to put in place of {}",
                    ws::TOKEN_PLACEHOLDER
                ),
                spec.exchange,
            );
        }
        let udp_addr = if spec.udp {
            if !self.udp_pins.contains_key(&host) {
                let resolved: Vec<std::net::SocketAddr> =
                    match tokio::net::lookup_host((host.as_str(), 0)).await {
                        Ok(it) => it.collect(),
                        Err(_) => Vec::new(),
                    };
                self.udp_pins.insert(host.clone(), resolved);
            }
            self.udp_pins[&host].first().map(|a| {
                let mut a = *a;
                a.set_port(port);
                a
            })
        } else {
            None
        };
        self.scope.wait_for_request().await;
        // The token is the only credential a socket carries, and only where the kit wrote it.
        let credited = self.credited(idx, wants_token);
        if credited != exchange::NO_IDENTITY {
            self.actors.push(credited.clone());
        }
        let channel = if spec.udp {
            exchange::DATAGRAM
        } else {
            exchange::SOCKET
        };
        *self.exchanges.entry(channel).or_default() += 1;
        let expand = |bytes: &[u8]| match &token {
            Some(t) => socket::replace_bytes(bytes, placeholder, t.as_bytes()),
            None => bytes.to_vec(),
        };
        let started = Instant::now();
        let outcome = socket::run(
            &host,
            port,
            &spec,
            if spec.udp {
                None
            } else {
                self.run.proxy.as_deref()
            },
            udp_addr,
            &expand,
        )
        .await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let failure = outcome
            .error
            .as_ref()
            .map(|e| format!("socket failure: {e}"))
            .unwrap_or_default();
        self.audit.request(
            &profile,
            template,
            method,
            &shown,
            if outcome.opened { 200 } else { 0 },
            ms,
            "",
            &failure,
            "template",
            "probe",
        );
        for read in &outcome.reads {
            if read.is_empty() {
                continue;
            }
            self.received.push(exchange::Received {
                identity: credited.clone(),
                channel,
                text: String::from_utf8_lossy(read)
                    .chars()
                    .take(BODY_OBS_MAX_CHARS)
                    .collect(),
                sha256: Some(hex::encode(Sha256::digest(read))),
            });
        }
        outcome.to_value(&spec, &host, port)
    }

    /// `cxg.dns`: a question (or a zone transfer) cxg asks a DNS server itself, as `idx`.
    /// Every record that came back is recorded as something received: by the identity when its
    /// own DNS key signed the question, by nobody when no key went out.
    // @comment -- "The identity's TSIG key signs every message on the wire and reaches no record, audit row or reply: the kit sees the key's name only through dns.signed_with."
    async fn dns(&mut self, template: &str, idx: usize, op: &str, args: &Value) -> Value {
        let member = &self.roster[idx];
        let key = member.store.as_ref().and_then(|p| p.dns_key.clone());
        let profile = self.credited(idx, key.is_some());
        let spec = match dns::spec(op, args) {
            Ok(spec) => spec,
            Err(reason) => return dns::not_asked(&reason),
        };
        let target = url::Url::parse(&self.run.target).ok();
        let host = spec
            .host
            .clone()
            .or_else(|| {
                target
                    .as_ref()
                    .and_then(|u| u.host_str())
                    .map(|h| h.trim_matches(['[', ']']).to_string())
            })
            .unwrap_or_default();
        let port = spec
            .port
            .or_else(|| {
                target
                    .as_ref()
                    .filter(|u| u.scheme() == "dns")
                    .and_then(url::Url::port)
            })
            .unwrap_or(53);
        let method = if spec.is_transfer() { "AXFR" } else { "DNS" };
        let shown = format!("dns://{host}:{port}/{}?type={}", spec.name, spec.rtype);
        let check = match &self.hard_kill {
            Some(reason) => Err(format!("the run was halted: {reason}")),
            None => self.scope.check_socket(&host, port),
        };
        if let Err(reason) = check {
            self.audit.request(
                &profile, template, method, &shown, 0, 0.0, &reason, "", "template", "probe",
            );
            let mut out = dns::not_asked("");
            out["error"] = Value::Null;
            out["blocked"] = json!(true);
            out["blocked_reason"] = json!(reason);
            return out;
        }
        let addr = if spec.tcp {
            None
        } else {
            if !self.udp_pins.contains_key(&host) {
                let resolved: Vec<std::net::SocketAddr> =
                    match tokio::net::lookup_host((host.as_str(), 0)).await {
                        Ok(it) => it.collect(),
                        Err(_) => Vec::new(),
                    };
                self.udp_pins.insert(host.clone(), resolved);
            }
            self.udp_pins[&host].first().map(|a| {
                let mut a = *a;
                a.set_port(port);
                a
            })
        };
        self.scope.wait_for_request().await;
        if profile != exchange::NO_IDENTITY {
            self.actors.push(profile.clone());
        }
        *self.exchanges.entry(exchange::DNS).or_default() += 1;
        self.total_requests += 1;
        let started = Instant::now();
        let outcome = dns::run(
            &host,
            port,
            &spec,
            key.as_ref(),
            self.run.proxy.as_deref(),
            addr,
        )
        .await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let answered = !outcome.messages.is_empty();
        self.audit.request(
            &profile,
            template,
            method,
            &shown,
            if answered { 200 } else { 0 },
            ms,
            "",
            &outcome
                .error
                .as_ref()
                .map(|e| format!("dns failure: {e}"))
                .unwrap_or_default(),
            "template",
            "probe",
        );
        for record in outcome.records() {
            self.received.push(exchange::Received {
                identity: profile.clone(),
                channel: exchange::DNS,
                text: dns::record_text(&record)
                    .chars()
                    .take(BODY_OBS_MAX_CHARS)
                    .collect(),
                sha256: None,
            });
        }
        let mut out = outcome.to_value(&spec, &host, port);
        out["signed_with"] = json!(key.as_ref().map(|k| k.name.clone()));
        out["identity"] = json!(profile);
        out
    }

    /// Who an exchange as `idx` counts for: the identity, when its credential went out or it is
    /// the run's anonymous identity; else [`exchange::NO_IDENTITY`].
    fn credited(&self, idx: usize, carried: bool) -> String {
        let member = &self.roster[idx];
        if carried || member.anonymous {
            member.name.clone()
        } else {
            exchange::NO_IDENTITY.to_string()
        }
    }

    /// `cxg.grpc`: one unary call (or `services`) as the identity at `idx`. Every status is
    /// returned as data, never raised, so a denial does not cost the kit its other findings.
    // @comment -- "Scope is checked as a POST to the method's own URL before anything dials, the same check, budget and audit row every other request gets; reflection is checked and audited as its own request, because it is real traffic to the target."
    // @comment -- "The identity is the profile's own headers applied as gRPC metadata. identity_source says which credential went, and 'none' is said plainly: an anonymous call answered UNAUTHENTICATED has shown nothing about authorization."
    // @comment -- "message and bodyB64 together, a typed message with no descriptor, and an unknown field are each refused rather than sent, so a probe cannot report on a request it did not make."
    async fn grpc(&mut self, template: &str, idx: usize, args: &Value) -> Value {
        let profile = self.roster[idx].name.clone();
        let target = url::Url::parse(&self.run.target).ok();
        let tls = match args.get("tls") {
            Some(Value::Bool(b)) => *b,
            _ => target.as_ref().is_some_and(|u| u.scheme() == "https"),
        };
        let host = args
            .get("host")
            .and_then(Value::as_str)
            .filter(|h| !h.is_empty())
            .map(|h| h.trim_matches(['[', ']']).to_string())
            .or_else(|| {
                target
                    .as_ref()
                    .and_then(|u| u.host_str())
                    .map(|h| h.trim_matches(['[', ']']).to_string())
            })
            .unwrap_or_default();
        let port = match args.get("port") {
            None | Some(Value::Null) => Some(
                target
                    .as_ref()
                    .and_then(url::Url::port)
                    .unwrap_or(if tls { 443 } else { 80 }),
            ),
            Some(v) => v
                .as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                .filter(|p| (1..=65535).contains(p))
                .map(|p| p as u16),
        };
        let Some(port) = port else {
            let mut out = grpc::blank(&host, 0, tls, &[]);
            out["error"] = json!(format!("invalid port {}", args["port"]));
            return out;
        };
        let services = args.get("op").and_then(Value::as_str) == Some("services");
        let method = if services {
            grpc::REFLECTION_PATHS[0].to_string()
        } else {
            args.get("method")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        if !services && grpc::split_method(&method).is_none() {
            let mut out = grpc::blank("", 0, false, &[]);
            out["error"] = json!(format!(
                "invalid gRPC method path {method:?}: expected '/package.Service/Method'"
            ));
            return out;
        }
        let shown_host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let scheme = if tls { "https" } else { "http" };
        let full = format!("{scheme}://{shown_host}:{port}{method}");
        self.actors.push(profile.clone());
        let check = match &self.hard_kill {
            Some(reason) => Err(format!("the run was halted: {reason}")),
            None => self.scope.check_url("POST", &full),
        };
        if let Err(reason) = check {
            self.audit.request(
                &profile, template, "GRPC", &full, 0, 0.0, &reason, "", "template", "probe",
            );
            if services {
                return json!({"services": [], "blocked": true, "blocked_reason": reason,
                    "host": host, "port": port});
            }
            let mut out = grpc::blank(&host, port, tls, &[]);
            out["blocked"] = json!(true);
            out["blocked_reason"] = json!(reason);
            out["method_path"] = json!(method);
            return out;
        }
        let headers = self.roster[idx].headers(&format!("{scheme}://{shown_host}:{port}/"));
        let (profile_md, mut dropped) =
            grpc::metadata(headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let template_pairs: Vec<(String, String)> = args
            .get("metadata")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            v.as_str().map_or_else(|| v.to_string(), str::to_string),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let (template_md, tpl_dropped) =
            grpc::metadata(template_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        dropped.extend(tpl_dropped);
        let mut merged: Vec<(String, String)> = profile_md
            .iter()
            .filter(|(k, _)| !template_md.iter().any(|(t, _)| t == k))
            .cloned()
            .collect();
        merged.extend(template_md.iter().cloned());
        merged.truncate(grpc::MAX_METADATA);
        let mut sources = Vec::new();
        if !profile_md.is_empty() {
            sources.push("profile.headers");
        }
        if !template_md.is_empty() {
            sources.push("template.metadata");
        }
        let metadata_keys: Vec<String> = merged
            .iter()
            .map(|(k, _)| k.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let want_ms = args
            .get("timeoutMs")
            .and_then(Value::as_f64)
            .filter(|ms| *ms > 0.0)
            .unwrap_or(grpc::DEFAULT_CALL_MS as f64);
        let timeout = Duration::from_millis(want_ms.clamp(1.0, grpc::MAX_CALL_MS as f64) as u64);
        let dial = grpc::Dial {
            host: host.clone(),
            port,
            tls,
            metadata: merged.clone(),
            timeout,
        };
        let proxy = self.run.proxy.clone();

        if services {
            if !self.run.grpc_reflection {
                return json!({"services": [], "host": host, "port": port,
                    "error": "reflection is disabled for this run (--no-grpc-reflection); no request was made"});
            }
            self.scope.wait_for_request().await;
            *self.exchanges.entry(exchange::GRPC).or_default() += 1;
            let started = Instant::now();
            let listed = grpc::list_services(&dial, proxy.as_deref()).await;
            self.audit.request(
                &profile,
                template,
                "GRPC",
                &full,
                if listed.path_used.is_empty() { 0 } else { 200 },
                started.elapsed().as_secs_f64() * 1000.0,
                "",
                &listed.error,
                "template",
                "probe",
            );
            let mut out = json!({"services": listed.services, "host": host, "port": port});
            if !listed.error.is_empty() {
                out["error"] = json!(listed.error);
            }
            return out;
        }

        let message = args.get("message").filter(|m| m.is_object());
        let body_b64 = args.get("bodyB64").and_then(Value::as_str).unwrap_or("");
        let refuse = |error: String, source: Option<&str>| {
            let mut out = grpc::blank(&host, port, tls, &metadata_keys);
            out["method_path"] = json!(method);
            if let Some(source) = source {
                out["descriptor_source"] = json!(source);
            }
            out["error"] = json!(error);
            out
        };
        if message.is_some() && !body_b64.is_empty() {
            return refuse(
                "pass either message (a JSON object, encoded with the service's own types) or bodyB64 (raw protobuf bytes), not both".into(),
                None,
            );
        }

        let mut types = None;
        let mut descriptor_source = "none";
        let mut reflect_note = String::new();
        if let Some(Ok(pool)) = &self.grpc_set {
            if let Some(t) = grpc::method_types(pool, &method) {
                types = Some(t);
                descriptor_source = "descriptor-set";
            }
        }
        if types.is_none() {
            if let Some(t) = grpc::method_types(&self.grpc_reflected, &method) {
                types = Some(t);
                descriptor_source = "reflection";
            }
        }
        let service = grpc::split_method(&method)
            .map(|(s, _)| s.to_string())
            .unwrap_or_default();
        if types.is_none() && self.run.grpc_reflection {
            let key = (host.clone(), port, service.clone());
            if let Some(note) = self.grpc_reflect_notes.get(&key) {
                reflect_note = note.clone();
            } else {
                let refl_url = format!(
                    "{scheme}://{shown_host}:{port}{}",
                    grpc::REFLECTION_PATHS[0]
                );
                match self.scope.check_url("POST", &refl_url) {
                    Err(reason) => reflect_note = format!("reflection not attempted: {reason}"),
                    Ok(()) => {
                        self.scope.wait_for_request().await;
                        let started = Instant::now();
                        let reflected =
                            grpc::reflect(&dial, proxy.as_deref(), &service, &self.grpc_reflected)
                                .await;
                        self.audit.request(
                            &profile,
                            template,
                            "GRPC",
                            &refl_url,
                            if reflected.files.is_empty() { 0 } else { 200 },
                            started.elapsed().as_secs_f64() * 1000.0,
                            "",
                            &reflected.error,
                            "template",
                            "probe",
                        );
                        reflect_note = reflected.error.clone();
                        if !reflected.files.is_empty() {
                            if let Err(e) = self
                                .grpc_reflected
                                .add_file_descriptor_protos(reflected.files)
                            {
                                reflect_note =
                                    format!("the service's descriptors do not resolve: {e}");
                            }
                            if let Some(t) = grpc::method_types(&self.grpc_reflected, &method) {
                                types = Some(t);
                                descriptor_source = "reflection";
                            }
                        }
                    }
                }
                self.grpc_reflect_notes.insert(key, reflect_note.clone());
            }
        }

        let body = match (message, &types) {
            (Some(_), None) => {
                let mut why = format!(
                    "cannot build a typed message for {method}: no descriptor for it. Supply one with --grpc-descriptor-set, or enable reflection."
                );
                if let Some(Err(e)) = &self.grpc_set {
                    why.push_str(&format!(" The descriptor set could not be used: {e}."));
                }
                if !reflect_note.is_empty() {
                    why.push_str(&format!(" Reflection said: {reflect_note}"));
                }
                return refuse(why, Some("none"));
            }
            (Some(m), Some((input, _))) => match grpc::encode(input, m) {
                Ok(bytes) => bytes,
                Err(e) => return refuse(e, Some(descriptor_source)),
            },
            (None, _) => {
                match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body_b64) {
                    Ok(bytes) => bytes,
                    Err(e) => return refuse(format!("bodyB64 is not valid base64: {e}"), None),
                }
            }
        };

        self.scope.wait_for_request().await;
        *self.exchanges.entry(exchange::GRPC).or_default() += 1;
        let started = Instant::now();
        let answer = grpc::call(&dial, proxy.as_deref(), &method, &body).await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let mut out = grpc::to_value(&answer, &dial, &method, &metadata_keys);
        if let (Some((_, output)), Some(0)) = (&types, answer.status) {
            match grpc::decode(
                output,
                answer.messages.first().map_or(&[][..], Vec::as_slice),
            ) {
                Ok(decoded) => out["body_json"] = decoded,
                Err(e) => out["decode_error"] = json!(e),
            }
        }
        out["descriptor_source"] = json!(descriptor_source);
        if !reflect_note.is_empty() {
            out["reflection_note"] = json!(reflect_note);
        }
        out["identity_source"] = json!(if sources.is_empty() {
            "none".to_string()
        } else {
            sources.join("+")
        });
        if !dropped.is_empty() {
            dropped.sort();
            dropped.dedup();
            out["metadata_dropped"] = json!(dropped);
        }
        self.audit.request(
            &profile,
            template,
            "GRPC",
            &full,
            out["status"].as_u64().unwrap_or(0) as u16,
            ms,
            "",
            answer.error.as_deref().unwrap_or(""),
            "template",
            "probe",
        );
        for message in &answer.messages {
            if message.is_empty() {
                continue;
            }
            self.received.push(exchange::Received {
                identity: profile.clone(),
                channel: exchange::GRPC,
                text: String::from_utf8_lossy(message)
                    .chars()
                    .take(BODY_OBS_MAX_CHARS)
                    .collect(),
                sha256: Some(hex::encode(Sha256::digest(message))),
            });
        }
        out
    }

    /// `cxg.sse`: open the stream as the identity at `idx` and collect its events.
    // @comment -- "The URL is resolved against the target and scope-checked as a GET before anything opens, the same check, budget and audit row cxg.fetch gets; with no route running, a URL off the target origin is refused here as cxg.fetch refuses it."
    // @comment -- "Every event is recorded as what this identity received, so a cross-identity leak over a feed is judged on events cxg itself read, the same as an HTTP body."
    async fn sse(&mut self, template: &str, idx: usize, args: &Value) -> Value {
        let path = args.get("url").and_then(Value::as_str).unwrap_or_default();
        let url = resolve_http_url(&self.run.target, path);
        let profile = self.roster[idx].name.clone();
        self.actors.push(profile.clone());
        let blocked = |reason: &str| {
            json!({"blocked": true, "blocked_reason": reason, "opened": false,
                "received": [], "reason": "blocked"})
        };
        let check = if self.run.proxy.is_none() && origin(&url) != origin(&self.run.target) {
            Err("scope: the URL is outside the target origin".to_string())
        } else {
            self.scope_check("GET", &url)
                .map_err(|r| format!("scope: {r}"))
        };
        if let Err(reason) = check {
            self.audit.request(
                &profile, template, "SSE", &url, 0, 0.0, &reason, "", "template", "probe",
            );
            return blocked(&reason);
        }
        let bounds = sse::Bounds::from_args(args);
        self.scope.wait_for_request().await;
        *self.exchanges.entry(exchange::SSE).or_default() += 1;
        self.total_requests += 1;
        let mut request = self
            .client
            .get(&url)
            .header("accept", "text/event-stream")
            .header("cache-control", "no-cache");
        for (k, v) in self.roster[idx].headers(&url) {
            if !k.eq_ignore_ascii_case("accept") {
                request = request.header(k.as_str(), v.as_str());
            }
        }
        let started = Instant::now();
        let response = match tokio::time::timeout(bounds.timeout, request.send()).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let reason = format!("request failed: {e}");
                self.audit.request(
                    &profile,
                    template,
                    "SSE",
                    &url,
                    0,
                    started.elapsed().as_secs_f64() * 1000.0,
                    "",
                    &reason,
                    "template",
                    "probe",
                );
                return json!({"opened": false, "received": [], "reason": "error", "error": reason});
            }
            Err(_) => {
                self.audit.request(
                    &profile,
                    template,
                    "SSE",
                    &url,
                    0,
                    started.elapsed().as_secs_f64() * 1000.0,
                    "",
                    "the stream did not open before its deadline",
                    "template",
                    "probe",
                );
                return json!({"opened": false, "received": [], "reason": "deadline",
                    "error": "the stream did not open before its deadline"});
            }
        };
        let status = response.status().as_u16();
        let mut response_headers = BTreeMap::new();
        for (k, v) in response.headers() {
            response_headers.insert(
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            );
        }
        if response_headers
            .get("x-cxg-scope")
            .is_some_and(|v| v.eq_ignore_ascii_case("refused"))
        {
            let reason = "scope: the scope route refused the stream".to_string();
            self.audit.request(
                &profile, template, "SSE", &url, 0, 0.0, &reason, "", "template", "probe",
            );
            return blocked(&reason);
        }
        self.settle(status, &response_headers);
        let is_stream = response_headers
            .get("content-type")
            .is_some_and(|c| c.trim().to_lowercase().starts_with("text/event-stream"));
        let opened = status == 200 && is_stream;
        let collected = if opened {
            sse::collect(response, bounds).await
        } else {
            let body = response.bytes().await.unwrap_or_default();
            let text = String::from_utf8_lossy(&body[..body.len().min(BODY_CAP)]).into_owned();
            if !text.is_empty() {
                self.received.push(exchange::Received {
                    identity: profile.clone(),
                    channel: exchange::HTTP,
                    text: text.chars().take(BODY_OBS_MAX_CHARS).collect(),
                    sha256: None,
                });
            }
            sse::Collected {
                reason: "error".into(),
                error: if status == 200 {
                    "the response is not an event stream (Content-Type is not text/event-stream)"
                        .into()
                } else {
                    format!("HTTP {status}")
                },
                ..Default::default()
            }
        };
        self.audit.request(
            &profile,
            template,
            "SSE",
            &url,
            if opened { 200 } else { status },
            started.elapsed().as_secs_f64() * 1000.0,
            "",
            &collected.error,
            "template",
            "probe",
        );
        for event in &collected.events {
            if event.data.is_empty() {
                continue;
            }
            self.received.push(exchange::Received {
                identity: profile.clone(),
                channel: exchange::SSE,
                text: event.data.chars().take(BODY_OBS_MAX_CHARS).collect(),
                sha256: None,
            });
        }
        sse::to_value(opened, status, &collected)
    }

    /// `JsEngine._http_endpoint`.
    fn http_endpoint(&self, finding: &Map<String, Value>) -> (Option<String>, String) {
        let endpoint = finding
            .get("endpoint")
            .map(py_str)
            .unwrap_or_default()
            .trim()
            .to_string();
        let mut method = None;
        let mut endpoint_part = endpoint.clone();
        let mut parts = endpoint.splitn(2, char::is_whitespace);
        if let (Some(m), Some(rest)) = (parts.next(), parts.next()) {
            let upper = m.to_uppercase();
            if [
                "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT",
            ]
            .contains(&upper.as_str())
            {
                method = Some(upper);
                endpoint_part = rest.trim_start().to_string();
            }
        }
        if !endpoint_part.is_empty() && !endpoint_part.starts_with("http") {
            endpoint_part = resolve_http_url(&self.run.target, &endpoint_part);
        }
        (method, endpoint_part)
    }

    fn interference_for(&self, finding: &Map<String, Value>, seen: &[Value]) -> Vec<Value> {
        let (method, endpoint) = self.http_endpoint(finding);
        seen.iter()
            .filter(|o| {
                (endpoint.is_empty()
                    || budget_path(o["url"].as_str().unwrap_or_default())
                        == budget_path(&endpoint))
                    && method
                        .as_deref()
                        .is_none_or(|m| o["method"].as_str() == Some(m))
                    && (o["response_class"] == "edge" || o["rate_limited"] == true)
            })
            .map(|o| {
                json!({"url": o["url"], "status": o["status"], "response_class": o["response_class"],
                    "response_reason": o["response_reason"], "rate_limited": o["rate_limited"]})
            })
            .collect()
    }

    fn refusal_control_for(
        &self,
        finding: &Map<String, Value>,
        seen: &[Value],
        declared: &[u64],
    ) -> Value {
        let (method, url) = self.http_endpoint(finding);
        if url.is_empty() {
            return Value::Null;
        }
        let relevant: Vec<&Value> = seen
            .iter()
            .filter(|o| {
                o["url"].as_str() == Some(url.as_str())
                    && method
                        .as_deref()
                        .is_none_or(|m| o["method"].as_str() == Some(m))
                    && o["request_key"].as_str().is_some_and(|k| !k.is_empty())
                    && o["redirected"] != true
                    && o["transport"] != "page_fetch"
                    && o["response_class"] != "edge"
                    && o["rate_limited"] != true
            })
            .collect();
        for attacker in &relevant {
            let refused = attacker["status"]
                .as_u64()
                .is_some_and(|s| matches!(s, 401 | 403 | 404) || declared.contains(&s));
            if !refused {
                continue;
            }
            for control in &relevant {
                let status = control["status"].as_u64().unwrap_or(0);
                if control["request_key"] != attacker["request_key"]
                    || control["profile"] == attacker["profile"]
                    || !(200..300).contains(&status)
                {
                    continue;
                }
                let attacker_name = attacker["profile"].as_str().unwrap_or_default();
                let control_name = control["profile"].as_str().unwrap_or_default();
                let (Some(actor), Some(entitled)) = (
                    self.actor_entry(attacker_name),
                    self.actor_entry(control_name),
                ) else {
                    continue;
                };
                if self
                    .index_of(control_name)
                    .is_none_or(|i| self.roster[i].anonymous)
                {
                    continue;
                }
                if let (Some(a), Some(e)) = (actor["tier"].as_i64(), entitled["tier"].as_i64()) {
                    if e < a {
                        continue;
                    }
                }
                return json!({"control": control_name, "attacker": attacker_name,
                    "control_status": control["status"], "attacker_status": attacker["status"],
                    "method": control["method"], "url": url, "request_key": control["request_key"]});
            }
        }
        Value::Null
    }

    fn denial_liveness(&self, control: &Value, seen: &[Value], declared: &[u64]) -> Vec<String> {
        let names: HashSet<String> = if control.is_object() {
            [&control["control"], &control["attacker"]]
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        } else {
            seen.iter()
                .filter(|o| {
                    o["status"]
                        .as_u64()
                        .is_some_and(|s| matches!(s, 401 | 403) || declared.contains(&s))
                })
                .filter_map(|o| o["profile"].as_str().map(str::to_string))
                .collect()
        };
        let mut names: Vec<String> = names.into_iter().filter(|n| !n.is_empty()).collect();
        names.sort();
        let mut unavailable = Vec::new();
        for name in names {
            if self
                .index_of(&name)
                .is_some_and(|i| self.roster[i].anonymous)
            {
                continue;
            }
            let state = self.liveness.get(&name);
            let alive = state.is_some_and(|s| s["alive"] == true);
            let state_origin = state.and_then(|s| origin(s["origin"].as_str().unwrap_or_default()));
            let mismatched = seen
                .iter()
                .filter(|o| o["profile"].as_str() == Some(name.as_str()))
                .any(|o| origin(o["url"].as_str().unwrap_or_default()) != state_origin);
            if !alive || mismatched {
                unavailable.push(name);
            }
        }
        unavailable
    }

    fn attach_actor_evidence(
        &self,
        f: &mut Map<String, Value>,
        runner: &str,
        exercised: &[String],
    ) {
        let mut records: Vec<Value> = Vec::new();
        let mut seen = HashSet::new();
        for name in exercised {
            if seen.insert(name.clone()) {
                if let Some(entry) = self.actor_entry(name) {
                    records.push(entry);
                }
            }
        }
        records.sort_by_key(|e| e["index"].as_u64());
        if records.is_empty() {
            match self.actor_entry(runner) {
                Some(entry) => records.push(entry),
                None => return,
            }
        }
        let actor = if records.len() == 1 {
            records[0].clone()
        } else {
            let mut a = json!({"attribution": "multi-identity",
                "profiles": records.iter().map(|r| r["profile"].clone()).collect::<Vec<_>>()});
            if self.index_of(runner).is_some() {
                a["runner"] = json!(runner);
            }
            a
        };
        let ev_raw = f.get("evidence").cloned().unwrap_or(Value::Null);
        let mut ev = if !triage::truthy(&ev_raw) {
            if f.get("confirmed") == Some(&Value::Bool(true)) {
                return;
            }
            Map::new()
        } else if let Value::Object(o) = ev_raw {
            o
        } else {
            let mut m = Map::new();
            m.insert("_raw_evidence".into(), json!(py_str(&ev_raw)));
            m
        };
        ev.insert("_cxg_actor".into(), actor);
        ev.insert("_cxg_actors".into(), Value::Array(records));
        f.insert("evidence".into(), Value::Object(ev));
    }

    /// `JsEngine._missing_authn_for`: replays a declared protected GET once as a
    /// credential-free guest and once as an authenticated control, and lets
    /// `missing_authn::evaluate` decide. `None` when the plan does not apply at all.
    // @comment -- "Read-only by construction: GET only, the exact GET the kit already attempted, no redirect followed, credentials limited to Authorization and Cookie so only the credential differs between the pair. A threat link declares intent; only the two responses cxg issued settle it."
    async fn missing_authn_for(
        &mut self,
        finding: &Map<String, Value>,
        kit: &Kit,
        vuln_class: &str,
        bindings: &[(String, usize)],
        observations: &[Value],
    ) -> Option<Value> {
        let vc = vuln_class.trim().to_lowercase();
        if !missing_authn::CLASSES.contains(&vc.as_str()) || !kit.requires_anonymous() {
            return None;
        }
        let (method, url) = self.http_endpoint(finding);
        let declaration = py_str(&kit.header("guardlink_threat"))
            .split('@')
            .next()
            .unwrap_or("")
            .to_string();
        let explicit = kit.header("protected_endpoint");
        let route = kit.route_access();
        let route_field = |k: &str| {
            route
                .as_ref()
                .and_then(|r| r.get(k))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let protected_basis =
            if triage::truthy(&explicit) && Some(&explicit) == finding.get("endpoint") {
                "protected_endpoint"
            } else if declaration == "missing-authn" || declaration == "missing_authentication" {
                "guardlink_threat"
            } else if matches!(
                route_field("level").as_deref(),
                Some("authenticated" | "elevated")
            ) {
                "route_access"
            } else {
                ""
            };
        let mut record = json!({"oracle": "missing_authentication", "verdict": "inconclusive",
            "method": method, "url": url, "protected_basis": protected_basis,
            "guest": null, "control": null, "guest_status": 0, "control_status": 0,
            "requests_issued": 0, "reason":
            "missing-authentication proof needs a protected GET, clean guest and authenticated control"});
        let with_reason = |mut r: Value, reason: &str| {
            r["reason"] = json!(reason);
            Some(r)
        };
        if route_field("basis").as_deref() == Some("explicit_public") {
            return with_reason(
                record,
                "the route is explicitly public; no protected-resource policy was established",
            );
        }
        if protected_basis.is_empty() {
            return None;
        }
        if method.as_deref() != Some("GET") {
            return with_reason(
                record,
                "this content oracle supports GET only; replaying a write can change state and HEAD/OPTIONS cannot establish protected response content",
            );
        }
        if !self
            .scope
            .cfg
            .method_allowlist
            .iter()
            .any(|m| m.to_uppercase() == "GET")
        {
            return with_reason(record, "GET is excluded by the run's method_allowlist");
        }
        if !observations
            .iter()
            .any(|o| o["url"] == json!(url) && o["method"] == json!("GET"))
        {
            return with_reason(
                record,
                "the exact declared GET was not attempted by this probe",
            );
        }
        static SECRET_KEY: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let secret_key = SECRET_KEY.get_or_init(|| {
            regex::Regex::new(r"(?i)(token|secret|password|api.?key|authorization|credential)")
                .unwrap()
        });
        let parsed = url::Url::parse(&url).ok();
        if parsed.as_ref().is_some_and(|u| {
            !u.username().is_empty()
                || u.password().is_some()
                || u.query_pairs().any(|(k, _)| secret_key.is_match(&k))
        }) {
            return Some(record);
        }
        let guest = self.roster.iter().position(|m| m.anonymous);
        let entitled = bindings
            .iter()
            .find(|(role, _)| role == "entitled")
            .map(|(_, i)| *i);
        let control = (0..self.roster.len()).find(|i| {
            let m = &self.roster[*i];
            !m.anonymous && m.dead.is_none() && entitled.is_none_or(|e| e == *i)
        });
        let (Some(guest), Some(control)) = (guest, control) else {
            return Some(record);
        };
        record["guest"] = json!(self.roster[guest].name);
        record["control"] = json!(self.roster[control].name);
        let credentials = self.roster[control].headers(&url);
        // A profile name alone is not an authenticated baseline, and only credentials may differ.
        if credentials.is_empty()
            || credentials.keys().any(|k| {
                let k = k.to_ascii_lowercase();
                k != "authorization" && k != "cookie"
            })
        {
            return Some(record);
        }
        let template = kit.id();
        let guest_name = self.roster[guest].name.clone();
        let control_name = self.roster[control].name.clone();
        let anonymous = self
            .oracle_get(&template, &guest_name, &url, &BTreeMap::new())
            .await;
        let baseline = self
            .oracle_get(&template, &control_name, &url, &credentials)
            .await;
        record["requests_issued"] = json!([&anonymous, &baseline]
            .iter()
            .filter(|r| r.get("blocked").is_none())
            .count());
        let verdict =
            missing_authn::evaluate(&anonymous, &baseline, vc == "metrics_info_disclosure", &url);
        for (k, v) in verdict {
            record[k] = v;
        }
        Some(record)
    }

    /// One engine-issued GET for the missing-authentication pair: no redirect followed,
    /// audited as the engine acting for `identity`.
    async fn oracle_get(
        &mut self,
        template: &str,
        identity: &str,
        url: &str,
        credentials: &BTreeMap<String, String>,
    ) -> Value {
        if self.run.proxy.is_none() && origin(url) != origin(&self.run.target) {
            let reason = "scope: the URL is outside the target origin";
            self.audit.request(
                identity,
                template,
                "GET",
                url,
                0,
                0.0,
                reason,
                "",
                "engine",
                "missing_authentication",
            );
            return json!({"blocked": true});
        }
        if let Err(reason) = self.scope_check("GET", url) {
            self.audit.request(
                identity,
                template,
                "GET",
                url,
                0,
                0.0,
                &reason,
                "",
                "engine",
                "missing_authentication",
            );
            return json!({"blocked": true});
        }
        self.scope.wait_for_request().await;
        let mut request = self.oracle_client.get(url).timeout(Duration::from_secs(10));
        for (k, v) in credentials {
            request = request.header(k.as_str(), v.as_str());
        }
        let started = Instant::now();
        self.total_requests += 1;
        let response = match request.send().await {
            Ok(r) => r,
            Err(e) => {
                let reason = format!("request failed: {e}");
                self.audit.request(
                    identity,
                    template,
                    "GET",
                    url,
                    0,
                    started.elapsed().as_secs_f64() * 1000.0,
                    "",
                    &reason,
                    "engine",
                    "missing_authentication",
                );
                return json!({"error": reason});
            }
        };
        let status = response.status().as_u16();
        let mut headers = BTreeMap::new();
        for (k, v) in response.headers() {
            headers.insert(
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            );
        }
        let refused = headers
            .get("x-cxg-scope")
            .is_some_and(|v| v.eq_ignore_ascii_case("refused"));
        let bytes = response.bytes().await.unwrap_or_default();
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        if refused {
            let reason = format!(
                "scope: {}",
                String::from_utf8_lossy(&bytes[..bytes.len().min(300)]).trim()
            );
            self.audit.request(
                identity,
                template,
                "GET",
                url,
                0,
                ms,
                &reason,
                "",
                "engine",
                "missing_authentication",
            );
            return json!({"blocked": true});
        }
        self.settle(status, &headers);
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(BODY_CAP)]).into_owned();
        self.audit.request(
            identity,
            template,
            "GET",
            url,
            status,
            ms,
            "",
            "",
            "engine",
            "missing_authentication",
        );
        let class = self.classifier.classify(status, &headers, &text, url);
        json!({"status": status, "body_text": text, "headers": headers,
            "response_class": class.response_class, "response_reason": class.response_reason,
            "rate_limited": class.rate_limited})
    }

    /// `JsEngine._attach_credential_ids`' source: each identity's textual identifiers decoded
    /// from the bearer token cxg loaded for it.
    fn credential_ids(&self) -> Map<String, Value> {
        let target = self.run.target.clone();
        self.roster
            .iter()
            .filter_map(|m| {
                let token = m.headers(&target).into_iter().find_map(|(k, v)| {
                    if !k.eq_ignore_ascii_case("authorization") {
                        return None;
                    }
                    let (scheme, token) = v.trim().split_once(' ')?;
                    scheme
                        .eq_ignore_ascii_case("bearer")
                        .then(|| token.trim().to_string())
                })?;
                let ids = jwt_credential_identifiers(&token);
                (!ids.is_empty()).then(|| (m.name.clone(), json!(ids)))
            })
            .collect()
    }

    /// `JsEngine._build_raw_router`: HTTP outside the page, as identity `idx`. Headers reach
    /// the wire as given; redirects are followed here, hop by hop, so every hop is checked
    /// against scope, audited and observed.
    // @comment -- "A template header of the same name overrides the identity's own credential header, so a forged or absent Authorization stays expressible. A redirect to another origin drops the identity's credentials and any userinfo, and is still scope-checked."
    async fn raw(&mut self, req: RawRequest<'_>) -> Value {
        use base64::Engine as _;
        let profile = self.roster[req.idx].name.clone();
        self.actors.push(profile.clone());
        let mut url = resolve_http_url(&self.run.target, req.path);
        let mut method = req.method.to_uppercase();
        let problem = |cause: String, blocked: bool| {
            json!({"status": 0, "blocked": blocked, "blocked_reason": if blocked { cause.clone() } else { String::new() },
                "error": cause, "headers": {}, "body_text": "", "body_json": null})
        };
        let template_headers: BTreeMap<String, String> = req
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), py_str(v)))
            .collect();
        let overridden: HashSet<String> =
            template_headers.keys().map(|k| k.to_lowercase()).collect();
        let mut merged: BTreeMap<String, String> = self.roster[req.idx]
            .headers(&url)
            .into_iter()
            .filter(|(k, _)| !overridden.contains(&k.to_lowercase()))
            .collect();
        merged.extend(template_headers);
        let mut body: Option<Vec<u8>> = match &req.body {
            Value::Null => None,
            Value::String(s) => Some(s.clone().into_bytes()),
            other => {
                if !merged
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("content-type"))
                {
                    merged.insert("Content-Type".into(), "application/json".into());
                }
                Some(other.to_string().into_bytes())
            }
        };
        if !req.multipart.is_null() {
            if !req.body.is_null() {
                return json!({"status": 0, "headers": {}, "body_text": "", "body_json": null,
                    "error": "multipart and body are mutually exclusive on cxg.raw \u{2014} a request has one body; pass the ordinary form fields as multipart entries instead"});
            }
            match multipart_body(&req.multipart) {
                Ok((content_type, bytes)) => {
                    merged.retain(|k, _| !k.eq_ignore_ascii_case("content-type"));
                    merged.insert("Content-Type".into(), content_type);
                    body = Some(bytes);
                }
                Err(reason) => {
                    return json!({"status": 0, "headers": {}, "body_text": "", "body_json": null, "error": reason})
                }
            }
        }
        let limit = if req.max_redirects < 0 {
            20
        } else {
            req.max_redirects
        };
        let mut hop = 0;
        loop {
            if self.run.proxy.is_none() && origin(&url) != origin(&self.run.target) {
                let reason = "scope: the URL is outside the target origin";
                self.audit.request(
                    &profile,
                    req.template,
                    &method,
                    &url,
                    0,
                    0.0,
                    reason,
                    "",
                    "template",
                    "probe",
                );
                return problem(reason.into(), true);
            }
            let operation = req.operation.as_deref().filter(|_| hop == 0);
            if let Err(reason) = self.scope_check_at(&method, &url, operation) {
                self.audit.request(
                    &profile,
                    req.template,
                    &method,
                    &url,
                    0,
                    0.0,
                    &reason,
                    "",
                    "template",
                    "probe",
                );
                return problem(format!("scope: {reason}"), true);
            }
            self.scope.wait_for_request().await;
            let Ok(verb) = reqwest::Method::from_bytes(method.as_bytes()) else {
                return problem("invalid HTTP method".into(), false);
            };
            let mut request = self.oracle_client.request(verb, &url);
            for (k, v) in &merged {
                request = request.header(k.as_str(), v.as_str());
            }
            if let Some(b) = &body {
                request = request.body(b.clone());
            }
            let started = Instant::now();
            self.total_requests += 1;
            let response = match request.send().await {
                Ok(r) => r,
                Err(e) => {
                    let ms = started.elapsed().as_secs_f64() * 1000.0;
                    let failure = format!("raw transport failure: {e}");
                    self.audit.request(
                        &profile,
                        req.template,
                        &method,
                        &url,
                        0,
                        ms,
                        "",
                        &failure,
                        "template",
                        "probe",
                    );
                    let cause = format!("transport unavailable for {profile}: {e}");
                    self.failures.push(
                        json!({"template": req.template, "profile": profile, "reason": cause}),
                    );
                    return problem(cause, false);
                }
            };
            let status = response.status().as_u16();
            let mut response_headers = BTreeMap::new();
            for (k, v) in response.headers() {
                response_headers.insert(
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                );
            }
            let refused = response_headers
                .get("x-cxg-scope")
                .is_some_and(|v| v.eq_ignore_ascii_case("refused"));
            let bytes = response.bytes().await.unwrap_or_default();
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            if refused {
                let reason = format!(
                    "scope: {}",
                    String::from_utf8_lossy(&bytes[..bytes.len().min(300)]).trim()
                );
                self.audit.request(
                    &profile,
                    req.template,
                    &method,
                    &url,
                    0,
                    ms,
                    &reason,
                    "",
                    "template",
                    "probe",
                );
                return problem(reason, true);
            }
            self.settle(status, &response_headers);
            let bytes = &bytes[..bytes.len().min(BODY_CAP)];
            let text = String::from_utf8_lossy(bytes).into_owned();
            let sha = hex::encode(Sha256::digest(bytes));
            self.audit.request(
                &profile,
                req.template,
                &method,
                &url,
                status,
                ms,
                "",
                "",
                "template",
                "probe",
            );
            let class = self
                .classifier
                .classify(status, &response_headers, &text, &url);
            let key_headers: Map<String, Value> =
                merged.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
            let body_value = match (&body, &req.body) {
                (Some(_), Value::Null) => Value::Null,
                (Some(_), b) => b.clone(),
                (None, _) => Value::Null,
            };
            let request_id = self.next_request_id;
            self.next_request_id += 1;
            self.request_bodies.insert(
                request_id,
                kit_assertions::Exchange {
                    sent: sent_text(&url, &body_value),
                    received: text.chars().take(BODY_OBS_MAX_CHARS).collect(),
                },
            );
            self.observations.push(json!({
                "request_id": request_id,
                "profile": profile, "url": url, "status": status, "transport": "raw",
                "method": method,
                "request_key": request_key("raw", &method, &url, &body_value, &key_headers),
                "call_key": call_key("raw", &method, &url, &body_value, &key_headers),
                "redirected": false,
                "response_class": class.response_class, "response_reason": class.response_reason,
                "rate_limited": class.rate_limited,
                "path": url.split('?').next().unwrap_or_default(), "bytes": bytes.len(),
            }));
            if !text.is_empty() {
                let kept: String = text.chars().take(BODY_OBS_MAX_CHARS).collect();
                self.received.push(exchange::Received {
                    identity: profile.clone(),
                    channel: exchange::HTTP,
                    text: kept,
                    sha256: Some(sha.clone()),
                });
            }
            let body_json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            let result = json!({"request_id": request_id, "status": status, "headers": response_headers,
                "body_text": text, "body_json": body_json, "url": url,
                "redirected": hop > 0, "response_class": class.response_class,
                "rate_limited": class.rate_limited,
                "body_b64": base64::engine::general_purpose::STANDARD.encode(bytes),
                "body_sha256": sha, "content_length": bytes.len()});
            let location = response_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone());
            let Some(location) = location.filter(|_| [301, 302, 303, 307, 308].contains(&status))
            else {
                return result;
            };
            if limit == 0 {
                return result;
            }
            if hop == limit {
                let reason = format!("max_redirects={limit} exhausted");
                self.audit.request(
                    &profile,
                    req.template,
                    &method,
                    &url,
                    0,
                    0.0,
                    &reason,
                    "",
                    "template",
                    "probe",
                );
                return problem(format!("scope: {reason}"), true);
            }
            let Some(mut next) = url::Url::parse(&url)
                .ok()
                .and_then(|u| u.join(&location).ok())
            else {
                return result;
            };
            if ((status == 301 || status == 302) && method == "POST")
                || (status == 303 && method != "GET" && method != "HEAD")
            {
                method = "GET".into();
                body = None;
                merged.retain(|k, _| {
                    ![
                        "content-type",
                        "content-length",
                        "content-encoding",
                        "transfer-encoding",
                    ]
                    .contains(&k.to_lowercase().as_str())
                });
            }
            if origin(next.as_str()) != origin(&url) {
                let _ = next.set_username("");
                let _ = next.set_password(None);
                merged.retain(|k, _| {
                    ["accept", "accept-language", "content-type"]
                        .contains(&k.to_lowercase().as_str())
                });
            }
            url = next.to_string();
            hop += 1;
        }
    }

    /// `JsEngine._sqli_concrete_request`: substitute the engine-owned tokens into a spec's
    /// path, header values and body, giving (method, url, body, headers).
    fn sqli_concrete(
        &self,
        spec: &Value,
        replacements: &[(&str, String)],
    ) -> (String, String, Option<String>, Map<String, Value>) {
        let sub = |s: &str| {
            replacements
                .iter()
                .fold(s.to_string(), |out, (token, value)| {
                    out.replace(token, value)
                })
        };
        let method = spec
            .get("method")
            .filter(|m| triage::truthy(m))
            .map(py_str)
            .unwrap_or_else(|| "GET".into())
            .to_uppercase();
        let path = sub(&spec
            .get("path")
            .filter(|p| triage::truthy(p))
            .map(py_str)
            .unwrap_or_else(|| "/".into()));
        let full = resolve_http_url(&self.run.target, &path);
        let headers: Map<String, Value> = spec
            .get("headers")
            .and_then(Value::as_object)
            .map(|h| {
                h.iter()
                    .map(|(k, v)| (k.clone(), json!(sub(&py_str(v)))))
                    .collect()
            })
            .unwrap_or_default();
        let body = match spec.get("body") {
            None | Some(Value::Null) => None,
            Some(Value::String(b)) => Some(sub(b)),
            Some(other) => Some(sub(&py_json(other))),
        };
        (method, full, body, headers)
    }

    /// `JsEngine._oracle_request`: the request as measured, and its shape before substitution.
    fn sqli_request(&self, spec: &Value, method: &str, url: &str) -> Value {
        let (_, spec_url, _, _) = self.sqli_concrete(spec, &[]);
        json!({"method": method, "url": url, "spec_url": spec_url})
    }

    /// One oracle request over the identity's raw transport, timed here.
    async fn sqli_issue(
        &mut self,
        template: &str,
        idx: usize,
        concrete: (String, String, Option<String>, Map<String, Value>),
    ) -> std::result::Result<(f64, String, String, Value), String> {
        let (method, full, body, headers) = concrete;
        let fingerprint = format!(
            "{method} {full} {} {}",
            py_json(&Value::Object(headers.clone())),
            body.clone().unwrap_or_default()
        );
        let started = Instant::now();
        let result = self
            .raw(RawRequest {
                template,
                idx,
                method: &method,
                path: &full,
                body: body.map(Value::String).unwrap_or(Value::Null),
                headers,
                max_redirects: -1,
                multipart: Value::Null,
                operation: None,
            })
            .await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        if let Some(e) = result.get("error").filter(|e| triage::truthy(e)) {
            return Err(py_str(e));
        }
        let text = result["body_text"].as_str().unwrap_or_default().to_string();
        let identity = self.roster[idx].name.clone();
        Ok((ms, text, fingerprint, answer_of(&result, "", &identity)))
    }

    /// `random.randint(lo, hi)` from the system's random source.
    fn operand(lo: u64, hi: u64) -> u64 {
        let bytes = uuid::Uuid::new_v4().into_bytes();
        let n = u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8]));
        lo + n % (hi - lo + 1)
    }

    /// The timing oracle's three arms, sampled `TIMING_SAMPLES` times: baseline (the benign
    /// request), control (`__CXG_DELAY__` = 0) and inject (the engine's delay), decided by
    /// `sqli_oracle::evaluate_timing`. Shared by `cxg.sqli.timing` and `cxg.oracle.delay`;
    /// `Err` is the reason an arm could not be sampled, in the words of the oracle `name`d.
    async fn timing_arms(
        &mut self,
        template: &str,
        idx: usize,
        (baseline, inject): (&Value, &Value),
        name: &str,
        answers: &mut Vec<Value>,
        proof_request: &mut Value,
    ) -> std::result::Result<Value, String> {
        use sqli_oracle as so;
        let mut arms: Map<String, Value> = so::TIMING_ARMS
            .iter()
            .map(|a| (a.to_string(), json!([])))
            .collect();
        for _ in 0..so::TIMING_SAMPLES {
            for arm in so::TIMING_ARMS {
                let concrete = match arm {
                    so::ARM_BASELINE => self.sqli_concrete(baseline, &[]),
                    so::ARM_CONTROL => self.sqli_concrete(inject, &[(so::DELAY_TOKEN, "0".into())]),
                    _ => self.sqli_concrete(
                        inject,
                        &[(so::DELAY_TOKEN, format!("{:?}", so::TIMING_DELAY_SECONDS))],
                    ),
                };
                if arm == so::ARM_INJECT {
                    *proof_request = self.sqli_request(inject, &concrete.0, &concrete.1);
                }
                let (ms, _, _, answer) =
                    self.sqli_issue(template, idx, concrete)
                        .await
                        .map_err(|why| {
                            format!("the {name} oracle could not sample the {arm} arm: {why}")
                        })?;
                answers.push(with_arm(answer, arm));
                if let Some(Value::Array(a)) = arms.get_mut(arm) {
                    a.push(json!(ms));
                }
            }
        }
        Ok(so::evaluate_timing(&arms))
    }

    /// `JsEngine._build_sqli_router`: the three SQL-injection oracles. Every request is
    /// issued and timed here; the decision is `sqli_oracle`'s, and every record is kept.
    async fn sqli(&mut self, template: &str, idx: usize, op: &str, args: &Value) -> Value {
        use sqli_oracle as so;
        let name = self.roster[idx].name.clone();
        self.actors.push(name);
        let spec = |k: &str| {
            args.get(k)
                .filter(|v| triage::truthy(v))
                .cloned()
                .unwrap_or(json!({}))
        };
        let mut proof_request = json!({});
        // What the app answered to every request the oracle sent (docs/verdict-record.md,
        // "Refuting an injection test").
        let mut answers: Vec<Value> = Vec::new();
        let record = match op {
            "timing" => {
                let (baseline, inject) = (spec("baseline"), spec("inject"));
                self.timing_arms(
                    template,
                    idx,
                    (&baseline, &inject),
                    "timing",
                    &mut answers,
                    &mut proof_request,
                )
                .await
                .unwrap_or_else(|why| {
                    json!({"oracle": "time_blind", "observed": false, "unsupported": true,
                        "reason": why})
                })
            }
            "extract" => {
                let (inject, control) = (spec("inject"), spec("control"));
                let a = Self::operand(so::EXTRACTION_OPERAND_MIN, so::EXTRACTION_OPERAND_MAX);
                let b = Self::operand(so::EXTRACTION_OPERAND_MIN, so::EXTRACTION_OPERAND_MAX);
                let marker = so::extraction_marker(a, b);
                let concrete = self.sqli_concrete(
                    &inject,
                    &[
                        (so::OPERAND_A_TOKEN, a.to_string()),
                        (so::OPERAND_B_TOKEN, b.to_string()),
                    ],
                );
                proof_request = self.sqli_request(&inject, &concrete.0, &concrete.1);
                match self.sqli_issue(template, idx, concrete).await {
                    Err(why) => {
                        json!({"oracle": "error_based_extraction", "observed": false, "unsupported": true,
                        "reason": format!("the extraction oracle could not send the injection request: {why}")})
                    }
                    Ok((_, inject_body, fingerprint, answer)) => {
                        answers.push(with_arm(answer, "inject"));
                        let concrete = self.sqli_concrete(&control, &[]);
                        match self.sqli_issue(template, idx, concrete).await {
                            Err(why) => {
                                json!({"oracle": "error_based_extraction", "observed": false, "unsupported": true,
                                "reason": format!("the extraction oracle could not send the control request: {why}")})
                            }
                            Ok((_, control_body, _, answer)) => {
                                answers.push(with_arm(answer, "control"));
                                so::evaluate_extraction(
                                    &inject_body,
                                    &control_body,
                                    &marker,
                                    &fingerprint,
                                )
                            }
                        }
                    }
                }
            }
            "boolean" => {
                let inject = spec("inject");
                let n = Self::operand(so::BOOLEAN_OPERAND_MIN, so::BOOLEAN_OPERAND_MAX);
                let mut m = Self::operand(so::BOOLEAN_OPERAND_MIN, so::BOOLEAN_OPERAND_MAX);
                while m == n {
                    m = Self::operand(so::BOOLEAN_OPERAND_MIN, so::BOOLEAN_OPERAND_MAX);
                }
                let (true_cond, false_cond) = so::boolean_conditions(n, m);
                let mut bodies: (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
                let mut failed = None;
                'samples: for _ in 0..so::BOOLEAN_SAMPLES {
                    for (arm, cond) in [
                        (so::BOOLEAN_ARM_TRUE, &true_cond),
                        (so::BOOLEAN_ARM_FALSE, &false_cond),
                    ] {
                        let concrete =
                            self.sqli_concrete(&inject, &[(so::BOOLEAN_COND_TOKEN, cond.clone())]);
                        if arm == so::BOOLEAN_ARM_TRUE {
                            proof_request = self.sqli_request(&inject, &concrete.0, &concrete.1);
                        }
                        match self.sqli_issue(template, idx, concrete).await {
                            Ok((_, body, _, answer)) => {
                                answers.push(with_arm(answer, arm));
                                if arm == so::BOOLEAN_ARM_TRUE {
                                    bodies.0.push(body);
                                } else {
                                    bodies.1.push(body);
                                }
                            }
                            Err(why) => {
                                failed = Some(
                                    json!({"oracle": "boolean_blind", "observed": false, "unsupported": true,
                                    "reason": format!("the boolean oracle could not sample the {arm} arm: {why}")}),
                                );
                                break 'samples;
                            }
                        }
                    }
                }
                failed.unwrap_or_else(|| {
                    so::evaluate_boolean(
                        &bodies.0,
                        &bodies.1,
                        &true_cond,
                        &false_cond,
                        &[n.to_string(), m.to_string()],
                    )
                })
            }
            other => {
                return json!({"error": format!("unknown sqli operation {} (expected timing, extract or boolean)", triage::py_repr(other))})
            }
        };
        let mut record = record;
        record["answers"] = json!(answers);
        let mut kept = record.clone();
        kept["request"] = proof_request;
        self.sqli_observations.push(kept);
        record
    }

    /// One class-oracle request over the identity's raw transport: the response, with the
    /// request fingerprint the marker and content oracles test for reflection, or why the
    /// request did not complete (`_why`: the scope refusal or the transport error).
    async fn oracle_issue(
        &mut self,
        template: &str,
        idx: usize,
        concrete: (String, String, Option<String>, Map<String, Value>),
        max_redirects: i64,
    ) -> std::result::Result<Value, String> {
        let (method, full, body, headers) = concrete;
        let fingerprint = format!(
            "{method} {full} {} {}",
            py_json(&Value::Object(headers.clone())),
            body.clone().unwrap_or_default()
        );
        let mut result = self
            .raw(RawRequest {
                template,
                idx,
                method: &method,
                path: &full,
                body: body.map(Value::String).unwrap_or(Value::Null),
                headers,
                max_redirects,
                multipart: Value::Null,
                operation: None,
            })
            .await;
        if result.get("error").is_some_and(triage::truthy) {
            let why = ["blocked_reason", "reason", "error"]
                .iter()
                .find_map(|k| result.get(*k).filter(|v| triage::truthy(v)).map(py_str))
                .unwrap_or_else(|| "unknown".into());
            return Err(why);
        }
        result["fingerprint"] = json!(fingerprint);
        Ok(result)
    }

    /// `JsEngine._build_race_router`'s `run`: the batch is held to scope, carries each leg's
    /// identity, and is fired by the engine (`race::fire`); then the engine reads the
    /// declared invariant back from the application's own state.
    // @comment -- "The readback is issued by the engine as the batch identity after the batch, and the invariant value is read out of its response here, so a kit can name the request and the field but can never supply the value that proves a double-spend."
    // @comment -- "A batch is capped at RACE_MAX_BATCH requests: the scope budgets cap totals and cannot express simultaneity, and an unbounded batch is a denial-of-service aimed at the operator's own target."
    /// `bridge._oast_poll`: ask the canary for callbacks naming `label`, recording the poll
    /// whether or not cxg can read the canary.
    async fn oast_poll(
        &mut self,
        template: &str,
        caller: usize,
        label: &Value,
        timeout_ms: &Value,
    ) -> Value {
        let safe = oast::bridge_label(label);
        let timeout_s = pyfmt::float_of(timeout_ms)
            .filter(|t| t.is_finite())
            .map_or(0.0, |ms| (ms.max(0.0) / 1000.0).min(oast::POLL_MAX_SECONDS));
        let identity = self.roster[caller].name.clone();
        let pollable = self.oast.as_ref().is_some_and(|s| s.pollable);
        let mut record = json!({"label": safe, "timeout_s": timeout_s, "template_id": template,
            "identity": identity, "pollable": pollable, "interactions": [], "error": ""});
        let mut interactions = Vec::new();
        if pollable {
            let started = Instant::now();
            if let Some(session) = self.oast.as_mut() {
                interactions = session
                    .poll(&safe, Duration::from_secs_f64(timeout_s))
                    .await
                    .iter()
                    .map(oast::Interaction::to_value)
                    .collect();
            }
            let ms = (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
            record["interactions"] = json!(interactions);
            record["duration_ms"] = json!(ms);
            record["waited_s"] = json!(ms / 1000.0);
            let canary = self.oast.as_ref().map_or("external", |s| s.kind());
            record["canary"] = json!(canary);
            record["delivered"] = json!(self.canary_deliveries(&safe));
            if interactions.is_empty() && canary == "listener" {
                record["control"] = self.oast_control(template, &identity).await;
            }
            self.actors.push(identity.clone());
            let url = format!(
                "oast://{safe}.{}",
                if self.oast_host.is_empty() {
                    "unset"
                } else {
                    &self.oast_host
                }
            );
            self.audit.request(
                &identity,
                template,
                "OAST_POLL",
                &url,
                if interactions.is_empty() { 204 } else { 200 },
                ms,
                "",
                "",
                "template",
                "probe",
            );
        }
        self.oast_observations.push(record);
        Value::Array(interactions)
    }

    /// The requests this kit sent so far whose URL or body carries the URL planted for
    /// `label`, as the app answered them.
    fn canary_deliveries(&self, label: &str) -> Vec<Value> {
        let Some(session) = self.oast.as_ref() else {
            return Vec::new();
        };
        self.observations
            .iter()
            .filter(|o| {
                o.get("request_id")
                    .and_then(Value::as_u64)
                    .and_then(|id| self.request_bodies.get(&id))
                    .is_some_and(|x| session.carries(&x.sent, label))
            })
            .map(|o| {
                json!({"arm": "delivery", "status": o.get("status").cloned().unwrap_or(json!(0)),
                "redirected": o.get("redirected").cloned().unwrap_or(Value::Bool(true)),
                "response_class": o.get("response_class").cloned().unwrap_or(json!("")),
                "rate_limited": o.get("rate_limited").cloned().unwrap_or(Value::Bool(true)),
                "identity": o.get("profile").cloned().unwrap_or(Value::Null),
                "origin": o.get("url").and_then(Value::as_str).map_or(Value::Null, |u| {
                    origin_label(u).map_or(Value::Null, Value::from)
                })})
            })
            .collect()
    }

    /// After a poll that read nothing, cxg calls its own listener under a fresh label and
    /// reads that call back, so a silent poll is known to have had a live listener behind it.
    // @comment -- "The control request goes from cxg to its own listener, never to the target, so it is not held to the target's scope; it carries a label only cxg knows, and its answer is read back through the same poll the kit's label was."
    async fn oast_control(&mut self, template: &str, identity: &str) -> Value {
        let label = oast::normalize_label(&format!(
            "cxgctl-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let Some(url) = self.oast.as_ref().map(|s| s.planted_url(&label)) else {
            return Value::Null;
        };
        let started = Instant::now();
        let sent = match reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
        {
            Ok(client) => client.get(&url).send().await.is_ok(),
            Err(_) => false,
        };
        let mut received = false;
        if let Some(session) = self.oast.as_mut() {
            received = !session
                .poll(&label, Duration::from_secs(3))
                .await
                .is_empty();
        }
        let ms = (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
        self.audit.request(
            identity,
            template,
            "OAST_CONTROL",
            &url,
            if received { 200 } else { 204 },
            ms,
            "",
            if sent { "" } else { "control request failed" },
            "engine",
            "oast_control",
        );
        json!({"label": label, "sent": sent, "received": received})
    }

    /// `bridge._oast_redirect`: stage a redirect on the listener and return its URL.
    fn oast_redirect(
        &mut self,
        template: &str,
        caller: usize,
        label: &Value,
        location: &Value,
        status: &Value,
    ) -> std::result::Result<Value, String> {
        let Some(session) = self.oast.as_ref().filter(|s| s.redirect_available()) else {
            return Ok(Value::Null);
        };
        let staged = session.redirect(&oast::bridge_label(label), location, status)?;
        if staged.is_empty() {
            return Ok(Value::Null);
        }
        let identity = self.roster[caller].name.clone();
        let mut record = staged.clone();
        record.insert("kind".into(), json!("redirect"));
        record.insert("pollable".into(), json!(session.pollable));
        record.insert("template_id".into(), json!(template));
        record.insert("identity".into(), json!(identity));
        record.insert("interactions".into(), json!([]));
        self.oast_observations.push(Value::Object(record));
        let url = staged["redirect_url"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        self.actors.push(identity.clone());
        self.audit.request(
            &identity,
            template,
            "OAST_REDIRECT",
            &url,
            staged["status"].as_u64().unwrap_or_default() as u16,
            0.0,
            "",
            "",
            "template",
            "probe",
        );
        Ok(json!(url))
    }

    /// `cxg.oast.reply`: stage what the listener answers under a label.
    fn oast_reply(
        &mut self,
        template: &str,
        caller: usize,
        label: &Value,
        spec: &Value,
    ) -> std::result::Result<Value, String> {
        let Some(session) = self.oast.as_ref().filter(|s| s.redirect_available()) else {
            return Ok(Value::Null);
        };
        let label = oast::bridge_label(label);
        let (staged, secret) = session.reply(&label, spec)?;
        if staged.is_empty() {
            return Ok(Value::Null);
        }
        if let Some(secret) = secret {
            self.minted_secrets.push((label.clone(), secret));
        }
        let identity = self.roster[caller].name.clone();
        let mut record = staged.clone();
        record.insert("kind".into(), json!("reply"));
        record.insert("pollable".into(), json!(session.pollable));
        record.insert("template_id".into(), json!(template));
        record.insert("identity".into(), json!(identity));
        record.insert("interactions".into(), json!([]));
        self.oast_observations.push(Value::Object(record));
        self.audit.write(json!({"_event": "oast_reply", "ts": now(), "template_id": template,
            "label": label, "status": staged.get("status"), "secret_minted": staged.get("secret_minted")}));
        Ok(Value::Object(staged))
    }

    /// `cxg.cli.run`: run the program target once and record how it ended.
    async fn cli_run(
        &mut self,
        template: &str,
        caller: usize,
        args: &Value,
    ) -> std::result::Result<Value, String> {
        let (Some(prog), Some(home)) = (
            self.run.program.clone().filter(|p| p.android.is_none()),
            self.program_home.clone(),
        ) else {
            return Err(format!(
                "cxg.cli.run drives a program target (cli://<binary>); this run's target is {}",
                self.run.target
            ));
        };
        let strings = |v: &Value, what: &str| -> std::result::Result<Vec<String>, String> {
            match v {
                Value::Array(items) => items
                    .iter()
                    .map(|i| {
                        i.as_str()
                            .map(str::to_string)
                            .ok_or_else(|| format!("cxg.cli.run: {what} must be strings"))
                    })
                    .collect(),
                _ => Err(format!("cxg.cli.run: {what} must be an array of strings")),
            }
        };
        let argv = match &args["args"] {
            Value::Null => prog.argv.clone(),
            v => strings(v, "args")?,
        };
        let stdin: Vec<u8> = match (&args["stdin"], &args["stdinFile"]) {
            (Value::String(text), _) => text.as_bytes().to_vec(),
            (Value::Null, Value::Bool(true)) => match &prog.stdin_file {
                Some(path) => {
                    std::fs::read(path).map_err(|e| format!("cxg.cli.run: --stdin-file: {e}"))?
                }
                None => return Err(
                    "cxg.cli.run: stdinFile asks for the run's --stdin-file, and none was given"
                        .into(),
                ),
            },
            (Value::Null, _) => Vec::new(),
            _ => return Err("cxg.cli.run: stdin must be a string".into()),
        };
        let mut env = Vec::new();
        match &args["env"] {
            Value::Null => {}
            Value::Object(map) => {
                for (k, v) in map {
                    let Some(v) = v.as_str() else {
                        return Err("cxg.cli.run: env values must be strings".into());
                    };
                    if k.is_empty() || k.contains('=') || k.contains('\0') {
                        return Err(format!(
                            "cxg.cli.run: env name {k:?} is not a variable name"
                        ));
                    }
                    env.push((k.clone(), v.to_string()));
                }
            }
            _ => return Err("cxg.cli.run: env must be an object".into()),
        }
        let ceiling = self.run.template_timeout;
        let timeout =
            match pyfmt::float_of(&args["timeoutMs"]).filter(|t| t.is_finite() && *t > 0.0) {
                Some(ms) => Duration::from_secs_f64(ms / 1000.0).min(ceiling),
                None => program::DEFAULT_TIMEOUT.min(ceiling),
            };
        // @comment -- "A program runs as the operator's own user and carries no identity's session of its own. It counts for an identity only where the kit wrote __CXG_TOKEN__, which cxg replaces with that identity's bearer token on the way in; crediting a tokenless run to the identity that asked for it would let two runs that print what the program prints to anyone prove a cross-identity leak. The kit's own text is what is audited, recorded and returned."
        let placeholder = ws::TOKEN_PLACEHOLDER;
        let wants_token = argv.iter().any(|a| a.contains(placeholder))
            || env.iter().any(|(_, v)| v.contains(placeholder))
            || stdin
                .windows(placeholder.len())
                .any(|w| w == placeholder.as_bytes());
        let token = bearer_of(&self.roster[caller].headers(&self.run.target));
        if wants_token && token.is_none() {
            return Err(format!(
                "cxg.cli.run: identity {} has no bearer token to put in place of {placeholder}",
                self.roster[caller].name
            ));
        }
        let identity = self.credited(caller, wants_token);
        let expand = |text: &str| match &token {
            Some(t) => text.replace(placeholder, t),
            None => text.to_string(),
        };
        let call = self.process_observations.len() + 1;
        let outcome = program::run(
            &prog,
            &home,
            program::RunRequest {
                argv: argv.iter().map(|a| expand(a)).collect(),
                stdin: match &token {
                    Some(t) => socket::replace_bytes(&stdin, placeholder.as_bytes(), t.as_bytes()),
                    None => stdin.clone(),
                },
                env: env.iter().map(|(k, v)| (k.clone(), expand(v))).collect(),
                timeout,
            },
        )
        .await;
        *self.exchanges.entry(exchange::CLI).or_default() += 1;
        if let Some(error) = &outcome.spawn_error {
            self.audit.write(
                json!({"_event": "cli_run", "ts": now(), "template_id": template,
                "call": call, "program": prog.path, "error": error}),
            );
            return Err(error.clone());
        }
        // A token the program echoes goes back to being the placeholder: it reaches no kit,
        // report or audit row.
        let hide = |text: String| match &token {
            Some(t) => text.replace(t.as_str(), placeholder),
            None => text,
        };
        let stdout = hide(String::from_utf8_lossy(&outcome.stdout).into_owned());
        let stderr = hide(String::from_utf8_lossy(&outcome.stderr).into_owned());
        let stdin_text = String::from_utf8_lossy(&stdin).into_owned();
        let mut inputs: Vec<&str> = argv.iter().map(String::as_str).collect();
        inputs.push(&stdin_text);
        inputs.extend(env.iter().map(|(_, v)| v.as_str()));
        let sanitizer = program::sanitizer_report(&stderr, &inputs);
        let signal_name = outcome.signal.and_then(program::signal_name);
        let observation = json!({
            "call": call,
            "template_id": template,
            "identity": identity,
            "argv": argv,
            "stdin_sha256": program::sha256_hex(&stdin),
            "exit_code": outcome.exit_code,
            "signal": outcome.signal,
            "signal_name": signal_name,
            "memory_fault": outcome.signal.is_some_and(program::is_memory_fault),
            "sanitizer": sanitizer.as_ref().map(|(rt, line)| json!({"runtime": rt, "line": line})),
            "timed_out": outcome.timed_out,
            "timeout_ms": timeout.as_millis() as u64,
            "duration_ms": outcome.duration_ms,
            "stdout_bytes": outcome.stdout_total,
            "stderr_bytes": outcome.stderr_total,
            "stdout_sha256": program::sha256_hex(&outcome.stdout),
            "stderr_sha256": program::sha256_hex(&outcome.stderr),
        });
        let mut audit = observation.clone();
        audit["_event"] = json!("cli_run");
        audit["ts"] = json!(now());
        audit["program"] = json!(prog.path);
        self.audit.write(audit);
        self.process_observations.push(observation);
        if identity != exchange::NO_IDENTITY {
            self.actors.push(identity.clone());
        }
        for (bytes, text) in [(&outcome.stdout, &stdout), (&outcome.stderr, &stderr)] {
            if !bytes.is_empty() {
                self.received.push(exchange::Received {
                    identity: identity.clone(),
                    channel: exchange::CLI,
                    text: text.chars().take(BODY_OBS_MAX_CHARS).collect(),
                    sha256: Some(program::sha256_hex(bytes)),
                });
            }
        }
        Ok(json!({
            "call": call,
            "exit_code": outcome.exit_code,
            "signal": signal_name.map(Value::from).or(outcome.signal.map(Value::from)).unwrap_or(Value::Null),
            "timed_out": outcome.timed_out,
            "duration_ms": outcome.duration_ms,
            "stdout": self.mask_minted(&stdout),
            "stderr": self.mask_minted(&stderr),
            "sanitizer": sanitizer.map(|(rt, _)| rt),
        }))
    }

    /// Stop every desktop app instance the last kit started.
    async fn stop_apps(&mut self) {
        for (_, instance) in self.apps.drain() {
            instance.stop().await;
        }
        // @comment -- "an Android app's own data is put back as it was before the kit, so no identity's session stays in the device's copy of the app; a failure to put it back is recorded, never hidden"
        if let Some(lease) = self.android_lease.take() {
            let (serial, package) = (lease.device.serial.clone(), lease.package.clone());
            let mut row = json!({"_event": "app_restore", "ts": now(), "serial": serial,
                "package": package});
            if let Err(e) = lease.release().await {
                row["error"] = json!(e);
            }
            self.audit.write(row);
        }
    }

    /// Launch an Android app as the identity whose copy is `dir`. A device runs one process per
    /// package, so the identity live before it is stopped first; and the first launch of a
    /// kit reads out what the app held, to put back when the kit ends.
    // @comment -- "one live identity per device: every other identity's instance is stopped before this one's data is written, so two identities never share the app's process or its data"
    async fn launch_android(
        &mut self,
        android_app: &android::App,
        dir: &Path,
    ) -> std::result::Result<app::Instance, String> {
        for (_, other) in self.apps.drain() {
            other.stop().await;
        }
        let via = match &self.android_lease {
            Some(lease) => lease.via,
            None => {
                let lease =
                    android::Lease::take(android_app.device.clone(), &android_app.package).await?;
                let via = lease.via;
                self.android_lease = Some(lease);
                via
            }
        };
        app::launch_android(android_app, via, dir).await
    }

    /// The Android app this run targets and the device copy cxg holds of it, or why a call
    /// that reaches into it cannot run now.
    fn held_android(&self, primitive: &str) -> std::result::Result<android::App, String> {
        let Some(app) = self.run.program.as_ref().and_then(|p| p.android.clone()) else {
            return Err(format!(
                "{primitive} reaches an Android app (android://<serial>/<package>); this run's target is {}",
                self.run.target
            ));
        };
        if self.android_lease.is_none() {
            return Err(format!(
                "{primitive} reaches the app only while cxg holds it: launch it first as the identity whose state it should hold, with cxg.app.evaluateAs"
            ));
        }
        Ok(app)
    }

    /// The identity whose data the Android app holds now: the one live instance.
    fn android_state(&self) -> String {
        self.apps
            .keys()
            .next()
            .map(|i| self.roster[*i].name.clone())
            .unwrap_or_else(|| "(stopped)".into())
    }

    /// `cxg.app.probe(request)`: one call by cxg's probe app to an exported component of the
    /// Android app under test: a content provider query, or an activity (for its result) or a
    /// service started with an intent. What comes back is credited by the engine, never the
    /// kit: to the run's anonymous identity, because the probe holds no profile's credential,
    /// and to no identity when the run has none.
    // @comment -- "The probe is cxg's own app, with no permission and no credential, so what it receives belongs to the run's anonymous identity: the engine chooses that, the kit has no say, and the audit row names it. Without an anonymous identity in the run it is credited to no identity and can never be one side of a cross-identity proof."
    // @comment -- "Every call is scoped to the target's package twice, by cxg before it is sent and by the probe before it calls, and only runs while cxg holds the app seeded as an identity, so the probe never reads the operator's own copy of the app."
    async fn app_probe(
        &mut self,
        template: &str,
        args: &Value,
    ) -> std::result::Result<Value, String> {
        let app = self.held_android("cxg.app.probe")?;
        let package = app.package.clone();
        let Some(spec) = args.as_object() else {
            return Err("cxg.app.probe(request): request must be an object".into());
        };
        let kinds: Vec<&str> = ["query", "activity", "service"]
            .into_iter()
            .filter(|k| spec.contains_key(*k))
            .collect();
        let [kind] = kinds[..] else {
            return Err("cxg.app.probe(request): name exactly one of query (a content:// URI), activity or service (a component)".into());
        };
        let mut request = json!({"scope": package, "op": kind});
        let text = |k: &str| spec.get(k).filter(|v| !v.is_null());
        if kind == "query" {
            let Some(uri) = spec["query"]
                .as_str()
                .filter(|u| u.starts_with("content://"))
            else {
                return Err("cxg.app.probe: query must be a content:// URI".into());
            };
            request["uri"] = json!(uri);
            for k in ["projection", "selection", "selectionArgs", "sortOrder"] {
                if let Some(v) = text(k) {
                    request[k] = v.clone();
                }
            }
        } else {
            let Some(given) = spec[kind].as_str().filter(|c| !c.trim().is_empty()) else {
                return Err(format!("cxg.app.probe: {kind} must be a component, <package>/<class> or a class of the target"));
            };
            let component = if given.contains('/') {
                given.to_string()
            } else {
                format!("{package}/{given}")
            };
            if component.split('/').next() != Some(package.as_str()) {
                return Err(format!(
                    "cxg.app.probe: {component} is not a component of the target {package}"
                ));
            }
            request["component"] = json!(component);
            for k in ["action", "data", "extras", "timeoutMs"] {
                if let Some(v) = text(k) {
                    request[k] = v.clone();
                }
            }
        }
        let anonymous = self.roster.iter().position(|m| m.anonymous);
        let identity = match anonymous {
            Some(i) => self.credited(i, false),
            None => exchange::NO_IDENTITY.to_string(),
        };
        let state = self.android_state();
        let failed = |error: String, identity: &str| {
            json!({"ok": false, "dispatch_failed": true, "error": error, "identity": identity,
                "via": "probe"})
        };
        if self.android_probe.is_none() {
            let device = app.device.clone();
            match android::Probe::install(device).await {
                Ok(probe) => {
                    self.audit
                        .write(json!({"_event": "probe_install", "ts": now(),
                        "template_id": template, "serial": probe.device.serial,
                        "package": android::PROBE_PACKAGE, "sha256": probe.sha256,
                        "uid": probe.uid, "installed": probe.installed_by_cxg}));
                    self.android_probe = Some(probe);
                }
                Err(e) => {
                    self.audit
                        .write(json!({"_event": "probe_install", "ts": now(),
                        "template_id": template, "serial": app.device.serial,
                        "package": android::PROBE_PACKAGE, "error": e}));
                    return Ok(failed(e, &identity));
                }
            }
        }
        let probe = self.android_probe.as_ref().expect("installed above");
        let probe_uid = probe.uid;
        let started = Instant::now();
        let called = probe.call(&request).await;
        let ms = started.elapsed().as_millis() as u64;
        *self.exchanges.entry(exchange::APP_PROBE).or_default() += 1;
        let mut row = json!({"_event": "app_probe", "ts": now(), "template_id": template,
            "identity": identity, "target_state": state, "op": kind, "probe_uid": probe_uid,
            "duration_ms": ms});
        for k in ["uri", "component"] {
            if !request[k].is_null() {
                row[k] = request[k].clone();
            }
        }
        let reply = match called {
            Err(e) => {
                row["error"] = json!(e);
                self.audit.write(row);
                return Ok(failed(e, &identity));
            }
            Ok(reply) => reply,
        };
        let reached = reply["reached"] == true;
        let ok = reply["ok"] == true;
        row["reached"] = json!(reached);
        row["ok"] = json!(ok);
        if reply["denied"] == true {
            row["denied"] = json!(true);
        }
        let mut out = json!({"ok": ok, "reached": reached, "identity": identity, "via": "probe",
            "target_state": state});
        for k in [
            "denied",
            "error",
            "columns",
            "rows",
            "truncated",
            "started",
            "result",
            "note",
        ] {
            if !reply[k].is_null() {
                out[k] = reply[k].clone();
            }
        }
        // What the component handed back: the rows of a query, or an activity's result.
        let data = match kind {
            "query" => reply.get("rows").filter(|r| ok && r.is_array()),
            _ => reply.get("result").filter(|r| ok && r.is_object()),
        };
        if reached && identity != exchange::NO_IDENTITY {
            self.actors.push(identity.clone());
        }
        if let Some(data) = data {
            let text = data.to_string();
            let sha = program::sha256_hex(text.as_bytes());
            row["received_sha256"] = json!(sha);
            self.received.push(exchange::Received {
                identity: identity.clone(),
                channel: exchange::APP_PROBE,
                text: text.chars().take(BODY_OBS_MAX_CHARS).collect(),
                sha256: Some(sha),
            });
        }
        self.audit.write(row);
        if !self.minted_secrets.is_empty() {
            out = serde_json::from_str(&self.mask_minted(&out.to_string())).unwrap_or(out);
        }
        Ok(out)
    }

    /// `cxg.app.storage()`: cxg reads the Android app's private data as it is now and looks
    /// for every marker this template minted. Only where each was found goes back to the kit
    /// and the finding; no file's content does.
    // @comment -- "The marker is cxg's own random value, and the read is the engine's own, through run-as or root, of the app's private directory: a kit can neither plant the value without the app taking it in nor report a file cxg did not read. A copy in the WebView's own store is recorded apart, because a page's script, and so the kit, can write there directly."
    async fn app_storage(&mut self, template: &str) -> std::result::Result<Value, String> {
        let app = self.held_android("cxg.app.storage")?;
        let lease = self
            .android_lease
            .as_ref()
            .expect("held_android checked the lease");
        let (device, via) = (lease.device.clone(), lease.via);
        let state = self.android_state();
        let tar = device.backup(&app.package, via).await;
        let mut row = json!({"_event": "app_storage", "ts": now(), "template_id": template,
            "package": app.package, "target_state": state, "via": via.as_str()});
        let tar = match tar {
            Ok(t) => t,
            Err(e) => {
                row["error"] = json!(e);
                self.audit.write(row);
                return Ok(json!({"ok": false, "dispatch_failed": true, "error": e}));
            }
        };
        let files = android::unpack(&tar);
        let mut found = Vec::new();
        for m in self.markers.iter().filter(|m| m.template == template) {
            for (path, bytes) in &files {
                if marker::returned(&m.value, &String::from_utf8_lossy(bytes)) {
                    let mut record = android::stored_marker_record(path, bytes, &m.label);
                    record["sent"] = json!(m.sent);
                    record["planted_via"] = json!(m.sent_by);
                    found.push(record);
                }
            }
        }
        row["files_read"] = json!(files.len());
        row["found"] = json!(found
            .iter()
            .map(|f| json!({"path": f["path"], "label": f["label"]}))
            .collect::<Vec<_>>());
        self.audit.write(row);
        self.storage_reads.push(template.to_string());
        for f in &found {
            let mut stamped = f.clone();
            stamped["template_id"] = json!(template);
            stamped["target_state"] = json!(state);
            self.stored_markers.push(stamped);
        }
        Ok(json!({"ok": true, "files": files.len(), "found": found
            .iter()
            .map(|f| json!({"path": f["path"], "label": f["label"], "webview_store": f["webview_store"]}))
            .collect::<Vec<_>>()}))
    }

    /// Take cxg's probe app off the device when cxg installed it; once, when the run ends.
    async fn remove_probe(&mut self) {
        if let Some(probe) = self.android_probe.take() {
            let mut row = json!({"_event": "probe_remove", "ts": now(),
                "serial": probe.device.serial, "package": android::PROBE_PACKAGE});
            match probe.remove().await {
                Ok(removed) => row["removed"] = json!(removed),
                Err(e) => row["error"] = json!(e),
            }
            self.audit.write(row);
        }
    }

    /// `cxg.app.evaluate`: evaluate an expression in the desktop app's window as the identity
    /// at `idx`, starting that identity's instance on first use. The app's answer is returned
    /// in an envelope, never raised: `reached` is set only when the app itself answered.
    // @comment -- "An instance counts for an identity only when it runs with a copy of that identity's own app data directory, which is where a desktop app keeps its session. An identity with none runs a fresh, empty directory and its answers belong to no identity, so two sessionless windows that show the same public data prove nothing."
    async fn app_evaluate(
        &mut self,
        template: &str,
        idx: usize,
        args: &Value,
    ) -> std::result::Result<Value, String> {
        let (Some(prog), Some(home)) = (self.run.program.clone(), self.program_home.clone()) else {
            return Err(format!(
                "cxg.app drives a desktop app target (cli://<binary>) or an Android app (android://<serial>/<package>); this run's target is {}",
                self.run.target
            ));
        };
        let Some(expression) = args["expression"].as_str().filter(|e| !e.trim().is_empty()) else {
            return Err("cxg.app.evaluate: expression must be a non-empty string".into());
        };
        let ceiling = self.run.template_timeout;
        let timeout =
            match pyfmt::float_of(&args["timeoutMs"]).filter(|t| t.is_finite() && *t > 0.0) {
                Some(ms) => Duration::from_secs_f64(ms / 1000.0).min(ceiling),
                None => app::DEFAULT_TIMEOUT.min(ceiling),
            };
        let member_dir = self.roster[idx]
            .store
            .as_ref()
            .and_then(|p| p.user_data_dir.clone());
        let carried = member_dir.is_some();
        let identity = self.credited(idx, carried);
        let started = Instant::now();
        let dispatch_failed = |error: String| json!({"ok": false, "dispatch_failed": true, "error": error, "identity": identity});
        if !self.apps.contains_key(&idx) {
            let safe: String = self.roster[idx]
                .name
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            let dir = home.join(format!("app-data-{idx}-{safe}"));
            let prepared = match &member_dir {
                Some(source) => app::seed(source, &dir).map_err(|e| {
                    format!(
                        "could not copy {}'s app data directory: {e}",
                        self.roster[idx].name
                    )
                }),
                None => app::restrict(&dir)
                    .map_err(|e| format!("could not make {}: {e}", dir.display())),
            };
            if let Err(e) = prepared {
                return Ok(dispatch_failed(e));
            }
            let launched = match &prog.android {
                None => app::launch(&prog, &home, &dir).await,
                Some(android_app) => self.launch_android(android_app, &dir).await,
            };
            let program_name = match &prog.android {
                Some(_) => json!(prog.target()),
                None => json!(prog.path),
            };
            match launched {
                Ok(instance) => {
                    let mut row = json!({"_event": "app_launch", "ts": now(),
                        "template_id": template, "identity": identity, "program": program_name,
                        "seeded": carried, "via": instance.via()});
                    if let Some(via) = instance.seeded_via() {
                        row["seeded_via"] = json!(via);
                    }
                    self.audit.write(row);
                    self.apps.insert(idx, instance);
                }
                Err(e) => {
                    self.audit.write(json!({"_event": "app_launch", "ts": now(),
                        "template_id": template, "identity": identity, "program": program_name,
                        "error": e}));
                    return Ok(dispatch_failed(e));
                }
            }
        }
        *self.exchanges.entry(exchange::APP).or_default() += 1;
        let via = self.apps[&idx].via();
        let evaluated = self.apps[&idx].evaluate(expression, timeout).await;
        let ms = started.elapsed().as_millis() as u64;
        let mut row = json!({"_event": "app_evaluate", "ts": now(), "template_id": template,
            "identity": identity, "expression": expression, "duration_ms": ms});
        let out = match evaluated {
            Err(e) => {
                row["error"] = json!(e);
                dispatch_failed(e)
            }
            Ok(app::Evaluated::Threw(error)) => {
                row["threw"] = json!(error);
                // @comment -- "an app that throws for an identity answered as that identity, the way a 403 is an answer: the identity took part, and what it threw is never counted as data it received"
                if identity != exchange::NO_IDENTITY {
                    self.actors.push(identity.clone());
                }
                json!({"ok": false, "reached": true, "error": self.mask_minted(&error),
                    "identity": identity, "via": via})
            }
            Ok(app::Evaluated::Value(value)) => {
                let text = app::value_text(&value);
                let sha = program::sha256_hex(text.as_bytes());
                row["value_sha256"] = json!(sha);
                if identity != exchange::NO_IDENTITY {
                    self.actors.push(identity.clone());
                }
                if !text.is_empty() {
                    self.received.push(exchange::Received {
                        identity: identity.clone(),
                        channel: exchange::APP,
                        text: text.chars().take(BODY_OBS_MAX_CHARS).collect(),
                        sha256: Some(sha),
                    });
                }
                let shown = if self.minted_secrets.is_empty() {
                    value
                } else {
                    serde_json::from_str(&self.mask_minted(&value.to_string())).unwrap_or(value)
                };
                json!({"ok": true, "reached": true, "value": shown, "identity": identity,
                    "via": via})
            }
        };
        self.audit.write(row);
        Ok(out)
    }

    /// `cxg.ssh`: run a command on an SSH server as `idx`. What the command printed is
    /// recorded as received by the identity whose own key logged in; a call made without a
    /// key belongs to no identity.
    // @comment -- "the identity's private key is written owner-only into a run directory only cxg reads, removed when the call ends, and reaches no record, reply or audit row"
    // @comment -- "the server's host key is pinned on the run's first connection to it, so every later identity is shown to be talking to the same server; a changed key is reported, not accepted"
    async fn ssh_exec(&mut self, template: &str, idx: usize, args: &Value) -> Value {
        let login = self.roster[idx]
            .store
            .as_ref()
            .and_then(|p| p.ssh_login.clone());
        let identity = self.credited(idx, login.is_some());
        let with_identity = |mut v: Value| {
            v["identity"] = json!(identity);
            v
        };
        let spec = match ssh::spec(args) {
            Ok(spec) => spec,
            Err(reason) => return with_identity(ssh::not_run(&format!("cxg.ssh: {reason}"))),
        };
        let user = match (&login, &spec.user) {
            (Some(l), Some(u)) if *u != l.user => {
                return with_identity(ssh::not_run(&format!(
                    "cxg.ssh: this identity logs in as '{}'; user names someone else",
                    l.user
                )))
            }
            (Some(l), _) => l.user.clone(),
            (None, Some(u)) => u.clone(),
            (None, None) => {
                return with_identity(ssh::not_run(
                    "cxg.ssh: this identity holds no SSH login (bravos-cxg auth add --ssh-user --ssh-key); name a user to try without one",
                ))
            }
        };
        let target = url::Url::parse(&self.run.target).ok();
        let host = spec
            .host
            .clone()
            .or_else(|| {
                target
                    .as_ref()
                    .and_then(|u| u.host_str())
                    .map(|h| h.trim_matches(['[', ']']).to_string())
            })
            .unwrap_or_default();
        let port = spec
            .port
            .or_else(|| {
                target
                    .as_ref()
                    .filter(|u| u.scheme() == "ssh")
                    .and_then(url::Url::port)
            })
            .unwrap_or(22);
        let shown = format!("ssh://{user}@{host}:{port}");
        let check = match &self.hard_kill {
            Some(reason) => Err(format!("the run was halted: {reason}")),
            None => self.scope.check_socket(&host, port),
        };
        if let Err(reason) = check {
            self.audit.request(
                &identity, template, "SSH", &shown, 0, 0.0, &reason, "", "template", "probe",
            );
            let mut out = ssh::not_run("");
            out["dispatch_failed"] = json!(false);
            out["error"] = Value::Null;
            out["blocked"] = json!(true);
            out["blocked_reason"] = json!(reason);
            return with_identity(out);
        }
        let Some(client) = ssh::client() else {
            return with_identity(ssh::not_run(
                "no OpenSSH client (ssh) on this machine, so SSH could not be tested",
            ));
        };
        if self.ssh_work.is_none() {
            match tempfile::Builder::new().prefix("cxg-ssh-").tempdir() {
                Ok(dir) => self.ssh_work = Some(dir),
                Err(e) => {
                    return with_identity(ssh::not_run(&format!(
                        "could not make a directory for the SSH client: {e}"
                    )))
                }
            }
        }
        let work = self
            .ssh_work
            .as_ref()
            .map(|d| d.path().to_path_buf())
            .unwrap_or_default();
        let key_path = work.join(format!("key-{idx}"));
        if let Some(l) = &login {
            if let Err(e) = ssh::write_key(&key_path, l.key.as_bytes()) {
                return with_identity(ssh::not_run(&format!(
                    "could not hand the SSH client the identity's key: {e}"
                )));
            }
        }
        let timeout = spec
            .timeout_ms
            .map(|ms| Duration::from_secs_f64(ms / 1000.0))
            .unwrap_or(ssh::DEFAULT_TIMEOUT)
            .min(self.run.template_timeout);
        self.scope.wait_for_request().await;
        *self.exchanges.entry(exchange::SSH).or_default() += 1;
        self.total_requests += 1;
        let started = Instant::now();
        let upstream = race::open_tcp(&host, port, self.run.proxy.as_deref()).await;
        let outcome = match upstream {
            Ok(stream) => {
                ssh::run(
                    &client,
                    &work,
                    login.as_ref().map(|_| key_path.as_path()),
                    &user,
                    &host,
                    stream,
                    &spec,
                    timeout,
                )
                .await
            }
            Err(e) => ssh::Outcome {
                error: Some(format!("could not connect to {host}:{port}: {e}")),
                ..ssh::Outcome::default()
            },
        };
        let _ = std::fs::remove_file(&key_path);
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let ran = outcome.error.is_none() && !outcome.client_failed;
        let failure = outcome
            .error
            .clone()
            .or_else(|| {
                outcome
                    .client_failed
                    .then(|| format!("ssh failure: {}", outcome.stderr.trim()))
            })
            .unwrap_or_default();
        self.audit.request(
            &identity,
            template,
            "SSH",
            &shown,
            if ran { 200 } else { 0 },
            ms,
            "",
            &self.mask_minted(&failure),
            "template",
            "probe",
        );
        if ran {
            if identity != exchange::NO_IDENTITY {
                self.actors.push(identity.clone());
            }
            for text in [&outcome.stdout, &outcome.stderr] {
                if !text.is_empty() {
                    self.received.push(exchange::Received {
                        identity: identity.clone(),
                        channel: exchange::SSH,
                        text: text.chars().take(BODY_OBS_MAX_CHARS).collect(),
                        sha256: Some(program::sha256_hex(text.as_bytes())),
                    });
                }
            }
        }
        json!({
            "ok": ran && outcome.exit_code == Some(0),
            "reached": ran || outcome.denied || outcome.host_key_changed,
            "exit_code": outcome.exit_code,
            "denied": outcome.denied,
            "host_key_changed": outcome.host_key_changed,
            "timed_out": outcome.timed_out,
            "stdout": self.mask_minted(&outcome.stdout),
            "stderr": self.mask_minted(&outcome.stderr),
            "error": if failure.is_empty() { Value::Null } else { json!(self.mask_minted(&failure)) },
            "duration_ms": outcome.duration_ms,
            "user": user,
            "host": host,
            "port": port,
            "identity": identity,
            "via": "ssh",
        })
    }

    /// One JSON-RPC call to a chain node over identity `idx`'s raw transport (so scope, budget
    /// and audit apply), with what came back credited to `credit`. `Err` carries
    /// `{error, blocked, blocked_reason, rpc_error}`.
    async fn chain_rpc_call(
        &mut self,
        template: &str,
        idx: usize,
        url: &str,
        method: &str,
        params: Value,
        credit: &str,
    ) -> std::result::Result<Value, Value> {
        self.chain_rpc_id += 1;
        let body =
            json!({"jsonrpc": "2.0", "id": self.chain_rpc_id, "method": method, "params": params});
        let mut headers = Map::new();
        headers.insert("Content-Type".into(), json!("application/json"));
        let before = self.received.len();
        let actors_before = self.actors.len();
        let reply = self
            .raw(RawRequest {
                template,
                idx,
                method: "POST",
                path: url,
                body: Value::String(body.to_string()),
                headers,
                max_redirects: 0,
                multipart: Value::Null,
                operation: Some(method.to_string()),
            })
            .await;
        // A JSON-RPC call carries no chain credential: what it read belongs to `credit`.
        for r in &mut self.received[before..] {
            r.identity = credit.to_string();
            r.channel = exchange::CHAIN;
        }
        if credit == exchange::NO_IDENTITY {
            self.actors.truncate(actors_before);
        }
        *self.exchanges.entry(exchange::CHAIN).or_default() += 1;
        if reply.get("blocked").is_some_and(triage::truthy) {
            return Err(json!({"error": reply["error"], "blocked": true,
                "blocked_reason": reply["blocked_reason"]}));
        }
        if reply.get("error").is_some_and(triage::truthy) {
            return Err(json!({"error": reply["error"], "blocked": false}));
        }
        let status = reply["status"].as_u64().unwrap_or(0);
        let answer = &reply["body_json"];
        if let Some(e) = answer.get("error").filter(|e| !e.is_null()) {
            let message = e
                .get("message")
                .map(py_str)
                .unwrap_or_else(|| e.to_string());
            return Err(
                json!({"error": format!("{method}: {message}"), "blocked": false,
                "rpc_error": e}),
            );
        }
        match answer.get("result") {
            Some(result) if (200..300).contains(&status) => Ok(result.clone()),
            _ => Err(json!({"error": format!(
                "{method}: the node answered HTTP {status} with no JSON-RPC result"), "blocked": false})),
        }
    }

    /// The node a `cxg.chain` call goes to: the kit's `url`, else the run's target.
    fn chain_url(&self, args: &Value) -> std::result::Result<String, String> {
        match &args["url"] {
            Value::Null => Ok(self.run.target.clone()),
            Value::String(u) if u.starts_with("http://") || u.starts_with("https://") => {
                Ok(u.clone())
            }
            _ => Err("url must be an http(s) URL of a JSON-RPC node".into()),
        }
    }

    /// `cxg.chain`: an EVM chain over JSON-RPC. `rpc` reads, and belongs to no identity;
    /// `send` signs a transaction with the identity's own wallet key and returns its receipt,
    /// which belongs to that identity; `address` and `encode` need no node.
    // @comment -- "the identity's wallet key signs inside cxg and never reaches the kit, the report or the audit; only the public address does"
    // @comment -- "transactions are signed for the chain id the node reports (EIP-155), so a signature made for one chain cannot be replayed on another"
    // @comment -- "every JSON-RPC call is an HTTP request through the identity's raw transport, so the run's scope, budget and audit decide it like any other request"
    async fn chain(&mut self, template: &str, idx: usize, args: &Value) -> Value {
        let wallet = self.roster[idx]
            .store
            .as_ref()
            .and_then(|p| p.wallet_key.clone());
        let unsigned = exchange::NO_IDENTITY.to_string();
        let fail = |reason: String| json!({"ok": false, "error": reason, "via": "chain"});
        match args["action"].as_str().unwrap_or_default() {
            "address" => match &wallet {
                Some(w) => json!({"ok": true, "address": w.address, "identity": self.roster[idx].name, "via": "chain"}),
                None => fail(format!(
                    "cxg.chain: identity '{}' holds no wallet key (bravos-cxg auth add --wallet-key)",
                    self.roster[idx].name
                )),
            },
            "encode" => {
                let values = args["values"].as_array().cloned().unwrap_or_default();
                let encoded = match args["signature"].as_str() {
                    Some(sig) => chain::signature_types(sig).and_then(|types| {
                        let words = chain::abi_words(&types, &values)?;
                        let mut data = chain::hex_bytes(&chain::selector(sig))?;
                        data.extend(words);
                        Ok(data)
                    }),
                    None => {
                        let types: Vec<String> = args["types"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(py_str)
                            .collect();
                        chain::abi_words(&types, &values)
                    }
                };
                match encoded {
                    Ok(data) => json!({"ok": true, "data": format!("0x{}", hex::encode(data))}),
                    Err(e) => fail(format!("cxg.chain.encode: {e}")),
                }
            }
            "rpc" => {
                let url = match self.chain_url(args) {
                    Ok(u) => u,
                    Err(e) => return fail(format!("cxg.chain.rpc: {e}")),
                };
                let Some(method) = args["method"].as_str().filter(|m| !m.trim().is_empty())
                else {
                    return fail("cxg.chain.rpc: method must be a non-empty string".into());
                };
                let params = match &args["params"] {
                    Value::Null => json!([]),
                    p @ (Value::Array(_) | Value::Object(_)) => p.clone(),
                    _ => return fail("cxg.chain.rpc: params must be an array or object".into()),
                };
                match self
                    .chain_rpc_call(template, idx, &url, method, params, &unsigned)
                    .await
                {
                    Ok(result) => json!({"ok": true, "result": result, "error": null,
                        "identity": unsigned, "via": "chain"}),
                    Err(mut e) => {
                        e["ok"] = json!(false);
                        e["result"] = Value::Null;
                        e["identity"] = json!(unsigned);
                        e["via"] = json!("chain");
                        e
                    }
                }
            }
            "send" => self.chain_send(template, idx, args).await,
            other => fail(format!(
                "cxg.chain: unknown action {} (expected address, encode, rpc or send)",
                triage::py_repr(other)
            )),
        }
    }

    /// Sign and send one transaction as identity `idx`, then wait for its receipt.
    async fn chain_send(&mut self, template: &str, idx: usize, args: &Value) -> Value {
        let started = Instant::now();
        let Some(wallet_key) = self.roster[idx]
            .store
            .as_ref()
            .and_then(|p| p.wallet_key.clone())
        else {
            return json!({"ok": false, "sent": false, "via": "chain", "identity": exchange::NO_IDENTITY,
                "error": format!("cxg.chain.send: identity '{}' holds no wallet key (bravos-cxg auth add --wallet-key), so cxg has nothing to sign with", self.roster[idx].name)});
        };
        let identity = self.credited(idx, true);
        let unsigned = exchange::NO_IDENTITY.to_string();
        let from = wallet_key.address.clone();
        let mut out = json!({"ok": false, "sent": false, "mined": false, "reverted": false,
            "blocked": false, "timed_out": false, "hash": null, "status": null, "block": null,
            "gas_used": null, "contract_address": null, "logs": [], "error": null,
            "from": from, "to": null, "identity": identity, "via": "chain"});
        let finish = |mut out: Value, started: Instant| {
            out["duration_ms"] = json!(started.elapsed().as_millis() as u64);
            out
        };
        let url = match self.chain_url(args) {
            Ok(u) => u,
            Err(e) => {
                out["error"] = json!(format!("cxg.chain.send: {e}"));
                return finish(out, started);
            }
        };
        let spec = match chain::spec(&args["tx"]) {
            Ok(s) => s,
            Err(e) => {
                out["error"] = json!(format!("cxg.chain.send: {e}"));
                return finish(out, started);
            }
        };
        out["to"] = json!(spec.to.map(|a| format!("0x{}", hex::encode(a))));
        let failed = |mut out: Value, e: Value, started: Instant| {
            out["error"] = e["error"].clone();
            out["blocked"] = json!(e["blocked"].as_bool().unwrap_or(false));
            if out["blocked"] == json!(true) {
                out["blocked_reason"] = e["blocked_reason"].clone();
            }
            out["duration_ms"] = json!(started.elapsed().as_millis() as u64);
            out
        };
        let call_obj = json!({"from": from, "to": out["to"], "data": format!("0x{}", hex::encode(&spec.data)),
            "value": chain::quantity_hex(&spec.value)});
        let chain_id = match self
            .chain_rpc_call(template, idx, &url, "eth_chainId", json!([]), &unsigned)
            .await
        {
            Ok(v) => match chain::rpc_u64(&v) {
                Some(id) => id,
                None => {
                    return failed(
                        out,
                        json!({"error": "eth_chainId: not a quantity"}),
                        started,
                    )
                }
            },
            Err(e) => return failed(out, e, started),
        };
        let nonce = match self
            .chain_rpc_call(
                template,
                idx,
                &url,
                "eth_getTransactionCount",
                json!([from, "pending"]),
                &unsigned,
            )
            .await
            .and_then(|v| {
                chain::rpc_quantity(&v)
                    .ok_or_else(|| json!({"error": "eth_getTransactionCount: not a quantity"}))
            }) {
            Ok(n) => n,
            Err(e) => return failed(out, e, started),
        };
        let gas_price = match self
            .chain_rpc_call(template, idx, &url, "eth_gasPrice", json!([]), &unsigned)
            .await
            .and_then(|v| {
                chain::rpc_quantity(&v)
                    .ok_or_else(|| json!({"error": "eth_gasPrice: not a quantity"}))
            }) {
            Ok(p) => p,
            Err(e) => return failed(out, e, started),
        };
        let gas = match spec.gas.clone() {
            Some(g) => g,
            None => match self
                .chain_rpc_call(
                    template,
                    idx,
                    &url,
                    "eth_estimateGas",
                    json!([call_obj]),
                    &unsigned,
                )
                .await
            {
                Ok(v) => match chain::rpc_quantity(&v) {
                    Some(g) => g,
                    None => {
                        return failed(
                            out,
                            json!({"error": "eth_estimateGas: not a quantity"}),
                            started,
                        )
                    }
                },
                Err(e) if e.get("rpc_error").is_some() => {
                    // The node ran the call and it reverted: the target said no, as this
                    // identity, before anything was sent. Nothing was signed or sent.
                    out["reverted"] = json!(true);
                    return failed(out, e, started);
                }
                Err(e) => return failed(out, e, started),
            },
        };
        let tx = chain::Transaction {
            nonce,
            gas_price,
            gas,
            to: spec.to,
            value: spec.value.clone(),
            data: spec.data.clone(),
        };
        let raw = match wallet_key.wallet().sign(&tx, chain_id) {
            Ok(r) => r,
            Err(e) => return failed(out, json!({"error": e}), started),
        };
        let hash = format!("0x{}", hex::encode(chain::keccak(&raw)));
        out["hash"] = json!(hash);
        if let Err(e) = self
            .chain_rpc_call(
                template,
                idx,
                &url,
                "eth_sendRawTransaction",
                json!([format!("0x{}", hex::encode(&raw))]),
                &unsigned,
            )
            .await
        {
            return failed(out, e, started);
        }
        out["sent"] = json!(true);
        let budget = Duration::from_millis(
            args["timeoutMs"]
                .as_f64()
                .filter(|t| *t > 0.0)
                .map(|t| t as u64)
                .unwrap_or(chain::DEFAULT_RECEIPT_TIMEOUT_MS),
        );
        let deadline = Instant::now() + budget;
        let receipt = loop {
            match self
                .chain_rpc_call(
                    template,
                    idx,
                    &url,
                    "eth_getTransactionReceipt",
                    json!([hash]),
                    &unsigned,
                )
                .await
            {
                Ok(Value::Null) => {}
                Ok(r) => break Some(r),
                Err(e) => return failed(out, e, started),
            }
            if Instant::now() >= deadline {
                break None;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let Some(receipt) = receipt else {
            out["timed_out"] = json!(true);
            out["error"] = json!(format!(
                "no receipt for {hash} within {} ms",
                budget.as_millis()
            ));
            return finish(out, started);
        };
        let succeeded = chain::rpc_u64(&receipt["status"]) == Some(1);
        out["mined"] = json!(true);
        out["ok"] = json!(succeeded);
        out["reverted"] = json!(!succeeded);
        out["status"] = json!(chain::rpc_u64(&receipt["status"]));
        out["block"] = json!(chain::rpc_u64(&receipt["blockNumber"]));
        out["gas_used"] = json!(chain::rpc_u64(&receipt["gasUsed"]));
        out["contract_address"] = receipt["contractAddress"].clone();
        out["logs"] = receipt["logs"].clone();
        // The receipt is the answer to a transaction only this identity's key could sign.
        self.actors.push(identity.clone());
        let text = receipt.to_string();
        let sha = hex::encode(Sha256::digest(text.as_bytes()));
        self.received.push(exchange::Received {
            identity: identity.clone(),
            channel: exchange::CHAIN,
            text: text.chars().take(BODY_OBS_MAX_CHARS).collect(),
            sha256: Some(sha),
        });
        finish(out, started)
    }

    /// `cxg.file.read`: read a file back from the program's home.
    fn file_read(
        &mut self,
        template: &str,
        caller: usize,
        path: &Value,
    ) -> std::result::Result<Value, String> {
        let local = self
            .run
            .program
            .as_ref()
            .is_some_and(|p| p.android.is_none());
        let Some(home) = self.program_home.clone().filter(|_| local) else {
            return Err(format!(
                "cxg.file.read reads what a program target left in its home; this run's target is {}",
                self.run.target
            ));
        };
        let Some(wanted) = path.as_str() else {
            return Err("cxg.file.read(path): path must be a string".into());
        };
        let read = program::read_back(&home, wanted);
        *self.exchanges.entry(exchange::FILE).or_default() += 1;
        // cxg reads the file itself, with no identity's credential: it belongs to none.
        let identity = self.credited(caller, false);
        let mut observation = read.clone();
        if let Some(o) = observation.as_object_mut() {
            o.remove("text");
            o.insert("template_id".into(), json!(template));
        }
        let mut audit = observation.clone();
        audit["_event"] = json!("file_read");
        audit["ts"] = json!(now());
        self.audit.write(audit);
        if let (Some(text), Some(sha)) = (read["text"].as_str(), read["sha256"].as_str()) {
            observation["_text"] = json!(text);
            self.received.push(exchange::Received {
                identity,
                channel: exchange::FILE,
                text: text.chars().take(BODY_OBS_MAX_CHARS).collect(),
                sha256: Some(sha.to_string()),
            });
        }
        self.file_observations.push(observation);
        let mut answer = read;
        if let Some(text) = answer["text"].as_str().map(|t| self.mask_minted(t)) {
            answer["text"] = json!(text);
        }
        Ok(answer)
    }

    /// What a kit reads back from a program shows a minted secret as the placeholder it staged,
    /// so the secret stays the engine's alone and a kit cannot plant it to fake storage.
    fn mask_minted(&self, text: &str) -> String {
        self.minted_secrets
            .iter()
            .fold(text.to_string(), |acc, (_, secret)| {
                acc.replace(secret.as_str(), oast::SECRET_PLACEHOLDER)
            })
    }

    /// `_cxg_stored_secret`: each file cxg read back in this dispatch that holds a secret cxg
    /// minted into a canary reply the listener actually served. Names the file, its mode and
    /// the label; never the secret.
    fn stored_secrets(&self, files: &[Value], minted: &[(String, String)]) -> Vec<Value> {
        let Some(session) = self.oast.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for file in files {
            let Some(text) = file["_text"].as_str() else {
                continue;
            };
            for (label, secret) in minted {
                let served = session.replies_served(label);
                if served > 0 && text.contains(secret.as_str()) {
                    out.push(json!({
                        "path": file["path"], "mode": file["mode"],
                        "group_readable": file["group_readable"], "other_readable": file["other_readable"],
                        "sha256": file["sha256"], "label": label, "replies_served": served,
                    }));
                }
            }
        }
        out
    }

    async fn race(&mut self, template: &str, caller: usize, args: &Value) -> Value {
        let specs: Vec<Value> = args["requests"].as_array().cloned().unwrap_or_default();
        if specs.len() > RACE_MAX_BATCH {
            return json!({"error": format!("cxg.race fires at most {RACE_MAX_BATCH} requests per batch, got {}", specs.len())});
        }
        if specs.is_empty() {
            return json!({"error": "cxg.race run needs at least one request"});
        }
        let caller_name = self.roster[caller].name.clone();
        self.actors.push(caller_name);
        let mut plan: Vec<Value> = Vec::new();
        let mut fire_reqs: Vec<race::RaceRequest> = Vec::new();
        let mut batch_origin = None;
        for spec in &specs {
            let method = spec
                .get("method")
                .filter(|v| triage::truthy(v))
                .map(py_str)
                .unwrap_or_else(|| "GET".into())
                .to_uppercase();
            let path = spec
                .get("path")
                .filter(|v| triage::truthy(v))
                .map(py_str)
                .unwrap_or_else(|| "/".into());
            let idx = spec
                .get("idx")
                .and_then(pyfmt::int_of)
                .filter(|&i| i >= 0 && (i as usize) < self.roster.len())
                .map(|i| i as usize)
                .unwrap_or(caller);
            let leg = self.roster[idx].name.clone();
            self.actors.push(leg.clone());
            let full = resolve_http_url(&self.run.target, &path);
            let refusal = if self.run.proxy.is_none() && origin(&full) != origin(&self.run.target) {
                Some("scope: the URL is outside the target origin".to_string())
            } else if let Err(reason) = self.scope_check(&method, &full) {
                Some(reason)
            } else if batch_origin.is_some() && origin(&full) != batch_origin {
                Some("a race batch is fired over one connection, so every request must share the first request's origin".to_string())
            } else {
                None
            };
            if let Some(reason) = refusal {
                self.audit.request(
                    &leg, template, &method, &full, 0, 0.0, &reason, "", "template", "probe",
                );
                plan.push(json!({"allowed": false, "reason": reason, "url": full, "method": method, "idx": idx}));
                continue;
            }
            batch_origin = origin(&full);
            let mut headers: BTreeMap<String, String> = self.roster[idx].headers(&full);
            if let Some(given) = spec.get("headers").and_then(Value::as_object) {
                for (k, v) in given {
                    headers.retain(|existing, _| !existing.eq_ignore_ascii_case(k));
                    headers.insert(k.clone(), py_str(v));
                }
            }
            let body = match spec.get("body") {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) => Some(text.clone().into_bytes()),
                Some(other) => Some(other.to_string().into_bytes()),
            };
            if body.is_some()
                && !headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("content-type"))
            {
                headers.insert("content-type".into(), "application/json".into());
            }
            plan.push(
                json!({"allowed": true, "reason": "", "url": full, "method": method,
                "idx": idx, "fire_index": fire_reqs.len()}),
            );
            fire_reqs.push(race::RaceRequest {
                method,
                url: full,
                headers,
                body,
            });
        }
        if fire_reqs.is_empty() {
            return json!({"error": "every request in the race batch was refused by the scope guard", "requests": plan});
        }
        self.total_requests += fire_reqs.len() as u64;
        // One pause for the batch: its requests stay atomic.
        self.scope.wait_for_request().await;
        let fired = race::fire(&fire_reqs, self.run.proxy.as_deref(), RACE_RUN_TIMEOUT).await;
        self.race_batch_seq += 1;
        let batch = self.race_batch_seq;
        let mut results: Vec<Value> = Vec::new();
        for entry in &plan {
            let (url, method) = (py_str(&entry["url"]), py_str(&entry["method"]));
            let idx = entry["idx"].as_u64().unwrap_or(0) as usize;
            if entry["allowed"] != true {
                results.push(
                    json!({"status": 0, "blocked": true, "blocked_reason": entry["reason"],
                    "url": url, "method": method, "headers": {}, "body_text": "", "idx": idx}),
                );
                continue;
            }
            let fi = entry["fire_index"].as_u64().unwrap_or(0) as usize;
            let r = fired
                .results
                .get(fi)
                .cloned()
                .unwrap_or(race::RaceResponse {
                    error: "no result".into(),
                    ..Default::default()
                });
            let leg = self.roster[idx].name.clone();
            let error_text = if r.error.is_empty() {
                String::new()
            } else {
                format!("request failed: {}", r.error)
            };
            self.audit.request(
                &leg,
                template,
                &method,
                &url,
                r.status,
                0.0,
                "",
                &error_text,
                "template",
                "probe",
            );
            self.race_observations.push(json!({"method": method,
                "path": url.split('?').next().unwrap_or_default(), "status": r.status, "batch": batch}));
            self.settle(r.status, &r.headers);
            results.push(
                json!({"status": r.status, "headers": r.headers, "body_text": r.body_text,
                "url": url, "method": method, "idx": idx, "error": r.error}),
            );
        }

        let readback = match args.get("readback").and_then(Value::as_object) {
            None => Value::Null,
            Some(spec) => {
                let invariant = args.get("invariant").and_then(Value::as_object);
                let field = invariant
                    .and_then(|i| i.get("field"))
                    .filter(|v| triage::truthy(v))
                    .or_else(|| spec.get("field").filter(|v| triage::truthy(v)))
                    .map(py_str)
                    .unwrap_or_default();
                let given_method = spec
                    .get("method")
                    .filter(|v| triage::truthy(v))
                    .cloned()
                    .unwrap_or_else(|| json!("GET"));
                let rb_method = py_str(&given_method).to_uppercase();
                let rb_path = spec
                    .get("path")
                    .filter(|v| triage::truthy(v))
                    .map(py_str)
                    .unwrap_or_else(|| "/".into());
                let rb_full = resolve_http_url(&self.run.target, &rb_path);
                // As in Python, the readback is the engine's own request: it is audited, but
                // it is not a kit request, so it joins neither the HTTP nor the body ledger.
                let (obs_mark, body_mark) = (self.observations.len(), self.received.len());
                let response = self
                    .fetch(
                        template,
                        caller,
                        "race",
                        &rb_method,
                        &rb_path,
                        Value::Null,
                        Map::new(),
                    )
                    .await;
                self.observations.truncate(obs_mark);
                self.received.truncate(body_mark);
                let mut rb = if response["blocked"] == true {
                    json!({"status": 0, "blocked": true, "reason": response["blocked_reason"],
                        "field": field, "value": null, "batch": batch})
                } else if response["status"].as_u64().unwrap_or(0) == 0 {
                    json!({"status": 0, "error": response.get("error").map(py_str).unwrap_or_else(|| "no response".into()),
                        "field": field, "value": null, "batch": batch})
                } else {
                    let text = response["body_text"].as_str().unwrap_or_default();
                    let kept: String = text.chars().take(4096).collect();
                    json!({"status": response["status"], "field": field,
                        "value": readback_field(&response, &field), "batch": batch, "body_text": kept})
                };
                rb["invariant_max"] = invariant
                    .and_then(|i| i.get("max"))
                    .cloned()
                    .unwrap_or(Value::Null);
                rb["invariant_min"] = invariant
                    .and_then(|i| i.get("min"))
                    .cloned()
                    .unwrap_or(Value::Null);
                rb["method"] = given_method;
                rb["path"] = json!(rb_full.split('?').next().unwrap_or_default());
                self.race_readbacks.push(rb.clone());
                rb
            }
        };
        json!({"protocol": fired.protocol, "results": results, "readback": readback, "batch": batch})
    }

    /// `JsEngine._build_class_oracle_router`: the engine-owned class oracles (`cxg.oracle`).
    /// Every request is issued here with the engine's own nonce substituted for the kit's
    /// placeholder token; the decision is `class_oracle`'s (or `excluded_records`'), and every
    /// record is kept with the request it binds to. `Err` is where the Python router raises.
    // @comment -- "The kit supplies request shapes only. The nonce, marker, redirect host, attacker Origin and absent account are the engine's choice, substituted at send time, so a response carrying one is attributable to the application rather than to the kit; and excludedRecords reads each arm with that identity's own credentials, stripping any Authorization or Cookie the kit wrote."
    async fn oracle(
        &mut self,
        template: &str,
        idx: usize,
        op: &str,
        args: &Value,
    ) -> std::result::Result<Value, String> {
        use class_oracle as co;
        let name = self.roster[idx].name.clone();
        self.actors.push(name);
        let spec = |k: &str| {
            args.get(k)
                .filter(|v| triage::truthy(v))
                .cloned()
                .unwrap_or(json!({}))
        };
        let text = |k: &str| {
            args.get(k)
                .filter(|v| triage::truthy(v))
                .map(py_str)
                .unwrap_or_default()
        };
        let mut proof_request = json!({});
        // What the app answered to every request the marker and content oracles sent.
        let mut answers: Vec<Value> = Vec::new();
        let (key, record) = match op {
            "marker" => {
                let channel = Some(text("channel"))
                    .filter(|c| !c.is_empty())
                    .unwrap_or_else(|| "marker_echo".into());
                let a = Self::operand(co::MARKER_OPERAND_MIN, co::MARKER_OPERAND_MAX);
                let b = Self::operand(co::MARKER_OPERAND_MIN, co::MARKER_OPERAND_MAX);
                let marker = co::marker_value(a, b);
                let inject = spec("inject");
                let concrete = self.sqli_concrete(
                    &inject,
                    &[
                        (co::TOKEN_OPERAND_A, a.to_string()),
                        (co::TOKEN_OPERAND_B, b.to_string()),
                    ],
                );
                proof_request = self.sqli_request(&inject, &concrete.0, &concrete.1);
                let record = match self.oracle_issue(template, idx, concrete, -1).await {
                    Err(why) => json!({"oracle": channel, "observed": false, "unsupported": true,
                        "reason": format!("the marker-echo oracle could not send the injection request: {why}")}),
                    Ok(rinj) => {
                        answers.push(answer_of(&rinj, "inject", &self.roster[idx].name));
                        let concrete = self.sqli_concrete(&spec("control"), &[]);
                        match self.oracle_issue(template, idx, concrete, -1).await {
                            Err(why) => {
                                json!({"oracle": channel, "observed": false, "unsupported": true,
                                "reason": format!("the marker-echo oracle could not send the control request: {why}")})
                            }
                            Ok(rctl) => {
                                answers.push(answer_of(&rctl, "control", &self.roster[idx].name));
                                co::evaluate_marker_echo(
                                    rinj["body_text"].as_str().unwrap_or_default(),
                                    rctl["body_text"].as_str().unwrap_or_default(),
                                    &marker,
                                    &channel,
                                    rinj["fingerprint"].as_str().unwrap_or_default(),
                                )
                            }
                        }
                    }
                };
                (co::MARKER_KEY, record)
            }
            // Command injection read by time, not output: the timing arms under a key of their
            // own, so a delay that fires never relabels the finding as SQL injection.
            "delay" => {
                let (baseline, inject) = (spec("baseline"), spec("inject"));
                let mut record = self
                    .timing_arms(
                        template,
                        idx,
                        (&baseline, &inject),
                        "delay",
                        &mut answers,
                        &mut proof_request,
                    )
                    .await
                    .unwrap_or_else(
                        |why| json!({"observed": false, "unsupported": true, "reason": why}),
                    );
                record["oracle"] = json!(co::DELAY_CHANNEL);
                (co::DELAY_KEY, record)
            }
            "content" => {
                let concrete = self.sqli_concrete(&spec("control"), &[]);
                let record = match self.oracle_issue(template, idx, concrete, -1).await {
                    Err(why) => {
                        json!({"oracle": "content_readback", "observed": false, "unsupported": true,
                        "reason": format!("the content-readback oracle could not send the control request: {why}")})
                    }
                    Ok(rctl) => {
                        answers.push(answer_of(&rctl, "control", &self.roster[idx].name));
                        let control_body =
                            rctl["body_text"].as_str().unwrap_or_default().to_string();
                        let inject = spec("inject");
                        let mut last = None;
                        for (path, signature, label) in co::CONTENT_CANARIES {
                            let concrete =
                                self.sqli_concrete(&inject, &[(co::TOKEN_FILE, path.to_string())]);
                            proof_request = self.sqli_request(&inject, &concrete.0, &concrete.1);
                            match self.oracle_issue(template, idx, concrete, -1).await {
                                Err(why) => {
                                    last = Some(
                                        json!({"oracle": "content_readback", "observed": false,
                                        "unsupported": true, "file": path, "label": label,
                                        "reason": format!("the content-readback oracle could not send the injection for {}: {why}", triage::py_repr(path))}),
                                    );
                                }
                                Ok(rinj) => {
                                    answers.push(answer_of(
                                        &rinj,
                                        "inject",
                                        &self.roster[idx].name,
                                    ));
                                    let obs = co::evaluate_content_readback(
                                        rinj["body_text"].as_str().unwrap_or_default(),
                                        &control_body,
                                        signature,
                                        path,
                                        label,
                                        rinj["fingerprint"].as_str().unwrap_or_default(),
                                    );
                                    let observed = obs["observed"] == json!(true);
                                    last = Some(obs);
                                    if observed {
                                        break;
                                    }
                                }
                            }
                        }
                        last.unwrap_or_else(|| json!({"oracle": "content_readback", "observed": false,
                            "unsupported": true, "reason": "no content canaries were available to the oracle"}))
                    }
                };
                (co::CONTENT_KEY, record)
            }
            "redirect" => {
                let host = format!(
                    "cxg{}.redirect.example",
                    Self::operand(1_000_000_000, 9_999_999_999)
                );
                let request = spec("request");
                let concrete = self.sqli_concrete(&request, &[(co::TOKEN_REDIR, host.clone())]);
                proof_request = self.sqli_request(&request, &concrete.0, &concrete.1);
                let record = match self.oracle_issue(template, idx, concrete, 0).await {
                    Err(why) => {
                        json!({"oracle": "open_redirect", "observed": false, "unsupported": true,
                        "expected_host": host,
                        "reason": format!("the open-redirect oracle could not send its request: {why}")})
                    }
                    Ok(r) => co::evaluate_open_redirect(
                        r["headers"]["location"].as_str().unwrap_or_default(),
                        &host,
                        &r["status"],
                    ),
                };
                (co::REDIRECT_KEY, record)
            }
            "cors" => {
                let origin = format!(
                    "https://cxg{}.attacker.example",
                    Self::operand(1_000_000_000, 9_999_999_999)
                );
                let request = spec("request");
                let (method, full, body, _) = self.sqli_concrete(&request, &[]);
                proof_request = self.sqli_request(&request, &method, &full);
                // The identity's own credentials (merged by the raw transport) and the
                // engine's OWN attacker Origin, overriding any the kit wrote.
                let mut headers: Map<String, Value> = request
                    .get("headers")
                    .and_then(Value::as_object)
                    .map(|h| {
                        h.iter()
                            .filter(|(k, _)| !k.eq_ignore_ascii_case("origin"))
                            .map(|(k, v)| (k.clone(), json!(py_str(v))))
                            .collect()
                    })
                    .unwrap_or_default();
                headers.insert("origin".into(), json!(origin));
                let record = match self
                    .oracle_issue(template, idx, (method, full, body, headers), -1)
                    .await
                {
                    Err(why) => json!({"oracle": "cors", "observed": false, "unsupported": true,
                        "attacker_origin": origin,
                        "reason": format!("the CORS oracle could not send its request: {why}")}),
                    Ok(r) => co::evaluate_cors(
                        r["headers"]["access-control-allow-origin"].as_str(),
                        r["headers"]["access-control-allow-credentials"].as_str(),
                        &origin,
                    ),
                };
                (co::CORS_KEY, record)
            }
            "massAssign" => {
                let field = text("field");
                let nonce = format!("cxg-ma-{}", Self::operand(100_000_000_000, 999_999_999_999));
                let write = spec("write");
                let concrete = self.sqli_concrete(&write, &[(co::TOKEN_VALUE, nonce.clone())]);
                proof_request = self.sqli_request(&write, &concrete.0, &concrete.1);
                let record = match self.oracle_issue(template, idx, concrete, -1).await {
                    Err(why) => {
                        json!({"oracle": "mass_assignment", "observed": false, "unsupported": true,
                        "field": field, "expected_value": nonce,
                        "reason": format!("the mass-assignment oracle could not send the write: {why}")})
                    }
                    Ok(_) => {
                        let concrete = self.sqli_concrete(&spec("readback"), &[]);
                        match self.oracle_issue(template, idx, concrete, -1).await {
                            Err(why) => co::evaluate_mass_assignment(Err(&why), &nonce, &field),
                            Ok(rr) => {
                                let value = readback_field(&rr, &field);
                                co::evaluate_mass_assignment(Ok(&value), &nonce, &field)
                            }
                        }
                    }
                };
                (co::MASSASSIGN_KEY, record)
            }
            "userEnum" => {
                let present = spec("present");
                let concrete = self.sqli_concrete(&present, &[]);
                proof_request = self.sqli_request(&present, &concrete.0, &concrete.1);
                let present_account = text("present_account");
                let record = match self.oracle_issue(template, idx, concrete, -1).await {
                    Err(why) => {
                        json!({"oracle": "user_enumeration", "observed": false, "unsupported": true,
                        "reason": format!("the user-enumeration oracle could not send the present-account request: {why}")})
                    }
                    Ok(rp) => {
                        let absent = format!(
                            "cxg-absent-{}@enum.example",
                            Self::operand(100_000_000_000, 999_999_999_999)
                        );
                        let absent_spec = args
                            .get("absent")
                            .filter(|v| triage::truthy(v))
                            .cloned()
                            .unwrap_or_else(|| present.clone());
                        let concrete =
                            self.sqli_concrete(&absent_spec, &[(co::TOKEN_ABSENT, absent.clone())]);
                        match self.oracle_issue(template, idx, concrete, -1).await {
                            Err(why) => {
                                json!({"oracle": "user_enumeration", "observed": false, "unsupported": true,
                                "reason": format!("the user-enumeration oracle could not send the absent-account request: {why}")})
                            }
                            Ok(ra) => co::evaluate_user_enumeration(
                                rp["body_text"].as_str().unwrap_or_default(),
                                &rp["status"],
                                ra["body_text"].as_str().unwrap_or_default(),
                                &ra["status"],
                                &present_account,
                                &absent,
                            ),
                        }
                    }
                };
                (co::USERENUM_KEY, record)
            }
            "ipHeader" => {
                let request = spec("request");
                let headers_to_try: Vec<String> = match args.get("headers") {
                    Some(Value::Array(h)) if !h.is_empty() => h.iter().map(py_str).collect(),
                    _ => co::IP_TRUST_HEADERS.iter().map(|h| h.to_string()).collect(),
                };
                let spoof = Some(text("spoof_value"))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| co::SPOOF_IP_VALUE.into());
                let concrete = self.sqli_concrete(&request, &[]);
                proof_request = self.sqli_request(&request, &concrete.0, &concrete.1);
                let record = match self.oracle_issue(template, idx, concrete.clone(), -1).await {
                    Err(why) => {
                        json!({"oracle": "ip_header_bypass", "observed": false, "unsupported": true,
                        "reason": format!("the IP-header-bypass oracle could not send the baseline request: {why}")})
                    }
                    Ok(rbase) => {
                        let mut last = None;
                        for header in &headers_to_try {
                            let mut spoofed = concrete.clone();
                            spoofed.3.insert(header.clone(), json!(spoof));
                            match self.oracle_issue(template, idx, spoofed, -1).await {
                                Err(why) => {
                                    last = Some(
                                        json!({"oracle": "ip_header_bypass", "observed": false,
                                        "unsupported": true, "header": header, "spoof_value": spoof,
                                        "reason": format!("the IP-header-bypass oracle could not send the spoofed request for {}: {why}", triage::py_repr(header))}),
                                    );
                                }
                                Ok(rspoof) => {
                                    let obs = co::evaluate_ip_header_bypass(
                                        &rbase["status"],
                                        &rspoof["status"],
                                        header,
                                        &spoof,
                                    );
                                    let observed = obs["observed"] == json!(true);
                                    last = Some(obs);
                                    if observed {
                                        break;
                                    }
                                }
                            }
                        }
                        last.unwrap_or_else(|| json!({"oracle": "ip_header_bypass", "observed": false,
                            "unsupported": true, "reason": "no forwarding headers were available to the oracle"}))
                    }
                };
                (co::IPHDR_KEY, record)
            }
            "bizLogic" => {
                let field = text("field");
                let invariant = match args.get("invariant") {
                    Some(v @ Value::Object(_)) => v.clone(),
                    _ => json!({}),
                };
                let action = spec("action");
                let readback = spec("readback");
                // A chain action is a transaction cxg signs as this identity; a chain readback
                // is a JSON-RPC read cxg makes itself. Either way the engine performs both.
                let acted: std::result::Result<(), String> = if action.get("chain").is_some() {
                    proof_request = json!({"method": "CHAIN", "url": self.chain_url(&action["chain"]).unwrap_or_default(),
                        "tx": action["chain"]["tx"], "to": action["chain"]["tx"]["to"]});
                    let mut call = action["chain"].clone();
                    call["action"] = json!("send");
                    let sent = self.chain(template, idx, &call).await;
                    for k in ["from", "identity", "hash", "status", "reverted"] {
                        proof_request[k] = sent[k].clone();
                    }
                    // A transaction the chain refused (reverted) is an action that ran: the
                    // readback says whether state moved. Only one that never reached the
                    // chain is a failed action.
                    if sent["sent"] == json!(true) || sent["reverted"] == json!(true) {
                        Ok(())
                    } else {
                        Err(sent["error"].as_str().unwrap_or("not sent").to_string())
                    }
                } else {
                    let concrete = self.sqli_concrete(&action, &[]);
                    proof_request = self.sqli_request(&action, &concrete.0, &concrete.1);
                    self.oracle_issue(template, idx, concrete, -1)
                        .await
                        .map(|_| ())
                };
                let record = match acted {
                    Err(why) => co::evaluate_business_logic(
                        Err(&format!("the action request failed: {why}")),
                        &field,
                        &invariant,
                    )?,
                    Ok(()) if readback.get("chain").is_some() => {
                        let mut call = readback["chain"].clone();
                        call["action"] = json!("rpc");
                        let read = self.chain(template, idx, &call).await;
                        if read["ok"] == json!(true) {
                            let value = class_oracle::extract_field(
                                &json!({"result": read["result"]}),
                                &field,
                            );
                            co::evaluate_business_logic(Ok(&value), &field, &invariant)?
                        } else {
                            let why = read["error"].as_str().unwrap_or("no result").to_string();
                            co::evaluate_business_logic(Err(&why), &field, &invariant)?
                        }
                    }
                    Ok(()) => {
                        let concrete = self.sqli_concrete(&readback, &[]);
                        match self.oracle_issue(template, idx, concrete, -1).await {
                            Err(why) => co::evaluate_business_logic(Err(&why), &field, &invariant)?,
                            Ok(rr) => {
                                let value = readback_field(&rr, &field);
                                co::evaluate_business_logic(Ok(&value), &field, &invariant)?
                            }
                        }
                    }
                };
                (co::BIZLOGIC_KEY, record)
            }
            "excludedRecords" => {
                let record = self
                    .excluded_records(template, idx, args, &mut proof_request)
                    .await;
                (excluded_records::EVIDENCE_KEY, record)
            }
            other => {
                return Ok(
                    json!({"error": format!("unknown oracle operation {} (expected marker, delay, content, redirect, cors, massAssign, userEnum, ipHeader, bizLogic or excludedRecords)", triage::py_repr(other))}),
                )
            }
        };
        let mut record = record;
        if key == co::MARKER_KEY || key == co::CONTENT_KEY || key == co::DELAY_KEY {
            record["answers"] = json!(answers);
        }
        self.class_oracle_observations
            .push(json!({"reserved_key": key, "record": record.clone(), "request": proof_request}));
        Ok(record)
    }

    /// The excluded-records oracle: three read-only GETs at the service origin, each as the
    /// named identity, decided by `excluded_records::evaluate`.
    async fn excluded_records(
        &mut self,
        template: &str,
        runner: usize,
        args: &Value,
        proof_request: &mut Value,
    ) -> Value {
        let arms = ["subject", "entitled", "reference"];
        let spec: Map<String, Value> = arms
            .iter()
            .map(|arm| {
                let v = match args.get(*arm) {
                    Some(Value::Object(o)) => Value::Object(o.clone()),
                    _ => json!({}),
                };
                (arm.to_string(), v)
            })
            .collect();
        let attacker_raw = args.get("attacker").cloned().unwrap_or(json!(runner));
        let reference_raw = spec["reference"].get("as").cloned().unwrap_or(Value::Null);
        let index = |v: &Value| {
            v.as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < self.roster.len())
        };
        let (attacker, reference) = (index(&attacker_raw), index(&reference_raw));
        let mut plan = Vec::new();
        for (arm, idx) in [
            ("subject", attacker),
            ("entitled", attacker),
            ("reference", reference),
        ] {
            let request = match spec[arm].get("request") {
                Some(Value::Object(o)) => o.clone(),
                _ => Map::new(),
            };
            let method = request
                .get("method")
                .filter(|v| triage::truthy(v))
                .map(py_str)
                .unwrap_or_else(|| "GET".into())
                .to_uppercase();
            let path = request
                .get("path")
                .filter(|v| triage::truthy(v))
                .map(py_str)
                .unwrap_or_else(|| "/".into());
            let full = oracle_bind::resolve_at_origin(&self.run.target, &path);
            plan.push((idx.unwrap_or(runner), method, full, request));
        }
        *proof_request = json!({"method": plan[0].1, "url": plan[0].2, "spec_url": plan[0].2,
            "resolution": "service_origin"});
        let refuse = |reason: String| json!({"oracle": excluded_records::ORACLE, "verdict": "inconclusive", "reason": reason});
        let Some(attacker) = attacker else {
            return refuse(format!(
                "attacker index {} names no loaded identity",
                pyfmt::repr_of(&attacker_raw)
            ));
        };
        let Some(reference) = reference else {
            return refuse(format!(
                "reference.as {} names no loaded identity",
                pyfmt::repr_of(&reference_raw)
            ));
        };
        if self.roster[attacker].name == self.roster[reference].name {
            return refuse("the reference must be read as a different identity than the attacker, or it proves nothing about another identity's records".into());
        }
        if plan.iter().any(|(_, method, _, _)| method != "GET") {
            return refuse("this oracle issues read-only GET requests only; a write can change the records it is comparing".into());
        }
        let mut responses = Vec::new();
        for (owner, method, full, request) in plan {
            let headers: Map<String, Value> = request
                .get("headers")
                .and_then(Value::as_object)
                .map(|h| {
                    h.iter()
                        .filter(|(k, _)| {
                            !k.eq_ignore_ascii_case("authorization")
                                && !k.eq_ignore_ascii_case("cookie")
                        })
                        .map(|(k, v)| (k.clone(), json!(py_str(v))))
                        .collect()
                })
                .unwrap_or_default();
            let name = self.roster[owner].name.clone();
            let response = match self
                .oracle_issue(template, owner, (method, full.clone(), None, headers), -1)
                .await
            {
                Ok(r) => r,
                Err(why) => json!({"problem": format!("{name} at {full}: {why}")}),
            };
            responses.push(response);
        }
        let mut obs = excluded_records::evaluate(
            &responses[0],
            &responses[1],
            &responses[2],
            &Value::Object(spec),
        );
        obs["attacker"] = json!(self.roster[attacker].name);
        obs["reference_profile"] = json!(self.roster[reference].name);
        obs
    }

    /// Whether `name`'s session is still live after a test: anonymous, or proven live at the
    /// start of the run and again now by its liveness check.
    async fn live_after_test(&mut self, name: &str) -> bool {
        let Some(i) = self.index_of(name) else {
            return false;
        };
        if self.roster[i].anonymous {
            return true;
        }
        if !self.liveness.get(name).is_some_and(|s| s["alive"] == true) {
            return false;
        }
        let member = &self.roster[i];
        let Some(path) = member.store.as_ref().and_then(|p| p.liveness_path.clone()) else {
            return false;
        };
        let expected = member
            .store
            .as_ref()
            .and_then(|p| p.liveness_expected_status.clone());
        let url = resolve_http_url(&self.run.target, &path);
        // No redirect is followed: a session the app ended answers with a redirect to its
        // sign-in page, and that page's own 200 must not read as a live session.
        let mut request = self.oracle_client.get(&url);
        for (k, v) in member.headers(&url) {
            request = request.header(k, v);
        }
        let started = Instant::now();
        self.total_requests += 1;
        let (status, failure) = match request.send().await {
            Ok(r) => (r.status().as_u16(), String::new()),
            Err(e) => (0, format!("request failed: {e}")),
        };
        self.audit.request(
            name,
            "",
            "GET",
            &url,
            status,
            started.elapsed().as_secs_f64() * 1000.0,
            "",
            &failure,
            "engine",
            "liveness",
        );
        match &expected {
            Some(codes) if !codes.is_empty() => codes.contains(&status),
            _ => (200..300).contains(&status),
        }
    }

    async fn check_liveness(&mut self) {
        // A liveness path is an HTTP path on the target; a program target has none to ask.
        if self.run.program.is_some() {
            return;
        }
        for i in 0..self.roster.len() {
            let member = &self.roster[i];
            if member.anonymous || member.dead.is_some() {
                continue;
            }
            let Some(path) = member.store.as_ref().and_then(|p| p.liveness_path.clone()) else {
                continue;
            };
            let expected = member
                .store
                .as_ref()
                .and_then(|p| p.liveness_expected_status.clone());
            let name = member.name.clone();
            let url = resolve_http_url(&self.run.target, &path);
            let mut request = self.client.get(&url);
            for (k, v) in member.headers(&url) {
                request = request.header(k, v);
            }
            let started = Instant::now();
            self.total_requests += 1;
            let (status, failure) = match request.send().await {
                Ok(r) => (r.status().as_u16(), String::new()),
                Err(e) => (0, format!("request failed: {e}")),
            };
            self.audit.request(
                &name,
                "",
                "GET",
                &url,
                status,
                started.elapsed().as_secs_f64() * 1000.0,
                "",
                &failure,
                "engine",
                "liveness",
            );
            let alive = match &expected {
                Some(codes) if !codes.is_empty() => codes.contains(&status),
                _ => (200..300).contains(&status),
            };
            let reason = if alive {
                format!("{url} answered {status}")
            } else if failure.is_empty() {
                format!("{url} answered {status}, not the status a live session gets")
            } else {
                failure
            };
            self.liveness.insert(
                name.clone(),
                json!({"profile": name, "alive": alive, "origin": url, "status": status, "reason": reason}),
            );
            if !alive {
                self.roster[i].dead = Some(reason);
            }
        }
    }
}

/// The engine's HTTP client: through the scope route when there is one, otherwise held to
/// the target origin. `follow` false is the oracle client, which follows no redirect.
fn http_client(run: &NativeRun, follow: bool) -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(60));
    let builder = match &run.proxy {
        Some(proxy) => builder
            .proxy(reqwest::Proxy::all(proxy).map_err(|e| Error::config(e.to_string()))?)
            .redirect(if follow {
                reqwest::redirect::Policy::limited(10)
            } else {
                reqwest::redirect::Policy::none()
            }),
        None => {
            let target = origin(&run.target);
            builder
                .no_proxy()
                .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                    if !follow
                        || attempt.previous().len() >= 10
                        || origin(attempt.url().as_str()) != target
                    {
                        attempt.stop()
                    } else {
                        attempt.follow()
                    }
                }))
        }
    };
    builder
        .build()
        .map_err(|e| Error::config(format!("native kit runtime HTTP client: {e}")))
}

/// `js_engine._jwt_credential_identifiers`: the identity claims a JWT's payload carries.
fn jwt_credential_identifiers(token: &str) -> Vec<String> {
    use base64::Engine as _;
    const KEYS: &[&str] = &[
        "email",
        "username",
        "preferred_username",
        "upn",
        "login",
        "name",
        "sub",
        "uuid",
        "guid",
        "user_id",
        "userId",
        "id",
    ];
    let mut parts = token.split('.');
    let (Some(_), Some(segment), Some(_)) = (parts.next(), parts.next(), parts.next()) else {
        return Vec::new();
    };
    let Ok(bytes) =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(segment.trim_end_matches('='))
    else {
        return Vec::new();
    };
    let Ok(Value::Object(data)) = serde_json::from_str::<Value>(&String::from_utf8_lossy(&bytes))
    else {
        return Vec::new();
    };
    let claims = match data.get("data") {
        Some(Value::Object(inner)) => inner,
        _ => &data,
    };
    let mut out: Vec<String> = Vec::new();
    for key in KEYS {
        let text = match claims.get(*key) {
            None | Some(Value::Null) | Some(Value::Bool(_)) => continue,
            Some(v) => py_str(v).trim().to_string(),
        };
        let digits = !text.is_empty() && text.chars().all(|c| c.is_numeric());
        if text.chars().count() >= 4 && !digits && !out.contains(&text) {
            out.push(text);
        }
    }
    out
}

fn load_roster(run: &NativeRun, anonymous: bool) -> Vec<Member> {
    let store = AuthStore::new(run.auth_dir.clone());
    let mut roster: Vec<Member> = run
        .auth
        .iter()
        .map(|name| {
            let meta = run
                .auth_dir
                .clone()
                .unwrap_or_else(AuthStore::default_dir)
                .join(format!("{name}.meta.json"));
            let meta: Value = std::fs::read_to_string(meta)
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or(Value::Null);
            let text = |k: &str| meta.get(k).and_then(Value::as_str).map(str::to_string);
            let tier = meta
                .get("tier")
                .filter(|v| !v.is_boolean())
                .and_then(|v| v.as_i64().or_else(|| v.as_str()?.trim().parse().ok()));
            match store.load(name) {
                Ok(profile) => Member {
                    name: name.clone(),
                    label: text("label"),
                    tier,
                    persona: text("persona"),
                    cohort: text("cohort"),
                    anonymous: false,
                    store: Some(profile),
                    dead: None,
                },
                Err(e) => Member {
                    name: name.clone(),
                    label: text("label"),
                    tier,
                    persona: None,
                    cohort: None,
                    anonymous: false,
                    store: None,
                    dead: Some(e.to_string()),
                },
            }
        })
        .collect();
    if anonymous {
        let taken: HashSet<String> = roster.iter().map(|m| m.name.clone()).collect();
        let mut name = ANONYMOUS_IDENTITY.to_string();
        let mut n = 2;
        while taken.contains(&name) {
            name = format!("{ANONYMOUS_IDENTITY}-{n}");
            n += 1;
        }
        roster.push(Member {
            name,
            label: Some("anonymous".into()),
            tier: None,
            persona: None,
            cohort: None,
            anonymous: true,
            store: None,
            dead: None,
        });
    }
    roster
}

#[derive(Default)]
struct Ledgers {
    executions: Vec<Value>,
    confirmed: Vec<Value>,
    mitigations: Vec<Value>,
    inconclusive: Vec<Value>,
    ambiguous: Vec<Value>,
    auth_skipped: Vec<Value>,
    dispatch_skipped: Vec<Value>,
    template_errors: Vec<Value>,
    executed: u64,
}

fn not_run(cause: &str, template: &str, reason: &str) -> Value {
    json!({"cause": cause, "template": template, "reason": reason})
}

/// Run every kit against the target and write `report.json` and `audit.jsonl`.
/// Returns the Python engine's exit code for the same outcome, and the reason when the
/// run stopped without a report.
pub async fn run(run: &NativeRun) -> Result<(i32, String)> {
    // `_load_scope_or_refuse`: a scope file cxg cannot read refuses the run before
    // anything else happens; no flag is a run on the documented defaults.
    let mut scope_cfg =
        match scope_guard::ScopeConfig::load(run.scope_file.as_deref(), run.destructive_ok) {
            Ok(cfg) => cfg,
            Err(refusal) => {
                eprintln!("✗ {refusal}");
                return Err(Error::config(refusal));
            }
        };
    scope_cfg.target = run.target.clone();
    // The threat model a stamped kit is held to. A SARIF that is present and unreadable
    // refuses the run: no kit may keep an identity nobody could check.
    let model = match identity::load(&run.codebase) {
        Ok(model) => model,
        Err(refusal) => {
            eprintln!("✗ {refusal}");
            return Err(Error::config(refusal));
        }
    };
    if let Some(attestation) = run.attestation.as_ref().filter(|a| !a.is_empty()) {
        scope_cfg.authorization_attestation = attestation.clone();
    }
    std::fs::create_dir_all(&run.session)?;
    let started = Instant::now();
    // `scan_replay.prepare`: --auth narrows to the profiles that load as web identities, and
    // a supplied kit that fails the gate is refused, never run.
    let store = AuthStore::new(run.auth_dir.clone());
    let mut usable: Vec<String> = Vec::new();
    // A program target runs as the operator's own user. An identity reaches it only as the
    // bearer token cxg puts in place of __CXG_TOKEN__, and a run counts for the identity only
    // then (`Engine::cli_run`).
    for name in &run.auth {
        // A desktop identity (an app data directory) is usable only against a program target.
        if !usable.contains(name)
            && store.load(name).is_ok_and(|p| {
                p.kind == "storage_state" || (p.kind == "user_data_dir" && run.program.is_some())
            })
        {
            usable.push(name.clone());
        }
    }
    let narrowed = NativeRun {
        auth: usable,
        ..run.clone()
    };
    let run = &narrowed;
    let mut refusals = Vec::new();
    let mut admitted = Vec::new();
    for path in &run.kits {
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (template, reason) = match std::fs::read_to_string(path) {
            Ok(source) if !kit::is_js_path(path) => (
                preflight::template_id(&source, path),
                preflight::endpoint_refusal(&source, run.destructive_ok, run.auth.len()),
            ),
            Ok(source) => (
                preflight::template_id(&source, path),
                preflight::refusal(&source, run.destructive_ok, run.auth.len()),
            ),
            Err(e) => (stem, Some(e.to_string())),
        };
        match reason {
            Some(reason) => {
                println!("[REFUSED] {template}: {reason}");
                refusals.push(json!({"template": template, "path": path, "reason": reason, "status": "refused"}));
            }
            None => admitted.push(path.clone()),
        }
    }
    if admitted.is_empty() {
        let report = json!({
            "target": run.target,
            "runtime": "native",
            "status": "refused",
            "complete": false,
            "auth_profiles": run.auth.join(","),
            "authoring": {"mode": "no_author", "model_calls": 0, "ranking": false, "generation": false, "mutation_retries": 0},
            "templates_total": 0,
            "templates_executed": 0,
            "probe_executions": [],
            "confirmed_findings": [],
            "mitigation_verifications": [],
            "inconclusive_refusal": [],
            "ambiguous": [],
            "auth_skipped": [],
            "not_run": [],
            "probe_refusals": refusals,
            "rejected_templates": [],
            "chain_skipped": [],
            "identity_withdrawn": [],
            "template_errors": [],
            "hard_killed": false,
            "hard_kill_reason": null,
            "session_dir": run.session,
            "audit_log": run.session.join("audit.jsonl"),
        });
        std::fs::write(
            run.session.join("report.json"),
            serde_json::to_string_pretty(&report)?,
        )?;
        return Ok((4, String::new()));
    }
    let audit = Audit(
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(run.session.join("audit.jsonl"))?,
    );
    let runner_path = run.session.join("cxg-kit-runner.mjs");
    std::fs::write(&runner_path, RUNNER)?;
    let mut audit = audit;
    audit.write(
        json!({"_event": "scan_start", "ts": now(), "target": run.target,
        "runtime": "native", "auth_profiles": run.auth.join(","),
        "attestation": scope_cfg.authorization_attestation,
        "scope": {"method_allowlist": scope_cfg.method_allowlist,
            "destructive_ok": scope_cfg.destructive_ok,
            "max_requests_total": pyfmt_number(scope_cfg.max_requests_total),
            "max_requests_per_endpoint": pyfmt_number(scope_cfg.max_requests_per_endpoint)}}),
    );
    if scope_cfg.authorization_attestation.is_empty() {
        println!("[scope] ⚠  no --attestation supplied. For real engagements, include written authorization text via --attestation or scope.yaml.");
    }
    let guard = scope_guard::ScopeGuard::new(scope_cfg);

    let mut kits = Vec::new();
    let mut ledgers = Ledgers::default();
    for path in &admitted {
        match Kit::parse(path) {
            Ok(k) => kits.push(k),
            Err(e) => ledgers.template_errors.push(json!({"template": path.file_stem().map(|s| s.to_string_lossy().into_owned()), "path": path, "reason": e.to_string()})),
        }
    }
    let mut identity_withdrawn = Vec::new();
    for kit in &mut kits {
        let id = kit.id();
        let file = kit
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if let Some(record) = identity::withdraw(&mut kit.meta, &id, &file, &model) {
            println!(
                "[2c] {file}: {}; its findings will carry no exposure identity",
                record["reason"].as_str().unwrap_or_default()
            );
            identity_withdrawn.push(record);
        } else if let Some(record) = identity::adopt_bound_claim(&mut kit.meta, &id, &file, &model)
        {
            println!(
                "[2c] {file}: {}",
                record["reason"].as_str().unwrap_or_default()
            );
            identity_withdrawn.push(record);
        }
    }
    let anonymous = run.auth.is_empty() || kits.iter().any(Kit::requires_anonymous);
    let client = http_client(run, true)?;
    let oracle_client = http_client(run, false)?;
    let mut engine = Engine {
        run,
        roster: load_roster(run, anonymous),
        client,
        oracle_client,
        audit,
        classifier: ResponseClassifier::default(),
        observations: Vec::new(),
        next_request_id: 0,
        request_bodies: HashMap::new(),
        actors: Vec::new(),
        received: Vec::new(),
        exchanges: BTreeMap::new(),
        failures: Vec::new(),
        liveness: HashMap::new(),
        total_requests: 0,
        sqli_observations: Vec::new(),
        class_oracle_observations: Vec::new(),
        race_observations: Vec::new(),
        race_readbacks: Vec::new(),
        race_batch_seq: 0,
        oast: None,
        oast_host: String::new(),
        oast_observations: Vec::new(),
        oast_reached: BTreeSet::new(),
        scope: guard,
        hard_kill: None,
        program_home: None,
        apps: HashMap::new(),
        android_lease: None,
        android_probe: None,
        stored_markers: Vec::new(),
        storage_reads: Vec::new(),
        ssh_work: None,
        chain_rpc_id: 0,
        process_observations: Vec::new(),
        file_observations: Vec::new(),
        minted_secrets: Vec::new(),
        sealed: Vec::new(),
        markers: Vec::new(),
        udp_pins: BTreeMap::new(),
        grpc_set: run.grpc_descriptor_set.as_ref().map(|path| {
            std::fs::read(path)
                .map_err(|e| format!("--grpc-descriptor-set {}: {e}", path.display()))
                .and_then(|bytes| {
                    grpc::load_descriptor_set(&bytes)
                        .map_err(|e| format!("--grpc-descriptor-set {}: {e}", path.display()))
                })
        }),
        grpc_reflected: grpc::base_pool(),
        grpc_reflect_notes: HashMap::new(),
    };
    match &engine.grpc_set {
        Some(Ok(pool)) => eprintln!(
            "  · gRPC descriptors: services {}",
            grpc::known_services(pool).join(", ")
        ),
        Some(Err(e)) => eprintln!("  ⚠ {e}"),
        None => {}
    }
    if let Some(config) = &run.oast {
        let session = oast::Session::open(config).await;
        eprintln!(
            "[oast] {}",
            if session.pollable {
                "POLLABLE — cxg reads the callbacks and confirms them itself"
            } else {
                "INJECT-ONLY — cxg cannot read the callbacks; confirm them yourself"
            }
        );
        if !session.reason.is_empty() {
            eprintln!("       {}", session.reason);
        }
        // An explicit --oast value is planted as the operator wrote it; otherwise the host
        // comes from the session.
        engine.oast_host = match config {
            oast::OastConfig::External(h) => h.trim().trim_end_matches('/').to_string(),
            _ => session.host.trim().trim_end_matches('/').to_string(),
        };
        engine.oast = Some(session);
    }
    engine.check_liveness().await;
    let mut seen_ids = HashSet::new();

    for kit in &kits {
        dispatch(&mut engine, kit, &mut ledgers, &runner_path, &mut seen_ids).await;
        engine.stop_apps().await;
        if engine.hard_kill.is_some() {
            break;
        }
    }
    // @comment -- "the probe app cxg installed is taken off the device when the run ends, and a failure to remove it is recorded in the audit log"
    engine.remove_probe().await;
    // A hard kill cuts the run short and keeps what it found, as the Python engine's
    // template loop does: the report says so, and the run exits 3 when kits never ran.
    if let Some(reason) = &engine.hard_kill {
        println!("  ⛔ HARD KILL: {reason}");
    }
    let truncated = engine.hard_kill.is_some() && (ledgers.executed as usize) < run.kits.len();
    let mut not_run_rows = ledgers.dispatch_skipped.clone();
    for row in &ledgers.auth_skipped {
        let mut entry = row.clone();
        entry["cause"] = json!("auth_shortfall");
        not_run_rows.push(entry);
    }
    let mut oracle_seen = HashSet::new();
    for f in &ledgers.ambiguous {
        if f["proof_status"] != "unsupported" {
            continue;
        }
        let key = (f["template_id"].clone(), f["vuln_class"].clone());
        if !oracle_seen.insert(key.clone().0.to_string() + &key.1.to_string()) {
            continue;
        }
        let mut row = not_run(
            "no_oracle_for_class",
            key.0.as_str().unwrap_or_default(),
            f["triage_reason"].as_str().unwrap_or_default(),
        );
        row["vuln_class"] = key.1;
        not_run_rows.push(row);
    }
    // The canary is released once every kit has run: an interactsh registration is
    // deregistered, the listener stops accepting callbacks.
    if let Some(mut session) = engine.oast.take() {
        session.shutdown().await;
    }
    let profile_liveness: Vec<Value> = engine
        .roster
        .iter()
        .filter_map(|m| engine.liveness.get(&m.name).cloned())
        .collect();
    let dead: Vec<String> = engine
        .roster
        .iter()
        .filter(|m| m.dead.is_some())
        .map(|m| m.name.clone())
        .collect();
    let auth_mode = if run.auth.is_empty() {
        "anonymous"
    } else if anonymous {
        "mixed"
    } else {
        "authenticated"
    };
    let mut exchanges: Map<String, Value> = Map::new();
    exchanges.insert(exchange::HTTP.into(), json!(engine.total_requests));
    for (channel, n) in &engine.exchanges {
        exchanges.insert((*channel).into(), json!(n));
    }
    let report = json!({
        "target": run.target,
        "runtime": "native",
        "auth_profiles": run.auth.join(","),
        "auth_mode": auth_mode,
        "authoring": {"mode": "no_author", "model_calls": 0, "ranking": false, "generation": false, "mutation_retries": 0},
        "templates_total": run.kits.len(),
        "templates_executed": ledgers.executed,
        "probe_executions": ledgers.executions,
        "confirmed_findings": ledgers.confirmed,
        "mitigation_verifications": ledgers.mitigations,
        "inconclusive_refusal": ledgers.inconclusive,
        "ambiguous": ledgers.ambiguous,
        "auth_skipped": ledgers.auth_skipped,
        "not_run": not_run_rows,
        "probe_refusals": refusals,
        "rejected_templates": [],
        "chain_skipped": [],
        "identity_withdrawn": identity_withdrawn,
        "template_errors": ledgers.template_errors,
        "request_failures": engine.failures,
        "dead_profiles": dead,
        "profile_liveness": profile_liveness,
        "hard_killed": engine.hard_kill.is_some(),
        "hard_kill_reason": engine.hard_kill.clone().unwrap_or_default(),
        "scope_stats": engine.scope.stats(),
        "exchanges": exchanges,
        "oast_canary": run.oast_canary,
        "session_dir": run.session,
        "audit_log": run.session.join("audit.jsonl"),
        "duration_seconds": (started.elapsed().as_secs_f64() * 100.0).round() / 100.0,
    });
    std::fs::write(
        run.session.join("report.json"),
        serde_json::to_string_pretty(&report)?,
    )?;
    let count = |key: &str| report[key].as_array().map_or(0, Vec::len);
    let status = if report["profile_liveness"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|r| r["alive"] != true))
        || count("request_failures") > 0
    {
        "incomplete"
    } else if truncated {
        "truncated"
    } else if count("probe_refusals") + count("not_run") + count("template_errors") > 0 {
        "refused"
    } else {
        "ok"
    };
    engine.audit.write(json!({"_event": "scan_end", "ts": now(), "status": status,
        "profile_liveness": report["profile_liveness"], "duration_seconds": report["duration_seconds"],
        "confirmed_findings": count("confirmed_findings"),
        "mitigation_verifications": count("mitigation_verifications"),
        "ambiguous": count("ambiguous"), "templates_total": report["templates_total"],
        "templates_executed": report["templates_executed"], "scope_stats": report["scope_stats"]}));
    let _ = std::fs::remove_file(&runner_path);
    Ok((
        if report["profile_liveness"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r["alive"] != true))
        {
            5
        } else if truncated {
            3
        } else if report["confirmed_findings"]
            .as_array()
            .is_some_and(|r| !r.is_empty())
        {
            2
        } else {
            0
        },
        String::new(),
    ))
}

// @comment -- "The overlap stamp is written only from bodies cxg itself received during this dispatch; a kit's own copy of the key is discarded, so a kit cannot supply the evidence that confirms its cross-identity claim."
/// `JsEngine._attach_overlap_observation`: for a finding judged by the overlap proof, stamps
/// which of the identifiers it claims each identity's received bodies held. Decided on the
/// class triage judges the finding by, so the set that stamps and the set that reads cannot
/// drift apart. Any template copy of the key is discarded either way.
// @comment -- "Stamps _cxg_sqli_timing / _cxg_sqli_extract / _cxg_sqli_boolean only from the engine's own oracle records bound to this finding's endpoint; any kit copy was already discarded, so the SQL-injection proof can read nothing a kit wrote."
/// `JsEngine._attach_sqli_evidence`: split the bound records by their oracle tag.
fn attach_sqli_evidence(f: &mut Map<String, Value>, observations: &[Value]) {
    let mut grouped: Vec<(&str, Vec<Value>)> = Vec::new();
    for key in [
        sqli_oracle::TIMING_KEY,
        sqli_oracle::EXTRACT_KEY,
        sqli_oracle::BOOLEAN_KEY,
    ] {
        let records: Vec<Value> = observations
            .iter()
            .filter(|o| {
                o.get("oracle")
                    .and_then(Value::as_str)
                    .and_then(sqli_oracle::key_for)
                    == Some(key)
            })
            .cloned()
            .collect();
        if !records.is_empty() {
            grouped.push((key, records));
        }
    }
    if grouped.is_empty() {
        return;
    }
    let ev = f.get("evidence").cloned().unwrap_or(Value::Null);
    let mut ev = if !triage::truthy(&ev) {
        if f.get("confirmed") == Some(&Value::Bool(true)) {
            return;
        }
        Map::new()
    } else {
        match ev {
            Value::Object(o) => o,
            other => {
                let mut m = Map::new();
                m.insert("_raw_evidence".into(), json!(py_str(&other)));
                m
            }
        }
    };
    for (key, records) in grouped {
        ev.insert(key.into(), Value::Array(records));
    }
    f.insert("evidence".into(), Value::Object(ev));
}

/// Stamps, for each identity, the claimed identifiers that appeared in what cxg received as
/// that identity on any channel, and (under `via`) which channels they arrived on.
fn attach_overlap_observation(
    f: &mut Map<String, Value>,
    vuln_class: &str,
    received: &[exchange::Received],
) {
    if !triage::overlap_proof_applies(vuln_class) {
        return;
    }
    let claimed = match f.get("evidence") {
        Some(Value::Object(ev)) => triage::overlap_identifiers(overlap_claim(ev)),
        _ => Vec::new(),
    };
    let mut by_identity = Map::new();
    let mut via = Map::new();
    if !claimed.is_empty() {
        let mut names: Vec<&str> = Vec::new();
        for r in received {
            if !names.contains(&r.identity.as_str()) {
                names.push(&r.identity);
            }
        }
        for name in names {
            let mut found: Vec<Value> = Vec::new();
            let mut channels: Vec<&str> = Vec::new();
            for ident in &claimed {
                let holding: Vec<&exchange::Received> = received
                    .iter()
                    .filter(|r| {
                        r.identity == name
                            && triage::identifier_in_body(ident, &r.text, r.sha256.as_deref())
                    })
                    .collect();
                if holding.is_empty() {
                    continue;
                }
                found.push(json!(ident));
                for r in holding {
                    if !channels.contains(&r.channel) {
                        channels.push(r.channel);
                    }
                }
            }
            if !found.is_empty() {
                by_identity.insert(name.to_string(), Value::Array(found));
                via.insert(name.to_string(), json!(channels));
            }
        }
    }
    let stamp = if by_identity.is_empty() {
        Value::Null
    } else {
        json!({"by_identity": by_identity, "via": via})
    };
    stamp_reserved(f, triage::OBSERVED_OVERLAP_KEY, stamp);
}

/// `mutator._evidence_value(ev, "cross_identity_overlap")`: top level, then one envelope deep.
fn overlap_claim(ev: &Map<String, Value>) -> Option<&Value> {
    let key = triage::OVERLAP_KEY;
    if let Some(v) = ev.get(key).filter(|v| !v.is_null()) {
        return Some(v);
    }
    ["raw", "result"].iter().find_map(|k| {
        ev.get(*k)
            .and_then(Value::as_object)
            .and_then(|n| n.get(key))
            .filter(|v| !v.is_null())
    })
}

async fn dispatch(
    engine: &mut Engine<'_>,
    kit: &Kit,
    ledgers: &mut Ledgers,
    runner_path: &Path,
    seen_ids: &mut HashSet<String>,
) {
    let id = kit.id();
    let vuln_class = kit.vuln_class();
    let path = kit.path.to_string_lossy().into_owned();
    let missing: Vec<String> = kit
        .capabilities()
        .into_iter()
        .filter(|c| !NATIVE_CAPABILITIES.contains(&c.as_str()))
        .collect();
    if !missing.is_empty() {
        ledgers.dispatch_skipped.push(not_run(
            "capability_missing",
            &id,
            &format!(
                "requires {} which the native kit runtime does not offer yet",
                missing.join(", ")
            ),
        ));
        return;
    }
    // A kit's primitives must fit the run's target: cxg.cli and cxg.file drive a program,
    // and the HTTP-only capabilities need an HTTP target.
    let caps = kit.capabilities();
    let wants_program = caps.contains(kit::CLI_CAPABILITY) || caps.contains(kit::FILE_CAPABILITY);
    let wants_http = caps
        .iter()
        .any(|c| matches!(c.as_str(), "http_raw" | "websocket"));
    // An Android app is a program target for cxg.app alone: there is no local binary to run
    // and no home of its own to read files back from.
    let local_program = engine
        .run
        .program
        .as_ref()
        .is_some_and(|p| p.android.is_none());
    if wants_program && !local_program {
        ledgers.dispatch_skipped.push(not_run(
            "target_kind",
            &id,
            &format!(
                "calls cxg.cli or cxg.file, which drive a program target (cli://<binary>); this run's target is {}",
                engine.run.target
            ),
        ));
        return;
    }
    if wants_http && engine.run.program.is_some() {
        ledgers.dispatch_skipped.push(not_run(
            "target_kind",
            &id,
            &format!(
                "needs an HTTP target; this run's target is the program {}",
                engine.run.target
            ),
        ));
        return;
    }
    let unported = kit.unported_namespace_uses();
    if !unported.is_empty() {
        let names: Vec<String> = unported.iter().map(|ns| format!("cxg.{ns}")).collect();
        ledgers.dispatch_skipped.push(not_run(
            "capability_missing",
            &id,
            &format!(
                "calls {} which the native kit runtime does not offer yet",
                names.join(", ")
            ),
        ));
        return;
    }
    if triage::SANDBOX_GATED_CLASSES.contains(&vuln_class.trim().to_lowercase().as_str()) {
        ledgers.dispatch_skipped.push(not_run(
            "sandbox_gate",
            &id,
            "destructive class: runs only on an operator-authorized disposable sandbox, which the native kit runtime does not offer",
        ));
        return;
    }
    let roles = match kit.identity_requirements() {
        Ok(r) => r,
        Err(e) => {
            ledgers
                .template_errors
                .push(json!({"template": id, "path": path, "reason": e}));
            ledgers.executions.push(json!({"template": id, "path": path, "status": "errored", "findings": 0, "reason": e, "duration_ms": 0}));
            return;
        }
    };
    let refusal_statuses = match kit.refusal_statuses() {
        Ok(s) => s,
        Err(e) => {
            ledgers
                .template_errors
                .push(json!({"template": id, "path": path, "reason": e}));
            ledgers.executions.push(json!({"template": id, "path": path, "status": "errored", "findings": 0, "reason": e, "duration_ms": 0}));
            return;
        }
    };
    let need = kit.requires_auth_count();
    let authed: Vec<usize> = (0..engine.roster.len())
        .filter(|&i| !engine.roster[i].anonymous)
        .collect();
    let guest = (0..engine.roster.len()).find(|&i| engine.roster[i].anonymous);
    let bindings: Vec<(String, usize)>;
    let pool: Vec<usize>;
    let window: Vec<usize>;
    if let Some(roles) = &roles {
        let by_name = |name: &str| -> Option<usize> {
            if name == ANONYMOUS_IDENTITY {
                guest
            } else {
                authed
                    .iter()
                    .copied()
                    .find(|&i| engine.roster[i].name == name)
            }
        };
        let missing: Vec<String> = roles
            .iter()
            .filter(|(_, n)| by_name(n).is_none())
            .map(|(r, _)| r.clone())
            .collect();
        if !missing.is_empty() {
            let anon_only = missing.iter().all(|r| {
                roles
                    .iter()
                    .any(|(role, n)| role == r && n == ANONYMOUS_IDENTITY)
            });
            let kind = if missing.iter().any(|r| {
                roles
                    .iter()
                    .any(|(role, n)| role == r && n == ANONYMOUS_IDENTITY)
            }) {
                "identity"
            } else {
                "authenticated identity"
            };
            let required: Map<String, Value> =
                roles.iter().map(|(r, n)| (r.clone(), json!(n))).collect();
            ledgers.auth_skipped.push(json!({"template": id,
                "reason_kind": if anon_only { "no_anonymous_surface" } else { "missing_authenticated_context" },
                "required_auth_count": need, "available_auth_count": authed.len(),
                "required_identities": required, "missing_roles": missing,
                "reason": format!("missing {kind} roles: {}", missing.join(", "))}));
            return;
        }
        bindings = roles
            .iter()
            .map(|(r, n)| (r.clone(), by_name(n).unwrap()))
            .collect();
        window = bindings.iter().map(|(_, i)| *i).collect();
        pool = window
            .iter()
            .copied()
            .filter(|&i| !engine.roster[i].anonymous)
            .collect();
    } else {
        bindings = authed
            .iter()
            .take(need.max(0) as usize)
            .enumerate()
            .map(|(n, &i)| (format!("identity_{}", n + 1), i))
            .collect();
        window = authed.iter().take(need.max(0) as usize).copied().collect();
        pool = authed.clone();
    }
    let pool = if need <= 0 {
        let Some(guest) = guest else {
            let reason = "declares requires_auth_count=0 (anonymous-capable) but this run opened no anonymous surface to dispatch it on";
            ledgers.auth_skipped.push(
                json!({"template": id, "reason_kind": "no_anonymous_surface",
                "required_auth_count": 0, "available_auth_count": authed.len(), "reason": reason}),
            );
            return;
        };
        vec![guest]
    } else {
        if need as usize > authed.len() {
            let reason = format!(
                "requires {need} authenticated identit{}; this run has {} (anonymous surfaces do not count)",
                if need == 1 { "y" } else { "ies" },
                authed.len()
            );
            ledgers.auth_skipped.push(json!({"template": id, "reason_kind": "missing_authenticated_context",
                "required_auth_count": need, "available_auth_count": authed.len(), "reason": reason}));
            return;
        }
        pool
    };
    let dead: Vec<String> = window
        .iter()
        .filter(|&&i| engine.roster[i].dead.is_some())
        .map(|&i| engine.roster[i].name.clone())
        .collect();
    if !dead.is_empty() {
        let reason = format!("unavailable profile(s): {}", dead.join(", "));
        ledgers.auth_skipped.push(json!({"template": id, "reason_kind": "dead_profile", "profiles": dead, "reason": reason}));
        ledgers.executions.push(json!({"template": id, "path": path, "status": "incomplete", "reason": reason, "findings": 0}));
        return;
    }
    let pool: Vec<usize> = pool
        .into_iter()
        .filter(|&i| engine.roster[i].dead.is_none())
        .collect();
    let Some(&first) = pool.first() else {
        let reason = "no live identity to run it as";
        ledgers.auth_skipped.push(json!({"template": id, "reason_kind": "dead_profile", "profiles": [], "reason": reason}));
        ledgers.executions.push(json!({"template": id, "path": path, "status": "incomplete", "reason": reason, "findings": 0}));
        return;
    };
    let mut runner = first;
    if PRIVESC_LIKE_CLASSES.contains(&vuln_class.as_str())
        && engine.roster.iter().any(|m| m.tier.is_some())
    {
        if let Some(&lowest) = pool
            .iter()
            .min_by_key(|&&i| engine.roster[i].tier.unwrap_or(50))
        {
            runner = lowest;
        }
    }

    let descriptors: Vec<Value> = engine
        .roster
        .iter()
        .enumerate()
        .map(|(i, m)| m.descriptor(i))
        .collect();
    let named: Vec<&Value> = descriptors
        .iter()
        .zip(&engine.roster)
        .filter(|(_, m)| !m.anonymous)
        .map(|(d, _)| d)
        .collect();
    let (lowest, highest) = rank(&named);
    // A program target's kit gets a home of its own, made fresh, which every run of the
    // program uses as HOME and which cxg.file.read reads back from.
    engine.program_home = None;
    if engine.run.program.is_some() {
        match program::make_home(&engine.run.session.join("program-home"), &id) {
            Ok(home) => engine.program_home = Some(home),
            Err(e) => {
                let reason = format!("could not make the program's home directory: {e}");
                ledgers
                    .template_errors
                    .push(json!({"template": id, "path": path, "reason": reason}));
                ledgers.executions.push(json!({"template": id, "path": path, "status": "errored", "findings": 0, "reason": reason, "duration_ms": 0}));
                return;
            }
        }
    }
    let program_descriptor = match (&engine.run.program, &engine.program_home) {
        (Some(p), Some(home)) => p.descriptor(home),
        _ => Value::Null,
    };
    let init = json!({
        "program": program_descriptor,
        "source": kit.source,
        "target": engine.run.target,
        "profile": descriptors[runner],
        "profiles": descriptors,
        "lowest_privilege": lowest,
        "highest_privilege": highest,
        "bindings": bindings.iter().map(|(r, i)| (r.clone(), json!(i))).collect::<Map<String, Value>>(),
        "unsupported": kit::unported_namespaces(),
        "oast": {
            "host": engine.oast_host,
            "session": engine.oast.is_some(),
            "pollable": engine.oast.as_ref().is_some_and(|s| s.pollable),
            "url_mode": engine.oast.as_ref().map_or("subdomain", |s| s.url_mode.as_str()),
            "redirect": engine.oast.as_ref().is_some_and(oast::Session::redirect_available),
            "tls_host": engine.oast.as_ref().and_then(|s| s.tls_host.clone()),
        },
    });
    let init_path = engine
        .run
        .session
        .join(format!("kit-init-{}.json", ledgers.executions.len()));
    let dispatch_started = Instant::now();
    let failure_mark = engine.failures.len();
    // A kit's assertions name only its own requests, so the bodies kept for them are this
    // kit's alone; without this they would pile up for the whole run, each up to
    // BODY_OBS_MAX_CHARS.
    engine.request_bodies.clear();
    let http_mark = engine.observations.len();
    let actor_mark = engine.actors.len();
    let body_mark = engine.received.len();
    let sqli_mark = engine.sqli_observations.len();
    let class_mark = engine.class_oracle_observations.len();
    let race_mark = engine.race_observations.len();
    let race_readback_mark = engine.race_readbacks.len();
    let oast_mark = engine.oast_observations.len();
    let process_mark = engine.process_observations.len();
    let file_mark = engine.file_observations.len();
    let minted_mark = engine.minted_secrets.len();
    let sealed_mark = engine.sealed.len();
    let marker_mark = engine.markers.len();
    let stored_mark = engine.stored_markers.len();
    let storage_mark = engine.storage_reads.len();
    engine.audit.request(
        "engine",
        &id,
        "TEMPLATE_START",
        "",
        0,
        0.0,
        "",
        "",
        "engine",
        "template_start",
    );
    let outcome = if kit.endpoint {
        Box::pin(endpoint::execute(engine, kit, &id, runner, &init)).await
    } else {
        let outcome = match std::fs::write(&init_path, init.to_string()) {
            Ok(()) => execute(engine, &id, runner, runner_path, &init_path).await,
            Err(e) => Err(e.to_string()),
        };
        let _ = std::fs::remove_file(&init_path);
        outcome
    };
    // The guard halted the run inside this kit. As in the Python engine, the kit is
    // recorded as errored but neither counted as executed nor as a template error: its
    // findings are never read, and the run stops after it.
    if engine.hard_kill.is_some() {
        let failures: Vec<&str> = engine.failures[failure_mark..]
            .iter()
            .filter_map(|f| f["reason"].as_str())
            .collect();
        let reason = if failures.is_empty() {
            "no conclusive engine verdict (silence is not refutation)".to_string()
        } else {
            failures.join("; ")
        };
        ledgers
            .executions
            .push(json!({"template": id, "path": path, "status": "errored",
            "findings": 0, "reason": reason,
            "duration_ms": dispatch_started.elapsed().as_millis() as u64}));
        return;
    }
    ledgers.executed += 1;
    let marks = (
        ledgers.confirmed.len(),
        ledgers.mitigations.len(),
        ledgers.template_errors.len(),
        ledgers.inconclusive.len(),
        ledgers.ambiguous.len(),
    );
    match outcome {
        Err(reason) => ledgers
            .template_errors
            .push(json!({"template": id, "path": path, "reason": reason})),
        Ok(findings) => {
            let http_seen: Vec<Value> = engine.observations[http_mark..].to_vec();
            let actor_seen: Vec<String> = engine.actors[actor_mark..].to_vec();
            let body_seen: Vec<exchange::Received> = engine.received[body_mark..].to_vec();
            let sqli_seen: Vec<Value> = engine.sqli_observations[sqli_mark..].to_vec();
            let class_seen: Vec<Value> = engine.class_oracle_observations[class_mark..].to_vec();
            let race_seen: Vec<Value> = engine.race_observations[race_mark..].to_vec();
            let race_readback_seen: Vec<Value> =
                engine.race_readbacks[race_readback_mark..].to_vec();
            let mut oast_seen: Vec<Value> = engine.oast_observations[oast_mark..].to_vec();
            mark_oast_reach(&mut oast_seen, &mut engine.oast_reached);
            let process_seen: Vec<Value> = engine.process_observations[process_mark..].to_vec();
            let file_seen: Vec<Value> = engine.file_observations[file_mark..].to_vec();
            let stored_secret =
                engine.stored_secrets(&file_seen, &engine.minted_secrets[minted_mark..]);
            let file_seen: Vec<Value> = file_seen
                .into_iter()
                .map(|mut f| {
                    if let Some(o) = f.as_object_mut() {
                        o.remove("_text");
                    }
                    f
                })
                .collect();
            let mut oracle_seen = sqli_seen.clone();
            oracle_seen.extend(class_seen.iter().cloned());
            let siblings: Vec<Map<String, Value>> = findings
                .iter()
                .filter_map(|f| f.as_object().cloned())
                .collect();
            let runner_name = engine.roster[runner].name.clone();
            for raw in findings {
                let Value::Object(mut f) = raw else {
                    ledgers
                        .template_errors
                        .push(json!({"template": id, "path": path,
                        "reason": "cxgProbe returned a finding that is not an object"}));
                    continue;
                };
                let fid = f
                    .get("id")
                    .filter(|v| triage::truthy(v))
                    .map(py_str)
                    .unwrap_or_else(|| format!("{vuln_class}-finding"));
                if !seen_ids.insert(fid.clone()) {
                    continue;
                }
                let mut whole = Value::Object(f);
                discard_template_stamps(&mut whole);
                let Value::Object(stripped) = whole else {
                    unreachable!()
                };
                f = stripped;
                oast::attach_evidence(&mut f, &oast_seen);
                let sqli_bound = oracle_bind::observations_for_finding(
                    &engine.run.target,
                    &f,
                    &sqli_seen,
                    &siblings,
                );
                attach_sqli_evidence(&mut f, &sqli_bound);
                let binding_failure = oracle_bind::binding_failure(
                    &engine.run.target,
                    &f,
                    &vuln_class,
                    &oracle_seen,
                    &siblings,
                );
                let identity_roles: Map<String, Value> = if roles.is_some() {
                    bindings
                        .iter()
                        .filter(|(_, i)| actor_seen.contains(&engine.roster[*i].name))
                        .map(|(r, i)| (r.clone(), json!(engine.roster[*i].name)))
                        .collect()
                } else {
                    Map::new()
                };
                stamp_reserved(&mut f, "_cxg_identity_roles", Value::Object(identity_roles));
                // `_attach_capability_oracles`: a race finding, by the vuln_class the finding
                // itself names, carries the batches and readbacks the engine performed.
                let own_class = f
                    .get("vuln_class")
                    .filter(|v| triage::truthy(v))
                    .map(py_str)
                    .unwrap_or_default();
                if own_class.trim().to_lowercase() == "race_condition" {
                    stamp_reserved(&mut f, "_cxg_race_obs", Value::Array(race_seen.clone()));
                    stamp_reserved(
                        &mut f,
                        "_cxg_race_readback",
                        Value::Array(race_readback_seen.clone()),
                    );
                }
                // What cxg observed of a program target: every run and how it ended, every
                // file read back, and which of those files held a secret the canary served.
                if engine.run.program.is_some() {
                    stamp_reserved(
                        &mut f,
                        triage::PROCESS_KEY,
                        Value::Array(process_seen.clone()),
                    );
                    stamp_reserved(&mut f, triage::FILES_KEY, Value::Array(file_seen.clone()));
                }
                let sealed_seen: Vec<Value> = engine.sealed[sealed_mark..]
                    .iter()
                    .filter(|s| s.template == id)
                    .map(|s| {
                        json!({"label": s.label, "sha256": program::sha256_hex(s.value.as_bytes()),
                        "length": s.value.chars().count(), "seen_before": s.seen_before,
                        "claims": s.claims, "matched": s.matched})
                    })
                    .collect();
                stamp_reserved(&mut f, triage::SEALED_KEY, Value::Array(sealed_seen));
                let markers_seen: Vec<Value> = engine.markers[marker_mark..]
                    .iter()
                    .filter(|m| m.template == id)
                    .map(marker::Marker::stamp)
                    .collect();
                stamp_reserved(
                    &mut f,
                    triage::ENGINE_MARKER_KEY,
                    Value::Array(markers_seen),
                );
                // What cxg.app.storage found of this template's markers in an Android app.
                if engine
                    .run
                    .program
                    .as_ref()
                    .is_some_and(|p| p.android.is_some())
                {
                    let stored: Vec<Value> = engine.stored_markers[stored_mark..]
                        .iter()
                        .filter(|r| r["template_id"] == id)
                        .cloned()
                        .collect();
                    let read = engine.storage_reads[storage_mark..]
                        .iter()
                        .any(|t| t.as_str() == id);
                    stamp_reserved(
                        &mut f,
                        triage::STORED_MARKER_KEY,
                        if read {
                            json!({"files": stored})
                        } else {
                            Value::Null
                        },
                    );
                }
                if !engine.minted_secrets[minted_mark..].is_empty() {
                    stamp_reserved(
                        &mut f,
                        triage::STORED_SECRET_KEY,
                        json!({"secrets_staged": engine.minted_secrets.len() - minted_mark,
                            "files": stored_secret.clone()}),
                    );
                }
                engine.attach_actor_evidence(&mut f, &runner_name, &actor_seen);
                attach_overlap_observation(&mut f, &vuln_class, &body_seen);
                if vuln_class.trim().eq_ignore_ascii_case("auth_api") {
                    let creds = engine.credential_ids();
                    stamp_reserved(&mut f, triage::CREDENTIAL_IDS_KEY, Value::Object(creds));
                }
                // `_attach_class_oracles`: every class-oracle record bound to this finding,
                // under its reserved key whatever class the kit declared, so a mislabelled
                // finding still reaches the proof registry.
                let class_bound = oracle_bind::observations_for_finding(
                    &engine.run.target,
                    &f,
                    &class_seen,
                    &siblings,
                );
                for key in class_oracle::keys() {
                    let records: Vec<Value> = class_bound
                        .iter()
                        .filter(|o| o.get("reserved_key").and_then(Value::as_str) == Some(key))
                        .filter_map(|o| o.get("record").filter(|r| r.is_object()).cloned())
                        .collect();
                    stamp_reserved(&mut f, key, Value::Array(records));
                }
                let missing_authn = engine
                    .missing_authn_for(&f, kit, &vuln_class, &bindings, &http_seen)
                    .await;
                stamp_reserved(
                    &mut f,
                    missing_authn::EVIDENCE_KEY,
                    missing_authn.clone().unwrap_or(Value::Null),
                );
                let control = engine.refusal_control_for(&f, &http_seen, &refusal_statuses);
                let interference = engine.interference_for(&f, &http_seen);
                stamp_reserved(
                    &mut f,
                    "_cxg_http_interference",
                    Value::Array(interference.clone()),
                );
                stamp_reserved(&mut f, "_cxg_refusal_control", control.clone());
                // `_excluded_records_for`: only for a cross-identity class as the kit's own
                // finding names it, and only records bound uniquely to its endpoint.
                let raw_class = f
                    .get("vuln_class")
                    .filter(|v| triage::truthy(v))
                    .map(py_str)
                    .unwrap_or_default();
                let excluded = if triage::is_cross_identity(&triage::canonical(&raw_class)) {
                    let seen: Vec<Value> = class_seen
                        .iter()
                        .filter(|o| {
                            o.get("reserved_key").and_then(Value::as_str)
                                == Some(excluded_records::EVIDENCE_KEY)
                        })
                        .cloned()
                        .collect();
                    let bound: Vec<Value> = oracle_bind::observations_for_finding(
                        &engine.run.target,
                        &f,
                        &seen,
                        &siblings,
                    )
                    .into_iter()
                    .map(|o| match o.get("record") {
                        Some(r @ Value::Object(_)) => r.clone(),
                        _ => json!({}),
                    })
                    .collect();
                    excluded_records::combine(&bound)
                } else {
                    None
                };
                stamp_reserved(
                    &mut f,
                    excluded_records::EVIDENCE_KEY,
                    excluded.clone().unwrap_or(Value::Null),
                );
                let mut liveness = engine.denial_liveness(&control, &http_seen, &refusal_statuses);
                if let Some(record) = excluded
                    .as_ref()
                    .filter(|r| r.get("verdict").and_then(Value::as_str) == Some("refuted"))
                {
                    // A filtered-list refutation rests on both sessions it read through.
                    let pair = json!({"control": record.get("reference_profile").cloned().unwrap_or(Value::Null),
                        "attacker": record.get("attacker").cloned().unwrap_or(Value::Null)});
                    liveness.extend(engine.denial_liveness(&pair, &http_seen, &refusal_statuses));
                    liveness.sort();
                    liveness.dedup();
                }
                // @comment -- "The kit's own paired-control or overlap statements, checked against this kit's traffic. A profile the check proved live (served as a control, or a refusal carrying the kit's stated session marker) is no longer an unproven session."
                let facts = |name: &str| {
                    engine.index_of(name).map(|i| kit_assertions::ProfileFacts {
                        anonymous: engine.roster[i].anonymous,
                        tier: engine.roster[i].tier,
                    })
                };
                let asserted = kit_assertions::evaluate(
                    &f,
                    &http_seen,
                    &engine.request_bodies,
                    &refusal_statuses,
                    &facts,
                );
                stamp_reserved(
                    &mut f,
                    kit_assertions::EVIDENCE_KEY,
                    asserted.clone().unwrap_or(Value::Null),
                );
                if let Some(live) = asserted
                    .as_ref()
                    .filter(|r| r["verdict"] != "inconclusive")
                    .and_then(|r| r["live_profiles"].as_array())
                {
                    liveness.retain(|n| !live.iter().any(|l| l.as_str() == Some(n.as_str())));
                }
                let model_class = f.get("vuln_class").cloned();
                let model_vuln_class = match &model_class {
                    Some(v) if triage::truthy(v) && py_str(v) != vuln_class => v.clone(),
                    _ => kit.header("model_vuln_class"),
                };
                f.insert("model_vuln_class".into(), model_vuln_class.clone());
                f.insert("vuln_class".into(), json!(vuln_class));
                // @comment -- "An injection refutation rests on the sessions that sent the check's requests. Each signed-in one must be proven live again after the test, so an app that signed the tester out (even one whose sign-in page answers 200) cannot read as fixed."
                if let Some(found) = triage::injection_refutation(&f, &refusal_statuses)
                    .filter(|found| found.held.is_none())
                {
                    for name in &found.identities {
                        if !engine.live_after_test(name).await && !liveness.contains(name) {
                            liveness.push(name.clone());
                        }
                    }
                    liveness.sort();
                }
                let ctx = triage::Context {
                    route_access: kit.route_access(),
                    refusal_control: Some(control).filter(|c| !c.is_null()),
                    session_liveness: liveness,
                    http_interference: interference,
                    oracle_binding_failure: binding_failure,
                    missing_authn,
                    excluded_records: excluded,
                    refusal_statuses: refusal_statuses.clone(),
                    kit_assertions: asserted,
                };
                let verdict = triage::classify(&f, &ctx);
                let description = f.get("description").map(py_str).unwrap_or_default();
                let row = json!({
                    "id": fid,
                    "vuln_class": vuln_class,
                    "severity": f.get("severity").filter(|v| triage::truthy(v)).map(py_str).unwrap_or_else(|| kit.severity()),
                    "confirmed": f.get("confirmed").is_some_and(triage::truthy),
                    "target": engine.run.target,
                    "endpoint": f.get("endpoint").cloned().unwrap_or(json!("")),
                    "description": description,
                    "evidence": f.get("evidence").filter(|v| triage::truthy(v)).cloned().unwrap_or(json!({})),
                    "payload": f.get("payload").filter(|v| !v.is_null()).map(|v| json!(py_str(v))).unwrap_or(Value::Null),
                    "hypothesis_id": id,
                    "threat_id": kit.header("threat_id"),
                    "annotation": kit.exposure_annotation(),
                    "asset": kit.header("exposure_asset"),
                    "threat": kit.header("exposure_threat"),
                    "claim_key": kit.header("exposure_claim_key"),
                    "boundary_claim_key": kit.header("boundary_claim_key"),
                    "template_id": id,
                    "model_vuln_class": model_vuln_class,
                    "oracle_routed_from": null,
                    "original_claim": null,
                    "triage": verdict.kind,
                    "triage_reason": verdict.reason,
                    "reason_kind": verdict.reason_kind,
                    "proof_status": verdict.proof_status.as_str(),
                    "title": description.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(TITLE_MAX).collect::<String>(),
                });
                let mut row = row;
                if let Some(class) = &verdict.routed_to {
                    // `oracle_routed_from`: the engine oracle that fired is the authority on
                    // what was tested; the kit's own claim is kept beside it.
                    let identity_keys = [
                        "hypothesis_id",
                        "threat_id",
                        "annotation",
                        "asset",
                        "threat",
                        "claim_key",
                        "boundary_claim_key",
                    ];
                    let mut original = Map::new();
                    original.insert("vuln_class".into(), row["vuln_class"].clone());
                    original.insert("description".into(), row["description"].clone());
                    for key in identity_keys {
                        original.insert(key.into(), row[key].clone());
                        row[key] = Value::Null;
                    }
                    row["original_claim"] = Value::Object(original);
                    row["oracle_routed_from"] = row["vuln_class"].clone();
                    row["vuln_class"] = json!(class);
                    let description = format!(
                        "Engine oracle proved {class} at {}.",
                        py_str(&row["endpoint"])
                    );
                    row["title"] = json!(description
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .chars()
                        .take(TITLE_MAX)
                        .collect::<String>());
                    row["description"] = json!(description);
                }
                let mut audit_row = row.clone();
                audit_row["_event"] = json!("finding");
                audit_row["ts"] = json!(now());
                engine.audit.write(audit_row);
                match verdict.kind {
                    "confirmed" => ledgers.confirmed.push(row),
                    "refuted" => ledgers.mitigations.push(row),
                    "inconclusive_refusal" => ledgers.inconclusive.push(row),
                    _ => ledgers.ambiguous.push(row),
                }
            }
        }
    }
    let confirmed = ledgers.confirmed.len() - marks.0;
    let status = if confirmed > 0 {
        "confirmed"
    } else if ledgers.mitigations.len() > marks.1 {
        "refuted"
    } else {
        "errored"
    };
    let failures = &engine.failures[failure_mark..];
    let reason = match status {
        "confirmed" => "engine-confirmed finding".to_string(),
        "refuted" => "engine verified mitigation/control".to_string(),
        _ if !failures.is_empty() => failures
            .iter()
            .map(|f| py_str(&f["reason"]))
            .collect::<Vec<_>>()
            .join("; "),
        _ if ledgers.template_errors.len() > marks.2 => {
            py_str(&ledgers.template_errors.last().unwrap()["reason"])
        }
        _ if ledgers.inconclusive.len() > marks.3 => {
            py_str(&ledgers.inconclusive.last().unwrap()["triage_reason"])
        }
        _ if ledgers.ambiguous.len() > marks.4 => {
            py_str(&ledgers.ambiguous.last().unwrap()["triage_reason"])
        }
        _ => "no conclusive engine verdict (silence is not refutation)".to_string(),
    };
    ledgers
        .executions
        .push(json!({"template": id, "path": path, "status": status,
        "findings": confirmed, "reason": reason,
        "duration_ms": dispatch_started.elapsed().as_millis() as u64}));
}

/// `targets.bridge.rank_identities`.
fn rank(identities: &[&Value]) -> (Value, Value) {
    if identities.is_empty() || identities.iter().any(|i| i["tier"].is_null()) {
        return (Value::Null, Value::Null);
    }
    let tiers: Vec<i64> = identities
        .iter()
        .map(|i| i["tier"].as_i64().unwrap_or(0))
        .collect();
    let (lo, hi) = (*tiers.iter().min().unwrap(), *tiers.iter().max().unwrap());
    let pick = |t: i64| {
        if tiers.iter().filter(|&&x| x == t).count() > 1 {
            Value::Null
        } else {
            identities[tiers.iter().position(|&x| x == t).unwrap()].clone()
        }
    };
    (pick(lo), pick(hi))
}

/// The answer to one request from a kit, whichever transport carried it: `{rpc, result}`,
/// or `{rpc, error, name}`.
// @comment -- "Every operation a kit asks for, from the Node runner or the kit endpoint, passes here: what it sends is checked for the run's minted markers before it runs and what came back is searched for them after, so the sent and returned flags a marker proof rests on are the engine's own."
async fn answer(engine: &mut Engine<'_>, id: &str, runner: usize, msg: &Value) -> Value {
    let carried = engine.markers_sent(id, msg);
    let received_before = engine.received.len();
    let reply = Box::pin(answer_op(engine, id, runner, msg)).await;
    let op = msg["op"].as_str().unwrap_or_default();
    engine.join_streams(received_before);
    engine.markers_returned(id, op, received_before, &carried);
    reply
}

async fn answer_op(engine: &mut Engine<'_>, id: &str, runner: usize, msg: &Value) -> Value {
    let rpc = msg.get("rpc").cloned().unwrap_or(Value::Null);
    let http_op = [
        "fetch", "raw", "ws", "oracle", "race", "sqli", "socket", "grpc", "sse", "dns", "ssh",
        "chain",
    ]
    .iter()
    .any(|op| msg["op"] == *op);
    if http_op && engine.run.program.is_some() {
        json!({"rpc": rpc, "name": "CxgUnsupported", "error": format!(
            "cxg.{} talks to a network host, and this run's target is the program {}; drive it with cxg.cli.run",
            py_str(&msg["op"]), engine.run.target)})
    } else if msg["op"] == "cli_run" {
        let idx = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match idx {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.cli.runAs: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(idx) => match engine.cli_run(id, idx, &msg["args"]).await {
                Ok(result) => json!({"rpc": rpc, "result": result}),
                Err(e) => json!({"rpc": rpc, "error": e, "name": "Error"}),
            },
        }
    } else if msg["op"] == "app" {
        let idx = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match idx {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.app.evaluateAs: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(idx) => match engine.app_evaluate(id, idx, &msg["args"]).await {
                Ok(result) => json!({"rpc": rpc, "result": result}),
                Err(e) => json!({"rpc": rpc, "error": e, "name": "Error"}),
            },
        }
    } else if msg["op"] == "ssh" {
        let idx = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match idx {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.ssh.execAs: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(idx) => {
                let result = engine.ssh_exec(id, idx, &msg["args"]).await;
                json!({"rpc": rpc, "result": result})
            }
        }
    } else if msg["op"] == "chain" {
        let idx = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match idx {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.chain: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(idx) => {
                let result = engine.chain(id, idx, &msg["args"]).await;
                json!({"rpc": rpc, "result": result})
            }
        }
    } else if msg["op"] == "app_probe" {
        match engine.app_probe(id, &msg["args"]).await {
            Ok(result) => json!({"rpc": rpc, "result": result}),
            Err(e) => json!({"rpc": rpc, "error": e, "name": "Error"}),
        }
    } else if msg["op"] == "app_storage" {
        match engine.app_storage(id).await {
            Ok(result) => json!({"rpc": rpc, "result": result}),
            Err(e) => json!({"rpc": rpc, "error": e, "name": "Error"}),
        }
    } else if msg["op"] == "file_read" {
        match engine.file_read(id, runner, &msg["path"]) {
            Ok(result) => json!({"rpc": rpc, "result": result}),
            Err(e) => json!({"rpc": rpc, "error": e, "name": "Error"}),
        }
    } else if msg["op"] == "marker_mint" {
        match engine.marker_mint(id, &msg["label"]) {
            Ok(result) => json!({"rpc": rpc, "result": result}),
            Err(e) => json!({"rpc": rpc, "error": e, "name": "Error"}),
        }
    } else if msg["op"] == "sealed_claim" {
        match engine.sealed_claim(id, &msg["label"], &msg["value"]) {
            Ok(result) => json!({"rpc": rpc, "result": result}),
            Err(e) => json!({"rpc": rpc, "error": e, "name": "Error"}),
        }
    } else if msg["op"] == "oast_reply" {
        match engine.oast_reply(id, runner, &msg["label"], &msg["spec"]) {
            Ok(result) => json!({"rpc": rpc, "result": result}),
            Err(e) => json!({"rpc": rpc, "error": e, "name": "Error"}),
        }
    } else if msg["op"] == "fetch" {
        let idx = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match idx {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.fetchAs: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(idx) => {
                let transport = if msg["idx"].is_null() {
                    "page_fetch"
                } else {
                    "fetch"
                };
                let headers = msg["headers"].as_object().cloned().unwrap_or_default();
                let seal: Vec<String> = msg["seal"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|k| k.as_str().map(str::to_string))
                    .collect();
                let received_before = engine.received.len();
                let mut result = engine
                    .fetch(
                        id,
                        idx,
                        transport,
                        msg["method"].as_str().unwrap_or("GET"),
                        msg["path"].as_str().unwrap_or_default(),
                        msg["body"].clone(),
                        headers,
                    )
                    .await;
                engine.seal(id, &mut result, &seal, received_before);
                json!({"rpc": rpc, "result": result})
            }
        }
    } else if msg["op"] == "raw" {
        let idx = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match idx {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.rawAs: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(idx) => {
                let headers = msg["headers"].as_object().cloned().unwrap_or_default();
                let result = engine
                    .raw(RawRequest {
                        template: id,
                        idx,
                        method: msg["method"].as_str().unwrap_or("GET"),
                        path: msg["path"].as_str().unwrap_or_default(),
                        body: msg["body"].clone(),
                        headers,
                        max_redirects: msg["max_redirects"].as_i64().unwrap_or(-1),
                        multipart: msg["multipart"].clone(),
                        operation: None,
                    })
                    .await;
                json!({"rpc": rpc, "result": result})
            }
        }
    } else if msg["op"] == "socket" {
        let idx = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match idx {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.socket: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(idx) => {
                let op = msg["socket_op"].as_str().unwrap_or_default().to_string();
                let result = engine.socket(id, idx, &op, &msg["args"]).await;
                json!({"rpc": rpc, "result": result})
            }
        }
    } else if msg["op"] == "dns" {
        let idx = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match idx {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.dns: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(idx) => {
                let op = msg["dns_op"].as_str().unwrap_or("query").to_string();
                let result = engine.dns(id, idx, &op, &msg["args"]).await;
                json!({"rpc": rpc, "result": result})
            }
        }
    } else if msg["op"] == "sse" {
        let idx = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match idx {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.sse.streamAs: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(idx) => {
                let result = engine.sse(id, idx, &msg["args"]).await;
                json!({"rpc": rpc, "result": result})
            }
        }
    } else if msg["op"] == "grpc" {
        let idx = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match idx {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.grpc.callAs: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(idx) => {
                let result = engine.grpc(id, idx, &msg["args"]).await;
                json!({"rpc": rpc, "result": result})
            }
        }
    } else if msg["op"] == "ws" {
        let idx = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match idx {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.ws.exchangeAs: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(idx) => {
                let result = engine.ws(id, idx, &msg["args"]).await;
                json!({"rpc": rpc, "result": result})
            }
        }
    } else if msg["op"] == "oracle" {
        match engine
            .oracle(
                id,
                runner,
                msg["oracle_op"].as_str().unwrap_or_default(),
                &msg["args"],
            )
            .await
        {
            Ok(result) => json!({"rpc": rpc, "result": result}),
            Err(e) => json!({"rpc": rpc, "error": e, "name": "Error"}),
        }
    } else if msg["op"] == "oast_poll" {
        let result = engine
            .oast_poll(id, runner, &msg["label"], &msg["timeout_ms"])
            .await;
        json!({"rpc": rpc, "result": result})
    } else if msg["op"] == "oast_redirect" {
        match engine.oast_redirect(id, runner, &msg["label"], &msg["location"], &msg["status"]) {
            Ok(result) => json!({"rpc": rpc, "result": result}),
            Err(e) => json!({"rpc": rpc, "error": e, "name": "Error"}),
        }
    } else if msg["op"] == "race" {
        let caller = match &msg["idx"] {
            Value::Null => Some(runner),
            v => v
                .as_u64()
                .map(|i| i as usize)
                .filter(|&i| i < engine.roster.len()),
        };
        match caller {
            None => {
                json!({"rpc": rpc, "error": format!("cxg.raceAs: no profile at index {}", msg["idx"]), "name": "RangeError"})
            }
            Some(caller) => {
                let result = engine.race(id, caller, &msg["args"]).await;
                json!({"rpc": rpc, "result": result})
            }
        }
    } else if msg["op"] == "sqli" {
        let result = engine
            .sqli(
                id,
                runner,
                msg["sqli_op"].as_str().unwrap_or_default(),
                &msg["args"],
            )
            .await;
        json!({"rpc": rpc, "result": result})
    } else {
        json!({"rpc": rpc, "error": format!("unknown operation {}", msg["op"])})
    }
}

/// Run one kit in Node and answer its requests. Returns its findings, or why it failed.
async fn execute(
    engine: &mut Engine<'_>,
    id: &str,
    runner: usize,
    runner_path: &Path,
    init_path: &Path,
) -> std::result::Result<Vec<Value>, String> {
    let node = std::env::var("CXG_NODE").unwrap_or_else(|_| "node".into());
    let mut child = tokio::process::Command::new(&node)
        .arg(runner_path)
        .arg(init_path)
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("NODE_OPTIONS")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("the native kit runtime needs Node.js ({node}): {e}"))?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
    let mut stderr = child.stderr.take().expect("piped stderr");
    let log = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut stderr, &mut buf).await;
        String::from_utf8_lossy(&buf).into_owned()
    });
    let deadline = tokio::time::Instant::now() + engine.run.template_timeout;
    let result = loop {
        let line = match tokio::time::timeout_at(deadline, lines.next_line()).await {
            Err(_) => {
                break Err(format!(
                    "template exceeded the {}s dispatch ceiling",
                    engine.run.template_timeout.as_secs_f64()
                ))
            }
            Ok(Err(e)) => break Err(format!("reading the kit runner: {e}")),
            Ok(Ok(None)) => break Err("the kit runner exited without a result".into()),
            Ok(Ok(Some(line))) => line,
        };
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if msg["done"] == true {
            if let Some(error) = msg.get("error").filter(|e| !e.is_null()) {
                break Err(py_str(error));
            }
            break Ok(msg["findings"].as_array().cloned().unwrap_or_default());
        }
        if msg.get("rpc").is_none() {
            continue;
        }
        let reply = Box::pin(answer(engine, id, runner, &msg)).await;
        // The guard halted the run: the kit is stopped where it stands.
        if let Some(reason) = &engine.hard_kill {
            break Err(format!("scan hard-killed: {reason}"));
        }
        let mut text = engine.mask_sealed(reply).to_string();
        text.push('\n');
        if stdin.write_all(text.as_bytes()).await.is_err() {
            break Err("the kit runner closed its input".into());
        }
    };
    drop(stdin);
    let _ = child.kill().await;
    let log = log.await.unwrap_or_default();
    result.map_err(|e| {
        let tail: String = log
            .chars()
            .rev()
            .take(2000)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if tail.trim().is_empty() || e.contains(tail.trim()) {
            e
        } else {
            format!("{e}\n{}", tail.trim())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_value_is_found_at_its_key_anywhere_in_the_body() {
        let body = json!({"device": {"device_key": "dk_0123456789abcdef", "id": 7},
            "items": [{"device_key": 12345678901_u64}, {"other": "dk_x"}]});
        let mut out = Vec::new();
        collect_keyed_strings(&body, &["device_key".to_string()], &mut out);
        assert_eq!(
            out,
            vec![
                ("device_key".to_string(), "dk_0123456789abcdef".to_string()),
                ("device_key".to_string(), "12345678901".to_string()),
            ]
        );
    }

    #[test]
    fn a_reply_to_the_kit_never_carries_a_sealed_value() {
        let sealed = |value: &str| SealedValue {
            label: "k".into(),
            value: value.into(),
            template: "t".into(),
            seen_before: false,
            claims: 0,
            matched: false,
        };
        let secret = "dk_\"quoted\"/value";
        let body = format!(
            "{{\"device_key\":{}}}",
            serde_json::to_string(secret).unwrap()
        );
        let mut reply = json!({"result": {"body_text": body, "body_json": {"device_key": secret},
            "count": 12345678901_u64, "other": 7}});
        assert!(reply.to_string().contains("quoted"));
        mask_sealed_values(&mut reply, &[sealed(secret), sealed("12345678901")]);
        let text = reply.to_string();
        assert!(!text.contains("quoted"), "{text}");
        assert_eq!(
            reply["result"]["body_json"]["device_key"],
            SEALED_PLACEHOLDER
        );
        assert_eq!(
            reply["result"]["body_text"],
            format!("{{\"device_key\":\"{SEALED_PLACEHOLDER}\"}}")
        );
        // A sealed number becomes the placeholder string; the reply is still JSON.
        assert_eq!(reply["result"]["count"], SEALED_PLACEHOLDER);
        assert_eq!(reply["result"]["other"], 7);
        assert!(serde_json::from_str::<Value>(&text).is_ok());
        // An empty value masks nothing rather than every gap in the text.
        let mut plain = json!("abc");
        mask_sealed_values(&mut plain, &[sealed("")]);
        assert_eq!(plain, "abc");
    }

    #[test]
    fn a_bearer_jwt_yields_its_identity_claims() {
        use base64::Engine as _;
        let enc = |v: &Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string().as_bytes())
        };
        let payload = enc(
            &json!({"data": {"email": "carol@example.com", "sub": "1234",
            "name": "abc", "id": "u-77aa", "admin": true}}),
        );
        let token = format!("{}.{payload}.sig", enc(&json!({"alg": "none"})));
        assert_eq!(
            jwt_credential_identifiers(&token),
            vec!["carol@example.com".to_string(), "u-77aa".to_string()]
        );
        assert!(jwt_credential_identifiers("not-a-jwt").is_empty());
        assert!(jwt_credential_identifiers("a.!!!.c").is_empty());
    }

    #[test]
    fn urls_resolve_like_the_bridge() {
        assert_eq!(
            resolve_http_url("http://h:1/app/", "api/x"),
            "http://h:1/app/api/x"
        );
        assert_eq!(
            resolve_http_url("http://h:1/app", "/a/../b"),
            "http://h:1/app/b"
        );
        assert_eq!(
            resolve_http_url("http://h:1/app", "http://other/x"),
            "http://other/x"
        );
    }

    #[test]
    fn request_key_matches_python_json_dumps() {
        // python3 -c 'import json,hashlib;print(hashlib.sha256(json.dumps(["fetch","GET","http://h/x",{"a":1},{"x-y":"z"},None],sort_keys=True).encode()).hexdigest())'
        let mut headers = Map::new();
        headers.insert("X-Y".into(), json!("z"));
        headers.insert("Authorization".into(), json!("secret"));
        assert_eq!(
            py_json(&json!(["fetch", "GET", "http://h/x", {"a": 1}, {"x-y": "z"}, null])),
            r#"["fetch", "GET", "http://h/x", {"a": 1}, {"x-y": "z"}, null]"#
        );
        let key = request_key("fetch", "get", "http://h/x", &json!("{\"a\": 1}"), &headers);
        assert_eq!(key.len(), 64);
    }

    #[test]
    fn a_call_key_ignores_only_the_json_rpc_id_and_the_session() {
        let key = |body: Value, session: &str, version: &str| {
            let mut headers = Map::new();
            headers.insert("Mcp-Session-Id".into(), json!(session));
            headers.insert("Mcp-Protocol-Version".into(), json!(version));
            headers.insert("Authorization".into(), json!(session));
            call_key("fetch", "POST", "http://h/mcp", &body, &headers)
        };
        let ana = key(
            json!(r#"{"jsonrpc":"2.0","id":1,"params":{"id":1}}"#),
            "a",
            "v",
        );
        let ben = key(
            json!(r#"{"jsonrpc":"2.0","id":7,"params":{"id":1}}"#),
            "b",
            "v",
        );
        assert_eq!(ana, ben);
        let other_note = key(
            json!(r#"{"jsonrpc":"2.0","id":1,"params":{"id":2}}"#),
            "a",
            "v",
        );
        assert_ne!(ana, other_note);
        let other_header = key(
            json!(r#"{"jsonrpc":"2.0","id":1,"params":{"id":1}}"#),
            "a",
            "w",
        );
        assert_ne!(ana, other_header);
        // Outside JSON-RPC a top-level id is an argument.
        assert_ne!(
            key(json!({"id": 1}), "a", "v"),
            key(json!({"id": 2}), "a", "v")
        );
    }

    #[test]
    fn rank_withholds_ties_and_missing_tiers() {
        let a = json!({"tier": 1});
        let b = json!({"tier": 5});
        let c = json!({"tier": 5});
        assert_eq!(rank(&[&a, &b]), (a.clone(), b.clone()));
        assert_eq!(rank(&[&a, &b, &c]).1, Value::Null);
        assert_eq!(rank(&[&a, &json!({"tier": null})]).0, Value::Null);
    }
}
