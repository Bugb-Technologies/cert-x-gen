//! A port of `pentest/missing_authn_oracle.py`: read-only, paired proof of access to a
//! declared protected HTTP resource. The engine issues one credential-free guest GET and one
//! authenticated control GET to the same URL and decides only from those two responses.
//!
// @comment -- "Decides from responses cxg itself issued, never from a kit's claim; silence or a transport problem is inconclusive and never refutes. No response content is reported, only a digest of the protected content."

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// The classes this oracle can settle (`missing_authn_oracle.CLASSES`).
pub const CLASSES: &[&str] = &[
    "auth_api",
    "missing-authn",
    "missing_authentication",
    "metrics_info_disclosure",
];
/// The reserved evidence key the engine stamps the record under.
pub const EVIDENCE_KEY: &str = "_cxg_missing_authn";

fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn truthy(v: Option<&Value>) -> bool {
    v.is_some_and(super::triage::truthy)
}

fn is_false(v: Option<&Value>) -> bool {
    v == Some(&Value::Bool(false))
}

/// Python's `str(value or "")` closely enough for a word search.
fn text_of(v: Option<&Value>) -> String {
    match v {
        None => String::new(),
        Some(v) if !super::triage::truthy(v) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn has_data(item: &Value) -> bool {
    match item {
        Value::Object(o) => o.values().any(has_data),
        Value::Array(a) => a.iter().any(has_data),
        Value::Null | Value::Bool(_) => false,
        Value::String(s) => !s.is_empty(),
        Value::Number(_) => true,
    }
}

/// `protected_content`: a digest of structured data, or `""` for an empty, error, login or
/// status-only body. Content equivalence only: the plan separately declares the endpoint
/// protected.
pub fn protected_content(body: &str, metrics: bool, content_type: &str) -> String {
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let json_type = media_type == "application/json"
        || (media_type.starts_with("application/")
            && media_type.ends_with("+json")
            && media_type != "application/problem+json");
    if !metrics && !json_type {
        return String::new();
    }
    if metrics && media_type != "text/plain" && media_type != "application/openmetrics-text" {
        return String::new();
    }
    let mut value: Option<Value> = if metrics {
        None
    } else {
        serde_json::from_str(body).ok()
    };
    if let Some(Value::Object(top)) = &value {
        let mut envelopes: Vec<&Map<String, Value>> = vec![top];
        if let Some(Value::Object(data)) = top.get("data") {
            envelopes.push(data);
        }
        static WORDS: OnceLock<regex::Regex> = OnceLock::new();
        let words = WORDS.get_or_init(|| {
            regex::Regex::new(r"(?i)\b(error|unauthori[sz]ed|forbidden|login|log in|sign in)\b")
                .unwrap()
        });
        for env in envelopes {
            if truthy(env.get("error"))
                || truthy(env.get("errors"))
                || is_false(env.get("success"))
                || is_false(env.get("ok"))
                || is_false(env.get("authenticated"))
            {
                return String::new();
            }
            if let Some(Value::String(s)) = env.get("status") {
                if ["error", "failed", "failure", "unauthorized", "forbidden"]
                    .contains(&s.to_lowercase().as_str())
                {
                    return String::new();
                }
            }
            if ["status", "code", "status_code"].iter().any(|k| {
                env.get(*k)
                    .and_then(Value::as_f64)
                    .is_some_and(|n| n >= 400.0)
            }) {
                return String::new();
            }
            if (env.contains_key("page") && env.contains_key("props"))
                || env.contains_key("pageProps")
            {
                return String::new();
            }
            if ["message", "title", "detail", "page", "view"]
                .iter()
                .any(|k| words.is_match(&text_of(env.get(*k))))
            {
                return String::new();
            }
        }
        let mut inner = ["data", "items", "records", "results"]
            .iter()
            .find(|k| top.contains_key(**k))
            .map(|k| top[*k].clone());
        if let Some(Value::Object(o)) = &inner {
            if let Some(k) = ["items", "records", "results"]
                .iter()
                .find(|k| o.contains_key(**k))
            {
                inner = Some(o[*k].clone());
            }
        }
        value = inner;
    }
    if let Some(v) = &value {
        let non_empty = match v {
            Value::Object(o) => !o.is_empty(),
            Value::Array(a) => !a.is_empty(),
            _ => false,
        };
        if non_empty && has_data(v) {
            return sha256_hex(&super::py_json(v));
        }
    }
    if metrics {
        static SAMPLE: OnceLock<regex::Regex> = OnceLock::new();
        let sample = SAMPLE.get_or_init(|| {
            regex::Regex::new(
                r"(?m)^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{[^\n]*\})?\s+(?:[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?|NaN|[-+]?Inf)(?:\s+\d+)?\s*$",
            )
            .unwrap()
        });
        let mut names: Vec<String> = sample
            .captures_iter(body)
            .map(|c| c[1].to_string())
            .collect();
        names.sort();
        names.dedup();
        if !names.is_empty() {
            let list = Value::Array(names.into_iter().map(Value::String).collect());
            return sha256_hex(&super::py_json(&list));
        }
    }
    String::new()
}

fn status_of(r: &Value) -> i64 {
    match r.get("status") {
        Some(Value::Number(n)) => n.as_i64().filter(|s| (100..=599).contains(s)).unwrap_or(0),
        _ => 0,
    }
}

fn headers_of(r: &Value) -> Map<String, Value> {
    match r.get("headers") {
        Some(Value::Object(h)) => h
            .iter()
            .map(|(k, v)| {
                let v = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                (k.to_lowercase(), Value::String(v))
            })
            .collect(),
        _ => Map::new(),
    }
}

/// The parts of a URL `urlsplit` compares: scheme, netloc, whether credentials are present,
/// and the path. A reference with no scheme or authority keeps both empty.
struct Split {
    scheme: String,
    netloc: String,
    credentials: bool,
    path: String,
}

fn split(resource_url: &str, location: &str) -> Split {
    let joined = match url::Url::parse(resource_url) {
        Ok(base) => base.join(location).ok(),
        Err(_) => url::Url::parse(location).ok(),
    };
    match joined {
        Some(u) => {
            let mut netloc = u.host_str().unwrap_or("").to_string();
            if let Some(port) = u.port() {
                netloc = format!("{netloc}:{port}");
            }
            Split {
                scheme: u.scheme().to_string(),
                netloc,
                credentials: !u.username().is_empty() || u.password().is_some(),
                path: u.path().to_string(),
            }
        }
        None => Split {
            scheme: String::new(),
            netloc: String::new(),
            credentials: false,
            path: location.split(['?', '#']).next().unwrap_or("").to_string(),
        },
    }
}

/// `evaluate`: the verdict from one guest and one control response. Silence never refutes.
pub fn evaluate(
    guest: &Value,
    control: &Value,
    metrics: bool,
    resource_url: &str,
) -> Map<String, Value> {
    let guest_headers = headers_of(guest);
    let control_headers = headers_of(control);
    let ct = |h: &Map<String, Value>| {
        h.get("content-type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let guest_status = status_of(guest);
    let control_status = status_of(control);
    let mut result = Map::new();
    result.insert("verdict".into(), json!("inconclusive"));
    result.insert("guest_status".into(), json!(guest_status));
    result.insert("control_status".into(), json!(control_status));
    result.insert("guest_content_type".into(), json!(ct(&guest_headers)));
    result.insert("control_content_type".into(), json!(ct(&control_headers)));
    result.insert(
        "reason".into(),
        json!("no successful authenticated content control"),
    );
    if [guest, control].iter().any(|r| {
        r.get("response_class") == Some(&json!("edge"))
            || truthy(r.get("rate_limited"))
            || truthy(r.get("error"))
            || truthy(r.get("blocked"))
    }) {
        result.insert(
            "reason".into(),
            json!("transport, scope or HTTP interference prevented proof"),
        );
        return result;
    }
    if [guest_status, control_status]
        .iter()
        .any(|s| *s == 429 || *s >= 500)
    {
        result.insert(
            "reason".into(),
            json!("rate limiting or server failure prevented an authentication verdict"),
        );
        return result;
    }
    let body = |r: &Value| {
        r.get("body_text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let baseline = protected_content(&body(control), metrics, &ct(&control_headers));
    if !((200..300).contains(&control_status) && !baseline.is_empty()) {
        return result;
    }
    let location = guest_headers
        .get("location")
        .and_then(Value::as_str)
        .unwrap_or("");
    let target = split(resource_url, location);
    let origin = split(resource_url, "");
    let same_origin = (target.netloc.is_empty() && target.scheme.is_empty())
        || (!resource_url.is_empty()
            && target.scheme == origin.scheme
            && target.netloc == origin.netloc);
    static LOGIN: OnceLock<regex::Regex> = OnceLock::new();
    let login_path = LOGIN.get_or_init(|| {
        regex::Regex::new(r"(?i)/(?:login|signin|sign-in|auth/login)(?:/|$)").unwrap()
    });
    let login = [301, 302, 303, 307, 308].contains(&guest_status)
        && same_origin
        && !target.credentials
        && login_path.is_match(&target.path);
    if guest_status == 401 || guest_status == 403 || login {
        result.insert("verdict".into(), json!("refuted"));
        result.insert(
            "reason".into(),
            json!("engine observed protected content as the authenticated control and an authentication refusal as the credential-free guest"),
        );
    } else if (200..300).contains(&guest_status)
        && protected_content(&body(guest), metrics, &ct(&guest_headers)) == baseline
    {
        result.insert("verdict".into(), json!("confirmed"));
        result.insert("content_sha256".into(), json!(baseline));
        result.insert(
            "reason".into(),
            json!("engine observed the authenticated control's protected content in a fresh credential-free guest response to the same declared endpoint"),
        );
    } else {
        result.insert(
            "reason".into(),
            json!("guest response neither disclosed control content nor proved an authentication refusal"),
        );
    }
    result
}
