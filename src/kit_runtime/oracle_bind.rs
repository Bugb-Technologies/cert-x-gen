//! Which finding an engine oracle measurement belongs to: a port of `JsEngine._oracle_request`,
//! `_oracle_path_matches`, `_oracle_matches_finding`, `_observations_for_finding` and
//! `_oracle_binding_failure`. A measurement proves only the endpoint and method it measured,
//! and only when exactly one of the dispatch's findings claims that endpoint.
//!
// @comment -- "Binds an engine observation to a finding only by the request the engine itself sent (method, origin, path segments, query) and only when exactly one sibling claims it, so a kit cannot reuse one endpoint's proof for another endpoint or choose between claims."

use serde_json::{json, Map, Value};
use std::sync::OnceLock;

const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/// Python's `urllib.parse.urlsplit`, for the parts the binding compares.
struct Split {
    scheme: String,
    netloc: String,
    path: String,
    query: String,
}

fn urlsplit(url: &str) -> Split {
    let url = url.split('#').next().unwrap_or("");
    let (scheme, rest) = match url.find(':') {
        Some(i)
            if i > 0
                && url[..i]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
                && url[..i]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) =>
        {
            (url[..i].to_lowercase(), &url[i + 1..])
        }
        _ => (String::new(), url),
    };
    let (netloc, rest) = if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?']).unwrap_or(after.len());
        (after[..end].to_string(), &after[end..])
    } else {
        (String::new(), rest)
    };
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (rest.to_string(), String::new()),
    };
    Split {
        scheme,
        netloc,
        path,
        query,
    }
}

/// `urllib.parse.unquote(s, errors="strict")`; `None` where Python raises. Each run of
/// `%XX` escapes is decoded as UTF-8 on its own, as Python does.
fn unquote(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let hex = |c: u8| c.is_ascii_hexdigit();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut literal_start = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && hex(b[i + 1]) && hex(b[i + 2]) {
            out.push_str(&s[literal_start..i]);
            let mut run = Vec::new();
            while i + 2 < b.len() && b[i] == b'%' && hex(b[i + 1]) && hex(b[i + 2]) {
                run.push(u8::from_str_radix(&s[i + 1..i + 3], 16).ok()?);
                i += 3;
            }
            out.push_str(&String::from_utf8(run).ok()?);
            literal_start = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&s[literal_start..]);
    Some(out)
}

fn unquote_plus(s: &str) -> Option<String> {
    unquote(&s.replace('+', " "))
}

fn route_param(segment: &str) -> bool {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"^(?:\{[A-Za-z_]\w*\}|:[A-Za-z_]\w*|<(?:[A-Za-z_]\w*:)?[A-Za-z_]\w*>)$")
            .unwrap()
    })
    .is_match(segment)
}

/// `_oracle_path_matches`; `None` where Python raises (an undecodable segment).
fn path_matches(claimed: &str, measured: &str, route: bool) -> Option<bool> {
    let claimed = if claimed.is_empty() { "/" } else { claimed };
    let measured = if measured.is_empty() { "/" } else { measured };
    let claim_parts: Vec<&str> = claimed.split('/').collect();
    let measured_parts: Vec<&str> = measured.split('/').collect();
    if claim_parts.len() != measured_parts.len() {
        return Some(false);
    }
    for (claim, actual) in claim_parts.iter().zip(&measured_parts) {
        if route && route_param(claim) {
            if actual.is_empty() {
                return Some(false);
            }
        } else if unquote(claim)? != unquote(actual)? {
            return Some(false);
        }
    }
    Some(true)
}

fn query_parts(query: &str) -> Option<Vec<Vec<String>>> {
    query
        .split('&')
        .map(|field| {
            let parts: Vec<&str> = match field.split_once('=') {
                Some((k, v)) => vec![k, v],
                None => vec![field],
            };
            parts.into_iter().map(unquote_plus).collect()
        })
        .collect()
}

fn same_origin(a: &Split, b: &Split) -> bool {
    a.scheme == b.scheme && a.netloc.to_lowercase() == b.netloc.to_lowercase()
}

fn text(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(false)) => String::new(),
        Some(other) => other.to_string(),
    }
}

/// `_oracle_matches_finding`: does this measured request belong to the finding's claim?
pub fn matches_finding(
    target: &str,
    finding: &Map<String, Value>,
    request: &Map<String, Value>,
) -> bool {
    let mut endpoint = text(finding.get("endpoint")).trim().to_string();
    let url = text(request.get("url"));
    if endpoint.is_empty() || url.is_empty() {
        return false;
    }
    if text(request.get("method")) == "CHAIN" {
        return chain_claim_matches(&endpoint, &text(request.get("to")));
    }
    let mut method = text(finding.get("method"));
    if let Some((first, rest)) = endpoint.split_once(char::is_whitespace) {
        let rest = rest.trim_start();
        if !rest.is_empty() && METHODS.contains(&first) {
            method = first.to_string();
            endpoint = rest.to_string();
        }
    }
    if !method.is_empty() && method.to_uppercase() != text(request.get("method")) {
        return false;
    }
    // A claim is resolved the way its measured request was: target-prefixed for the
    // oracles that build requests from the target, at the service origin for one that
    // resolves like cxg.fetchAs (excludedRecords).
    let full = if endpoint.starts_with("http") {
        endpoint
    } else if text(request.get("resolution")) == "service_origin" {
        resolve_at_origin(target, &endpoint)
    } else if endpoint.starts_with('/') {
        format!("{target}{endpoint}")
    } else {
        format!("{target}/{endpoint}")
    };
    let claimed = urlsplit(&full);
    let concrete = urlsplit(&url);
    if !same_origin(&claimed, &concrete) {
        return false;
    }
    let Some(concrete_route) = path_matches(&claimed.path, &concrete.path, true) else {
        return false;
    };
    let spec_url = text(request.get("spec_url"));
    for (candidate, route) in [(url.as_str(), true), (spec_url.as_str(), concrete_route)] {
        if candidate.is_empty() {
            continue;
        }
        let measured = urlsplit(candidate);
        if !same_origin(&claimed, &measured) {
            continue;
        }
        match path_matches(&claimed.path, &measured.path, route) {
            None => return false,
            Some(false) => continue,
            Some(true) => {}
        }
        if claimed.query.is_empty() {
            return true;
        }
        match (query_parts(&claimed.query), query_parts(&measured.query)) {
            (Some(a), Some(b)) if a == b => return true,
            (Some(_), Some(_)) => {}
            _ => return false,
        }
    }
    false
}

/// A chain transaction's endpoint is the contract it called, not a URL: the claim binds when
/// it names that address as a word of its own (any letter case), so a claim naming another
/// contract, or none, does not take this transaction's proof.
fn chain_claim_matches(endpoint: &str, to: &str) -> bool {
    let to = to.trim();
    to.len() == 42
        && to.starts_with("0x")
        && endpoint
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| {
                word.eq_ignore_ascii_case(to.trim_start_matches("0x"))
                    || word.eq_ignore_ascii_case(to)
            })
}

/// `bridge.resolve_http_url(target, value, at_origin=True)`: a relative path resolved at
/// the target's origin rather than beneath its path prefix.
pub fn resolve_at_origin(target: &str, value: &str) -> String {
    let value = value.trim().replace('\\', "/");
    if value.starts_with("//") || !urlsplit(&value).scheme.is_empty() {
        return super::resolve_http_url(target, &value);
    }
    let Ok(base) = url::Url::parse(target) else {
        return value;
    };
    let origin = format!("{}/", base.origin().ascii_serialization());
    match url::Url::parse(&origin).and_then(|o| o.join(&value)) {
        Ok(mut u) => {
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => value,
    }
}

fn request_of(obs: &Value) -> Map<String, Value> {
    match obs.get("request") {
        Some(Value::Object(r)) if !r.is_empty() => r.clone(),
        _ => {
            let mut m = Map::new();
            m.insert(
                "url".into(),
                obs.get("target_url").cloned().unwrap_or(Value::Null),
            );
            m.insert("method".into(), json!("GET"));
            m
        }
    }
}

/// `_observations_for_finding`: the observations whose request binds to this finding and to
/// no sibling but it.
pub fn observations_for_finding(
    target: &str,
    finding: &Map<String, Value>,
    observations: &[Value],
    siblings: &[Map<String, Value>],
) -> Vec<Value> {
    observations
        .iter()
        .filter(|obs| {
            let request = request_of(obs);
            matches_finding(target, finding, &request)
                && siblings
                    .iter()
                    .filter(|s| matches_finding(target, s, &request))
                    .count()
                    == 1
        })
        .cloned()
        .collect()
}

/// `_oracle_binding_failure`: why recorded observations of the declared class bound to
/// nothing. SQL-injection records are flat and named by their `oracle`; class-oracle
/// entries are `{reserved_key, record, request}`, and the marker key is shared by two
/// classes, so its records count only for the class their channel names.
pub fn binding_failure(
    target: &str,
    finding: &Map<String, Value>,
    declared_class: &str,
    observations: &[Value],
    siblings: &[Map<String, Value>],
) -> Option<String> {
    use super::class_oracle as co;
    let vc = super::triage::canonical(declared_class);
    let key = co::key_for_class(&vc);
    let relevant: Vec<Value> = observations
        .iter()
        .filter(|o| {
            (vc == "sql_injection"
                && matches!(
                    o.get("oracle").and_then(Value::as_str),
                    Some("time_blind" | "error_based_extraction" | "boolean_blind")
                ))
                || key.is_some_and(|k| o.get("reserved_key").and_then(Value::as_str) == Some(k))
        })
        .filter(|o| {
            key != Some(co::MARKER_KEY) || {
                let oracle = o
                    .get("record")
                    .and_then(|r| r.get("oracle"))
                    .filter(|v| super::triage::truthy(v))
                    .map(|v| text(Some(v)))
                    .unwrap_or_default();
                co::marker_class(&oracle) == Some(vc.as_str())
            }
        })
        .cloned()
        .collect();
    if relevant.is_empty()
        || !observations_for_finding(target, finding, &relevant, siblings).is_empty()
    {
        return None;
    }
    let mut requests: Vec<String> = relevant
        .iter()
        .filter_map(|o| {
            let r = o.get("request")?.as_object()?;
            let url = r.get("url").filter(|u| super::triage::truthy(u))?;
            let method = r
                .get("method")
                .map(|m| text(Some(m)))
                .unwrap_or_else(|| "GET".into());
            Some(format!("{method} {}", text(Some(url))))
        })
        .collect();
    requests.sort();
    requests.dedup();
    if requests.is_empty() {
        return None;
    }
    let claimed = text(finding.get("endpoint"));
    let method = finding
        .get("method")
        .filter(|m| super::triage::truthy(m))
        .map(|m| text(Some(m)))
        .unwrap_or_else(|| "unspecified".into());
    Some(format!(
        "oracle endpoint binding failed: engine recorded {vc} observations at {}, but none bind uniquely to claimed endpoint {} (method {method}); the claimed route, method, query or sibling uniqueness did not match",
        requests.join("; "),
        super::triage::py_repr(&claimed)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chain proof binds only to a claim that names the contract the engine's transaction
    /// called, so one contract's broken invariant cannot be claimed for another.
    #[test]
    fn a_chain_proof_binds_only_to_the_contract_it_called() {
        let a = "0xaAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let request = json!({"method": "CHAIN", "url": "http://127.0.0.1:8545", "to": a});
        let request = request.as_object().unwrap();
        let claim = |endpoint: &str| json!({"endpoint": endpoint}).as_object().unwrap().clone();
        let target = "http://127.0.0.1:8545";
        assert!(matches_finding(
            target,
            &claim("setOwner on 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            request
        ));
        assert!(matches_finding(
            target,
            &claim("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.setOwner"),
            request
        ));
        assert!(!matches_finding(
            target,
            &claim("setOwner on 0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            request
        ));
        assert!(!matches_finding(
            target,
            &claim("setOwner on 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"),
            request
        ));
        assert!(!matches_finding(target, &claim("POST /"), request));
    }
}
