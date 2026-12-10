//! The native runtime's scope file and guard against `pentest/scope.py`, over vectors
//! generated from it (`tests/fixtures/scope-guard/generate.py`).

use cert_x_gen::kit_runtime::scope_guard::{ScopeConfig, ScopeGuard};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/scope-guard/vectors.json"
        ))
        .unwrap(),
    )
    .unwrap()
}

/// PyYAML's and serde_yaml's parsers word a syntax error differently. Only that tail may
/// differ, and only after this exact prefix.
const YAML_ERROR: &str = "is not valid YAML: ";

fn same_refusal(ours: &str, theirs: &str) -> bool {
    if ours == theirs {
        return true;
    }
    let (Some(a), Some(b)) = (ours.find(YAML_ERROR), theirs.find(YAML_ERROR)) else {
        return false;
    };
    let tail = |s: &str| s[s.find(".\n    Refusing").unwrap_or(s.len())..].to_string();
    ours[..a] == theirs[..b] && tail(ours) == tail(theirs)
}

fn config_json(cfg: &ScopeConfig) -> Value {
    serde_json::json!({
        "url_allowlist": cfg.url_allowlist, "url_blocklist": cfg.url_blocklist,
        "method_allowlist": cfg.method_allowlist,
        "method_allowlist_explicit": cfg.method_allowlist_explicit,
        "destructive_patterns": cfg.destructive_patterns, "destructive_ok": cfg.destructive_ok,
        "max_requests_per_endpoint": cfg.max_requests_per_endpoint,
        "max_requests_total": cfg.max_requests_total,
        "five_xx_streak_threshold": cfg.five_xx_streak_threshold,
        "request_interval_seconds": cfg.request_interval_seconds,
        "authorization_attestation": cfg.authorization_attestation,
        "host_allowlist": cfg.host_allowlist,
        "max_socket_connections": cfg.max_socket_connections,
        "brute_force_min_attempts": cfg.brute_force_min_attempts,
    })
}

// Python keeps a scope file's ints as ints; the native config holds every bound as a float.
fn numbers_as_floats(v: &Value) -> Value {
    match v {
        Value::Number(n) => serde_json::json!(n.as_f64().unwrap()),
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| (k.clone(), numbers_as_floats(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(numbers_as_floats).collect()),
        other => other.clone(),
    }
}

#[test]
fn a_scope_file_is_read_or_refused_as_python_does() {
    let vectors = vectors();
    let cases = vectors["load"].as_array().unwrap();
    assert!(cases.len() >= 60, "{} cases", cases.len());
    let dir = tempfile::tempdir().unwrap();
    let mut failures = Vec::new();
    for (i, case) in cases.iter().enumerate() {
        let destructive_ok = case["destructive_ok"].as_bool().unwrap();
        let path = match &case["file"] {
            Value::Null => None,
            Value::String(s) if s == "<missing>" => Some(dir.path().join("missing.yaml")),
            Value::String(s) => {
                let p = dir.path().join(format!("scope-{i}.yaml"));
                std::fs::write(&p, s).unwrap();
                Some(p)
            }
            _ => unreachable!(),
        };
        let ours = ScopeConfig::load(path.as_deref(), destructive_ok);
        let shown = path.as_ref().map(|p| p.display().to_string());
        match (&ours, case.get("refusal")) {
            (Err(e), Some(theirs)) => {
                let ours = e.replace(shown.as_deref().unwrap_or("\u{0}"), "<PATH>");
                if !same_refusal(&ours, theirs.as_str().unwrap()) {
                    failures.push(format!(
                        "{:?}: refusal\n ours   {ours}\n theirs {theirs}",
                        case["file"]
                    ));
                }
            }
            // Python reads the file and then cannot build its guard, so the run never
            // starts; the native runtime refuses that file when it reads it.
            (Err(_), None) if case.get("unbuildable").is_some() => {}
            (Ok(cfg), None) if case.get("config").is_some() => {
                let mut b = numbers_as_floats(&case["config"]);
                if b["host_allowlist"].is_null() {
                    b["host_allowlist"] = serde_json::json!([]);
                }
                let a = config_json(cfg);
                if a != b {
                    failures.push(format!(
                        "{:?}: config\n ours   {a}\n theirs {b}",
                        case["file"]
                    ));
                }
            }
            _ => failures.push(format!("{:?}: ours {ours:?}, theirs {case}", case["file"])),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_guard_answers_every_check_as_python_does() {
    let vectors = vectors();
    let cases = vectors["guard"].as_array().unwrap();
    let (mut checked, mut refused, mut failures) = (0, 0, Vec::new());
    for case in cases {
        let c = &case["config"];
        let mut cfg = ScopeConfig::defaults(c["destructive_ok"].as_bool().unwrap_or(false));
        let list = |k: &str| {
            c[k].as_array()
                .map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect())
        };
        if let Some(m) = list("method_allowlist") {
            cfg.method_allowlist = m;
            cfg.method_allowlist_explicit = true;
        }
        cfg.url_allowlist = list("url_allowlist").unwrap_or_default();
        cfg.url_blocklist = list("url_blocklist").unwrap_or(cfg.url_blocklist);
        cfg.host_allowlist = list("host_allowlist").unwrap_or_default();
        if let Some(p) = list("destructive_patterns") {
            cfg.destructive_patterns = p;
        }
        for (k, slot) in [
            ("max_requests_total", &mut cfg.max_requests_total),
            (
                "max_requests_per_endpoint",
                &mut cfg.max_requests_per_endpoint,
            ),
            (
                "five_xx_streak_threshold",
                &mut cfg.five_xx_streak_threshold,
            ),
            ("max_socket_connections", &mut cfg.max_socket_connections),
        ] {
            if let Some(n) = c[k].as_f64() {
                *slot = n;
            }
        }
        cfg.target = case["target"].as_str().unwrap().to_string();
        let guard = ScopeGuard::new(cfg);
        for op in case["ops"].as_array().unwrap() {
            let ours = match op["op"].as_str().unwrap() {
                "url" => {
                    guard.check_url(op["method"].as_str().unwrap(), op["url"].as_str().unwrap())
                }
                "request" => {
                    guard.check_request(op["method"].as_str().unwrap(), op["url"].as_str().unwrap())
                }
                "socket" => guard.check_socket(
                    op["host"].as_str().unwrap(),
                    op["port"].as_u64().unwrap() as u16,
                ),
                "status" => guard.record_response(op["status"].as_u64().unwrap() as u16),
                other => panic!("{other}"),
            };
            let ours = match ours {
                Ok(()) => (true, String::new()),
                Err(e) => (false, e),
            };
            let theirs = (
                op["ok"].as_bool().unwrap(),
                op["reason"].as_str().unwrap().to_string(),
            );
            checked += 1;
            refused += usize::from(!theirs.0);
            if ours != theirs {
                failures.push(format!("{c} {op}\n ours {ours:?}"));
            }
        }
        let stats = guard.stats();
        for k in ["total_requests", "distinct_endpoints"] {
            if stats[k] != case[k] {
                failures.push(format!("{c} {k}: ours {}, theirs {}", stats[k], case[k]));
            }
        }
    }
    assert!(
        checked > 2500 && refused > 1000,
        "{checked} checks, {refused} refusals"
    );
    assert!(
        failures.is_empty(),
        "{} disagreements:\n{}",
        failures.len(),
        failures
            .iter()
            .take(30)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
