//! CXG_KIT_RUNTIME=native: a JS kit runs in Node, cxg makes every request, and the
//! report says what Python's engine would. Skips when Node is not installed.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use tempfile::TempDir;

/// `/me` is 200 for any bearer; `/api/doc/1` is alice's (200), refused to others;
/// `/api/order/7781` is alice's order and is served to any bearer (an IDOR);
/// `/api/stats` serves its data to anyone (missing authentication) and `/api/private`
/// serves the same data to a bearer only.
fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
            let mut auth = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("authorization:") {
                    auth = v.trim().to_string();
                }
            }
            let code = match path.as_str() {
                "/me" if !auth.is_empty() => 200,
                "/me" => 401,
                "/api/doc/1" if auth == "bearer alice" => 200,
                "/api/doc/1" if !auth.is_empty() => 403,
                "/api/doc/1" => 401,
                _ => 404,
            };
            let code = if path == "/api/order/7781" && !auth.is_empty() {
                200
            } else {
                code
            };
            let code = match path.as_str() {
                "/go" => 302,
                "/api/file/9" if !auth.is_empty() => 200,
                "/api/stats" => 200,
                "/api/private" if auth.is_empty() => 401,
                "/api/private" => 200,
                _ => code,
            };
            let body = if code == 200 && path == "/api/file/9" {
                "%PDF-1.7 alice's invoice".to_string()
            } else if code == 200 && (path == "/api/stats" || path == "/api/private") {
                r#"{"data":{"items":[{"id":"s1","count":3}]}}"#.to_string()
            } else if code == 200 && path == "/api/order/7781" {
                r#"{"order":{"id":"order-7781","owner":"alice"}}"#.to_string()
            } else {
                format!("{{\"path\":\"{path}\"}}")
            };
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nLocation: /me\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}

fn profile(dir: &std::path::Path, name: &str, target: &str) {
    fs::write(
        dir.join(format!("{name}.meta.json")),
        serde_json::json!({"name": name, "target": target, "kind": "storage_state",
            "extra_headers": {"Authorization": format!("Bearer {name}")},
            "liveness_check": {"path": "/me"}})
        .to_string(),
    )
    .unwrap();
}

#[test]
fn a_kit_runs_in_node_and_cxg_decides_the_verdict() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let port = serve();
    let target = format!("http://127.0.0.1:{port}");
    let home = TempDir::new().unwrap();
    let auth = home.path().join("auth");
    let kits = home.path().join("kits");
    fs::create_dir_all(&auth).unwrap();
    fs::create_dir_all(&kits).unwrap();
    profile(&auth, "alice", &target);
    profile(&auth, "bob", &target);
    fs::write(kits.join("idor.js"), r#"// @id: doc-idor
// @vuln_class: idor
// @requires_identities: {"owner": "alice", "attacker": "bob"}
async function cxgProbe(cxg) {
  await cxg.fetchAs(cxg.identities.owner.index, '/api/doc/1');
  const r = await cxg.fetchAs(cxg.identities.attacker.index, '/api/doc/1');
  return [{id: 'doc-1', confirmed: false, endpoint: 'GET /api/doc/1', description: 'bob reads alice doc',
    evidence: {outcome: r.status === 200 ? 'confirmed' : 'refuted', status: r.status}}];
}
"#).unwrap();
    let order_kit = |id: &str, claim: &str| {
        format!(
            r#"// @id: {id}
// @vuln_class: idor
// @requires_identities: {{"owner": "alice", "attacker": "bob"}}
async function cxgProbe(cxg) {{
  await cxg.fetchAs(cxg.identities.owner.index, '/api/order/7781');
  const r = await cxg.fetchAs(cxg.identities.attacker.index, '/api/order/7781');
  return [{{id: '{id}', confirmed: true, endpoint: 'GET /api/order/7781', description: 'bob reads alice order',
    evidence: {{outcome: 'confirmed', status: r.status, cross_identity_overlap: ['{claim}']}}}}];
}}
"#
        )
    };
    fs::write(kits.join("order.js"), order_kit("order-idor", "order-7781")).unwrap();
    fs::write(
        kits.join("invented.js"),
        order_kit("order-invented", "order-9999"),
    )
    .unwrap();
    let authn_kit = |id: &str, endpoint: &str| {
        format!(
            r#"// @id: {id}
// @vuln_class: missing_authentication
// @protected_endpoint: GET {endpoint}
// @requires_identities: {{"guest": "anonymous", "entitled": "alice"}}
async function cxgProbe(cxg) {{
  const r = await cxg.fetchAs(cxg.identities.guest.index, '{endpoint}');
  return [{{id: '{id}', confirmed: true, endpoint: 'GET {endpoint}', description: 'read without logging in',
    evidence: {{outcome: 'confirmed', status: r.status}}}}];
}}
"#
        )
    };
    fs::write(kits.join("stats.js"), authn_kit("stats-open", "/api/stats")).unwrap();
    fs::write(
        kits.join("private.js"),
        authn_kit("private-closed", "/api/private"),
    )
    .unwrap();
    fs::write(kits.join("download.js"), r#"// @id: download-idor
// @vuln_class: idor
// @requires_capability: http_raw
// @requires_identities: {"owner": "alice", "attacker": "bob"}
async function cxgProbe(cxg) {
  const mine = await cxg.rawAs(cxg.identities.owner.index, '/api/file/9');
  const r = await cxg.rawAs(cxg.identities.attacker.index, '/api/file/9');
  return [{id: 'download-idor', confirmed: true, endpoint: 'GET /api/file/9', description: 'bob downloads alice file',
    evidence: {outcome: 'confirmed', status: r.status, cross_identity_overlap: ['sha256:' + mine.body_sha256]}}];
}
"#).unwrap();
    fs::write(kits.join("redirect.js"), r#"// @id: raw-redirect
// @vuln_class: open_redirect
// @requires_capability: http_raw
// @requires_auth_count: 1
async function cxgProbe(cxg) {
  const held = await cxg.raw('/go', {maxRedirects: 0, headers: {'X-Probe': '1'}});
  const followed = await cxg.raw('/go');
  return [{id: 'raw-redirect', confirmed: false, endpoint: 'GET /go', description: 'redirect handling',
    evidence: {outcome: 'unevaluated', held: held.status, location: held.headers.location,
      followed: followed.status, length: followed.content_length, b64: typeof followed.body_b64}}];
}
"#).unwrap();
    fs::write(kits.join("sqli.js"), "// @id: needs-sqli\n// @vuln_class: sql_injection\n// @requires_capability: http_raw\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await cxg.sqli.timing({}); return []; }\n").unwrap();
    fs::write(kits.join("dom.js"), "// @id: needs-dom\n// @vuln_class: xss\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await cxg.page.goto('/'); return []; }\n").unwrap();
    fs::write(kits.join("direct.js"), "// @id: direct-fetch\n// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await fetch('http://example.com/'); return []; }\n").unwrap();
    fs::write(kits.join("node.js"), "// @id: node-net\n// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await import('node:http'); return []; }\n").unwrap();
    fs::write(kits.join("away.js"), "// @id: off-target\n// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { const r = await cxg.fetch('http://203.0.113.9/x'); return [{id: 'away', confirmed: false, endpoint: 'GET /x', evidence: {blocked: r.blocked === true, blocked_reason: r.blocked_reason}}]; }\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_cxg"))
        .current_dir(home.path())
        .env("CERT_X_GEN_HOME", home.path())
        .env("HOME", home.path())
        .env("CXG_NO_BANNER", "1")
        .env("CXG_KIT_RUNTIME", "native")
        .env("CXG_PYTHON", "/nonexistent/python")
        .args([
            "--disable-update-check",
            "scan",
            "--scope",
            &target,
            "--template-dir",
        ])
        .arg(&kits)
        .args(["--auth", "alice,bob", "--auth-dir"])
        .arg(&auth)
        .arg("--session-dir")
        .arg(home.path().join("sess"))
        .arg("--output")
        .arg(home.path().join("out.json"))
        .output()
        .unwrap();
    let session = fs::read_dir(home.path().join("sess"))
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("engine-"))
        .unwrap_or_else(|| panic!("no engine session: {output:?}"))
        .path();
    let report: Value =
        serde_json::from_str(&fs::read_to_string(session.join("report.json")).unwrap()).unwrap();
    assert_eq!(report["runtime"], "native");
    assert_eq!(report["authoring"]["model_calls"], 0);
    let status = |id: &str| {
        report["probe_executions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["template"] == id)
            .map(|r| r["status"].as_str().unwrap().to_string())
    };
    // The kit said refuted; cxg saw alice succeed and bob refused on the same request,
    // with both sessions proven live, so the refutation stands.
    assert_eq!(status("doc-idor").as_deref(), Some("refuted"), "{report:#}");
    let mitigation = &report["mitigation_verifications"][0];
    assert_eq!(mitigation["proof_status"], "proven");
    assert_eq!(
        mitigation["evidence"]["_cxg_refusal_control"]["control"],
        "alice"
    );
    // Both identities received alice's order, so cxg's own record proves the overlap.
    assert_eq!(
        status("order-idor").as_deref(),
        Some("confirmed"),
        "{report:#}"
    );
    let confirmed = report["confirmed_findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "order-idor")
        .expect("order-idor is confirmed");
    assert_eq!(confirmed["proof_status"], "proven");
    assert_eq!(
        confirmed["evidence"]["_cxg_overlap_observed"]["by_identity"]["bob"][0],
        "order-7781"
    );
    // An identifier no response carried is the kit's assertion, not proof.
    let held = report["ambiguous"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "order-invented")
        .unwrap_or_else(|| panic!("order-invented is held: {report:#}"));
    assert_eq!(held["proof_status"], "unverified");
    assert!(held["evidence"].get("_cxg_overlap_observed").is_none());
    // cxg replayed the declared GET as a clean guest and as alice and got the same data.
    assert_eq!(
        status("stats-open").as_deref(),
        Some("confirmed"),
        "{report:#}"
    );
    let open = report["confirmed_findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "stats-open")
        .unwrap();
    assert_eq!(open["proof_status"], "proven");
    let record = &open["evidence"]["_cxg_missing_authn"];
    assert_eq!(record["verdict"], "confirmed");
    assert_eq!(record["control"], "alice");
    assert_eq!(record["guest_status"], 200);
    // The guest was refused, so the kit's own "confirmed" is not promoted.
    let closed = report["ambiguous"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "private-closed")
        .unwrap_or_else(|| panic!("private-closed is held: {report:#}"));
    assert_eq!(closed["proof_status"], "unverified");
    assert_eq!(
        closed["evidence"]["_cxg_missing_authn"]["verdict"],
        "refuted"
    );
    // cxg.rawAs: both identities received the same bytes, matched by the engine's own digest.
    assert_eq!(
        status("download-idor").as_deref(),
        Some("confirmed"),
        "{report:#}"
    );
    // cxg.raw: a held redirect is observed, a followed one lands on /me.
    let redirect = report["ambiguous"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "raw-redirect")
        .unwrap_or_else(|| panic!("raw-redirect is held: {report:#}"));
    assert_eq!(redirect["evidence"]["held"], 302);
    assert_eq!(redirect["evidence"]["location"], "/me");
    assert_eq!(redirect["evidence"]["followed"], 200);
    assert_eq!(redirect["evidence"]["b64"], "string");
    // A namespace the native runtime does not implement is skipped by name, never run.
    assert!(status("needs-sqli").is_none());
    assert!(report["not_run"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["template"] == "needs-sqli"
            && r["reason"].as_str().unwrap_or("").contains("cxg.sqli")));
    // Browser namespaces are not offered: skipped with a named reason, never run.
    assert!(status("needs-dom").is_none());
    assert!(report["not_run"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["template"] == "needs-dom" && r["cause"] == "capability_missing"));
    // A kit has no network of its own.
    assert_eq!(status("direct-fetch").as_deref(), Some("errored"));
    assert!(report["template_errors"]
        .to_string()
        .contains("call cxg.fetch, not fetch"));
    assert_eq!(status("node-net").as_deref(), Some("errored"));
    assert!(report["template_errors"]
        .to_string()
        .contains("ERR_VM_DYNAMIC_IMPORT_CALLBACK_MISSING"));
    // An undeclared host is refused by the scope route and never reached.
    assert_eq!(status("off-target").as_deref(), Some("errored"));
    let audit = fs::read_to_string(session.join("audit.jsonl")).unwrap();
    assert!(
        audit
            .lines()
            .any(|l| l.contains("\"_event\":\"blocked\"") && l.contains("203.0.113.9")),
        "{audit}"
    );
    assert!(!audit.contains("example.com"));
}
