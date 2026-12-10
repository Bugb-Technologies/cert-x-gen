//! CXG_KIT_RUNTIME=native: a JS kit runs in Node, cxg makes every request, and the
//! report says what Python's engine would. Skips when Node is not installed.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use tempfile::TempDir;

/// `/me` is 200 for any bearer; `/api/doc/1` is alice's (200), refused to others.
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
            let body = format!("{{\"path\":\"{path}\"}}");
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
