//! The native kit runtime: a JS kit runs in Node, cxg makes every request, and the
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
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A tiny injectable app: `/calc?e=A*B` prints the product (an error channel that leaks a
/// database-computed value), `/items?f=N=M` lists 3 rows when the condition holds and none
/// otherwise, and `/echo?f=...` only echoes its input.
fn sql_body(path: &str) -> Option<String> {
    let (route, query) = path.split_once('?')?;
    let value = unescape(query.split_once('=')?.1);
    match route {
        "/calc" => {
            let product = value.split_once('*').and_then(|(a, b)| {
                Some(a.trim().parse::<u128>().ok()? * b.trim().parse::<u128>().ok()?)
            });
            Some(match product {
                Some(p) => format!("{{\"error\":\"conversion failed for value {p}\"}}"),
                None => "{\"result\":[]}".to_string(),
            })
        }
        "/items" => {
            let holds = value
                .split_once('=')
                .is_some_and(|(a, b)| a.trim() == b.trim());
            Some(if holds {
                "rows: 3".into()
            } else {
                "rows: 0".into()
            })
        }
        "/echo" => Some(format!("you searched for {value}")),
        _ => None,
    }
}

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
                "/boom" => 500,
                "/api/file/9" if !auth.is_empty() => 200,
                "/api/stats" => 200,
                "/api/private" if auth.is_empty() => 401,
                "/api/private" => 200,
                // A plan gate: alice's plan covers the route, bob's refuses it with 402.
                "/api/plan" if auth == "bearer alice" => 200,
                "/api/plan" => 402,
                // An input guard: any signed-in caller is served a clean name and
                // refused a hostile one with 400, whoever asks.
                "/api/artifact/ok" if !auth.is_empty() => 200,
                "/api/artifact/bad" => 400,
                _ => code,
            };
            let sql = sql_body(&path);
            let code = if sql.is_some() { 200 } else { code };
            let body = if let Some(sql) = sql {
                sql
            } else if code == 200 && path == "/api/file/9" {
                "%PDF-1.7 alice's invoice".to_string()
            } else if code == 200 && (path == "/api/stats" || path == "/api/private") {
                r#"{"data":{"items":[{"id":"s1","count":3}]}}"#.to_string()
            } else if code == 400 && path == "/api/artifact/bad" {
                r#"{"error":"invalid_request"}"#.to_string()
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

/// Every kit here is reviewed: give it the stamp a supplied kit must carry to run.
fn stamp(kits: &std::path::Path) {
    for entry in fs::read_dir(kits).unwrap().flatten() {
        let source = fs::read_to_string(entry.path()).unwrap();
        if !source.contains("// @attach_scheme:") {
            fs::write(entry.path(), format!("// @attach_scheme: path\n{source}")).unwrap();
        }
    }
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
    fs::write(kits.join("socket.js"), "// @id: needs-socket\n// @vuln_class: ssrf\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await cxg.socket.connect(1); return []; }\n").unwrap();
    let sql_kit = |id: &str, class: &str, op: &str, args: &str, endpoint: &str| {
        format!(
            r#"// @id: {id}
// @vuln_class: {class}
// @requires_auth_count: 1
async function cxgProbe(cxg) {{
  const r = await cxg.sqli.{op}({args});
  return [{{id: '{id}', confirmed: true, endpoint: '{endpoint}', description: 'injection',
    evidence: {{outcome: 'confirmed', saw: r.observed}}}}];
}}
"#
        )
    };
    let extract = "{inject: {path: '/calc?e=__CXG_A__*__CXG_B__'}, control: {path: '/calc?e=1'}}";
    fs::write(
        kits.join("sql-extract.js"),
        sql_kit(
            "sql-extract",
            "sql_injection",
            "extract",
            extract,
            "GET /calc",
        ),
    )
    .unwrap();
    fs::write(
        kits.join("sql-boolean.js"),
        sql_kit(
            "sql-boolean",
            "sqli",
            "boolean",
            "{inject: {path: '/items?f=__CXG_COND__'}}",
            "GET /items",
        ),
    )
    .unwrap();
    fs::write(
        kits.join("sql-echo.js"),
        sql_kit(
            "sql-echo",
            "sql_injection",
            "boolean",
            "{inject: {path: '/echo?f=__CXG_COND__'}}",
            "GET /echo",
        ),
    )
    .unwrap();
    fs::write(
        kits.join("sql-routed.js"),
        sql_kit(
            "sql-routed",
            "open_redirect",
            "extract",
            extract,
            "GET /calc",
        ),
    )
    .unwrap();
    fs::write(
        kits.join("sql-unbound.js"),
        sql_kit(
            "sql-unbound",
            "sql_injection",
            "extract",
            extract,
            "GET /elsewhere",
        ),
    )
    .unwrap();
    fs::write(kits.join("dom.js"), "// @id: needs-dom\n// @vuln_class: xss\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await cxg.page.goto('/'); return []; }\n").unwrap();
    fs::write(kits.join("direct.js"), "// @id: direct-fetch\n// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await fetch('http://example.com/'); return []; }\n").unwrap();
    fs::write(kits.join("stale.js"), "// @attach_scheme: basename\n// @id: stale-stamp\n// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await cxg.fetch('/me'); return []; }\n").unwrap();
    fs::write(kits.join("node.js"), "// @id: node-net\n// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await import('node:http'); return []; }\n").unwrap();
    fs::write(kits.join("away.js"), "// @id: off-target\n// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { const r = await cxg.fetch('http://203.0.113.9/x'); return [{id: 'away', confirmed: false, endpoint: 'GET /x', evidence: {blocked: r.blocked === true, blocked_reason: r.blocked_reason}}]; }\n").unwrap();
    stamp(&kits);
    let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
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
    // The guest was refused and alice was served: the engine's own replay refutes the
    // kit's "confirmed", as Python's classify(missing_authn=...) does.
    let closed = report["mitigation_verifications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "private-closed")
        .unwrap_or_else(|| panic!("private-closed is refuted: {report:#}"));
    assert_eq!(closed["proof_status"], "proven");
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
    // cxg.sqli: the engine chose the operands, sent and judged every request.
    let find = |list: &str, id: &str| {
        report[list]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("{id} is not in {list}: {report:#}"))
    };
    let extracted = find("confirmed_findings", "sql-extract");
    assert_eq!(extracted["proof_status"], "proven");
    assert_eq!(
        extracted["evidence"]["_cxg_sqli_extract"][0]["present_under_injection"],
        true
    );
    let boolean = find("confirmed_findings", "sql-boolean");
    assert_eq!(
        boolean["evidence"]["_cxg_sqli_boolean"][0]["arms_differ"],
        true
    );
    // Echoed input differs by exactly what was sent: reflection, never proof.
    let echo = find("ambiguous", "sql-echo");
    assert_eq!(echo["proof_status"], "unverified");
    assert_eq!(echo["evidence"]["_cxg_sqli_boolean"][0]["reflected"], true);
    // The kit called it an open redirect; the oracle that fired is the authority.
    let routed = find("confirmed_findings", "sql-routed");
    assert_eq!(routed["vuln_class"], "sql_injection");
    assert_eq!(routed["oracle_routed_from"], "open_redirect");
    assert_eq!(routed["original_claim"]["vuln_class"], "open_redirect");
    // A measurement of /calc cannot prove a claim about another endpoint.
    let unbound = find("ambiguous", "sql-unbound");
    assert!(unbound["evidence"].get("_cxg_sqli_extract").is_none());
    assert!(
        unbound["triage_reason"]
            .as_str()
            .unwrap_or("")
            .contains("oracle endpoint binding failed"),
        "{unbound:#}"
    );
    // A namespace the native runtime does not implement is skipped by name, never run.
    assert!(status("needs-socket").is_none());
    assert!(report["not_run"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["template"] == "needs-socket"
            && r["reason"].as_str().unwrap_or("").contains("cxg.socket")));
    // Browser namespaces are not offered: skipped with a named reason, never run.
    assert!(status("needs-dom").is_none());
    assert!(report["not_run"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["template"] == "needs-dom" && r["cause"] == "capability_missing"));
    // A kit that reaches for the network itself is refused before it runs, as Python's
    // validator refuses it.
    let refused = |id: &str| {
        report["probe_refusals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["template"] == id)
            .map(|r| r["reason"].as_str().unwrap().to_string())
    };
    assert!(status("direct-fetch").is_none());
    assert!(refused("direct-fetch")
        .unwrap()
        .contains("native network access (fetch) is forbidden"));
    // A kit written under an earlier attachment scheme is refused until it is reviewed.
    assert!(status("stale-stamp").is_none());
    assert!(refused("stale-stamp")
        .unwrap()
        .contains("@attach_scheme: path"));
    assert!(status("node-net").is_none());
    assert!(refused("node-net")
        .unwrap()
        .contains("native network access (import() is forbidden"));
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
    agrees_with_python(
        home.path(),
        &target,
        &kits,
        &auth,
        "alice,bob",
        &[],
        &report,
        &[
            (
                "template needs-dom",
                "browser namespaces are never offered natively (D15); Python drives a page",
            ),
            (
                "template needs-socket",
                "cxg.socket is not in the native runtime; the kit is skipped by name",
            ),
        ],
    );
}

/// The class-oracle app: `/render?t=A*B` evaluates the product (a template sink) and echoes
/// anything else, `/next?u=H` redirects to `https://H/`, `/cors` reflects any Origin with
/// credentials, `/api/notes` lists every identity's notes (a filtered-list IDOR),
/// `/api/notes-fixed` lists only the caller's, and `/api/my-notes` is the caller's own list.
fn serve_oracles() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
            let (mut auth, mut origin) = (String::new(), String::new());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("authorization:") {
                    auth = v.trim().to_string();
                }
                if lower.starts_with("origin:") {
                    origin = line["origin:".len()..].trim().to_string();
                }
            }
            let who = auth.strip_prefix("bearer ").unwrap_or("").to_string();
            let note = |owner: &str| match owner {
                "alice" => r#"{"id":"n1","owner":"alice"}"#,
                _ => r#"{"id":"n2","owner":"bob"}"#,
            };
            let (route, query) = path.split_once('?').unwrap_or((path.as_str(), ""));
            let value = unescape(query.split_once('=').map(|(_, v)| v).unwrap_or(""));
            let mut extra = String::new();
            let (code, body) = match route {
                "/me" if !who.is_empty() => (200, "{}".to_string()),
                "/me" => (401, "{}".to_string()),
                "/render" => {
                    let product = value.split_once('*').and_then(|(a, b)| {
                        Some(a.trim().parse::<u128>().ok()? * b.trim().parse::<u128>().ok()?)
                    });
                    (
                        200,
                        format!("Hello {}", product.map(|p| p.to_string()).unwrap_or(value)),
                    )
                }
                "/next" => {
                    extra = format!("Location: https://{value}/\r\n");
                    (302, "{}".to_string())
                }
                "/cors" => {
                    extra = format!(
                        "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"
                    );
                    (200, "{}".to_string())
                }
                "/api/notes" if !who.is_empty() => {
                    (200, format!("[{},{}]", note("alice"), note("bob")))
                }
                "/api/notes-fixed" | "/api/my-notes" if !who.is_empty() => {
                    (200, format!("[{}]", note(&who)))
                }
                _ => (404, "{}".to_string()),
            };
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}

#[test]
fn the_engine_owned_class_oracles_decide_in_the_native_runtime() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let port = serve_oracles();
    let target = format!("http://127.0.0.1:{port}");
    let home = TempDir::new().unwrap();
    let auth = home.path().join("auth");
    let kits = home.path().join("kits");
    fs::create_dir_all(&auth).unwrap();
    fs::create_dir_all(&kits).unwrap();
    profile(&auth, "alice", &target);
    profile(&auth, "bob", &target);
    let kit = |id: &str, class: &str, call: &str, endpoint: &str| {
        format!(
            r#"// @id: {id}
// @vuln_class: {class}
// @requires_identities: {{"owner": "alice", "attacker": "bob"}}
async function cxgProbe(cxg) {{
  const r = await cxg.oracle.{call};
  return [{{id: '{id}', vuln_class: '{class}', confirmed: true, endpoint: '{endpoint}', description: 'oracle',
    evidence: {{outcome: 'confirmed', saw: r.observed === true || r.verdict === 'confirmed'}}}}];
}}
"#
        )
    };
    let notes = |subject: &str| {
        format!(
            "excludedRecords({{attacker: cxg.identities.attacker.index, \
             subject: {{request: {{path: '{subject}', headers: {{Authorization: 'Bearer alice'}}}}, records: {{key: 'id'}}}}, \
             entitled: {{request: {{path: '/api/my-notes'}}, records: {{key: 'id'}}}}, \
             reference: {{as: cxg.identities.owner.index, request: {{path: '/api/my-notes'}}, records: {{key: 'id'}}}}}})"
        )
    };
    for (file, body) in [
        (
            "ssti.js",
            kit(
                "ssti",
                "ssti",
                "marker({inject: {path: '/render?t=__CXG_A__*__CXG_B__'}, control: {path: '/render?t=guest'}, channel: 'ssti_eval'})",
                "GET /render",
            ),
        ),
        (
            "echo.js",
            kit(
                "echo",
                "ssti",
                "marker({inject: {path: '/render?t=__CXG_A__'}, control: {path: '/render?t=guest'}, channel: 'ssti_eval'})",
                "GET /render",
            ),
        ),
        (
            "redirect.js",
            kit(
                "redirect",
                "open_redirect",
                "redirect({request: {path: '/next?u=__CXG_REDIR__'}})",
                "GET /next",
            ),
        ),
        (
            "cors.js",
            kit(
                "cors",
                "cors_misconfiguration",
                "cors({request: {path: '/cors', headers: {Origin: 'https://kit.example'}}})",
                "GET /cors",
            ),
        ),
        (
            "leak.js",
            kit("leak", "idor", &notes("/api/notes"), "GET /api/notes"),
        ),
        (
            "fixed.js",
            kit(
                "fixed",
                "idor",
                &notes("/api/notes-fixed"),
                "GET /api/notes-fixed",
            ),
        ),
    ] {
        fs::write(kits.join(file), body).unwrap();
    }
    stamp(&kits);
    let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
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
    let find = |ledger: &str, id: &str| {
        report[ledger]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("{id} is not in {ledger}: {report:#}"))
    };
    // The sink computed the engine's product, which no request carried.
    let ssti = find("confirmed_findings", "ssti");
    assert_eq!(ssti["proof_status"], "proven");
    assert_eq!(ssti["evidence"]["_cxg_marker_oracle"][0]["observed"], true);
    // An echo of one operand is not the product: the kit's own claim is not promoted.
    let echo = find("ambiguous", "echo");
    assert_eq!(echo["evidence"]["_cxg_marker_oracle"][0]["observed"], false);
    // The Location names the host cxg chose, not one the kit guessed.
    let redirect = find("confirmed_findings", "redirect");
    let record = &redirect["evidence"]["_cxg_redirect_oracle"][0];
    assert_eq!(record["observed"], true);
    assert!(record["expected_host"]
        .as_str()
        .unwrap()
        .ends_with(".redirect.example"));
    // The kit's own Origin is replaced by the engine's attacker origin.
    let cors = find("confirmed_findings", "cors");
    let record = &cors["evidence"]["_cxg_cors_oracle"][0];
    assert!(record["attacker_origin"]
        .as_str()
        .unwrap()
        .ends_with(".attacker.example"));
    // bob's list carries alice's note: the filtered-list oracle confirms, though the kit
    // wrote alice's credential into the subject request (cxg strips it).
    let leak = find("confirmed_findings", "leak");
    let record = &leak["evidence"]["_cxg_excluded_records"];
    assert_eq!(record["verdict"], "confirmed", "{leak:#}");
    assert_eq!(record["attacker"], "bob");
    assert_eq!(record["reference_profile"], "alice");
    assert_eq!(record["leaked_keys"][0], "n1");
    // A list filtered to bob's own notes refutes the claim with no refusal to observe.
    let fixed = find("mitigation_verifications", "fixed");
    assert_eq!(fixed["proof_status"], "proven");
    assert!(fixed["triage_reason"]
        .as_str()
        .unwrap()
        .starts_with("excluded-records oracle:"));
    agrees_with_python(
        home.path(),
        &target,
        &kits,
        &auth,
        "alice,bob",
        &[],
        &report,
        &[],
    );
}

/// The race app: `POST /redeem` checks whether the voucher was used, waits, then credits 10
/// and marks it used, so concurrent redemptions all succeed; `POST /redeem-fixed` does the
/// same under a lock. `GET /wallet` and `GET /wallet-fixed` read the two balances back.
fn serve_race() -> u16 {
    use std::sync::{Arc, Mutex};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new((false, 0u32, false, 0u32)));
    let lock = Arc::new(Mutex::new(()));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (state, lock) = (state.clone(), lock.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                let _ = reader.read_line(&mut first);
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();
                let (mut auth, mut length) = (String::new(), 0usize);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("authorization:") {
                        auth = v.trim().to_string();
                    }
                    if let Some(v) = lower.strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; length];
                let _ = std::io::Read::read_exact(&mut reader, &mut body);
                let redeem = |fixed: bool| {
                    let _guard = fixed.then(|| lock.lock().unwrap());
                    let used = {
                        let s = state.lock().unwrap();
                        if fixed {
                            s.2
                        } else {
                            s.0
                        }
                    };
                    std::thread::sleep(std::time::Duration::from_millis(60));
                    if used {
                        return (409, r#"{"error":"already redeemed"}"#.to_string());
                    }
                    let mut s = state.lock().unwrap();
                    if fixed {
                        s.2 = true;
                        s.3 += 10;
                    } else {
                        s.0 = true;
                        s.1 += 10;
                    }
                    (200, r#"{"ok":true}"#.to_string())
                };
                let (code, text) = match (method.as_str(), path.as_str()) {
                    (_, "/me") if !auth.is_empty() => (200, "{}".to_string()),
                    (_, "/me") => (401, "{}".to_string()),
                    ("POST", "/redeem") if !auth.is_empty() => redeem(false),
                    ("POST", "/redeem-fixed") if !auth.is_empty() => redeem(true),
                    ("GET", "/wallet") => (
                        200,
                        format!("{{\"wallet\":{{\"balance\":{}}}}}", state.lock().unwrap().1),
                    ),
                    ("GET", "/wallet-fixed") => (
                        200,
                        format!("{{\"wallet\":{{\"balance\":{}}}}}", state.lock().unwrap().3),
                    ),
                    _ => (404, "{}".to_string()),
                };
                let mut stream = stream;
                let _ = write!(
                    stream,
                    "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
            });
        }
    });
    port
}

#[test]
fn a_race_is_fired_and_read_back_by_the_engine() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let port = serve_race();
    let target = format!("http://127.0.0.1:{port}");
    let home = TempDir::new().unwrap();
    let auth = home.path().join("auth");
    let kits = home.path().join("kits");
    fs::create_dir_all(&auth).unwrap();
    fs::create_dir_all(&kits).unwrap();
    profile(&auth, "alice", &target);
    let kit = |id: &str, path: &str, wallet: &str| {
        format!(
            r#"// @id: {id}
// @vuln_class: race_condition
// @requires_auth_count: 1
async function cxgProbe(cxg) {{
  const reqs = Array.from({{length: 4}}, () => ({{method: 'POST', path: '{path}', body: {{code: 'X'}}}}));
  const r = await cxg.race(reqs, {{readback: {{path: '{wallet}'}}, invariant: {{field: 'wallet.balance', max: 10}}}});
  return [{{id: '{id}', vuln_class: 'race_condition', confirmed: true, endpoint: 'POST {path}', description: 'race',
    evidence: {{outcome: 'confirmed', protocol: r.protocol, statuses: r.results.map((x) => x.status),
      _cxg_race_readback: [{{field: 'wallet.balance', value: 999, invariant_max: 10}}]}}}}];
}}
"#
        )
    };
    fs::write(kits.join("leak.js"), kit("race-leak", "/redeem", "/wallet")).unwrap();
    fs::write(
        kits.join("fixed.js"),
        kit("race-fixed", "/redeem-fixed", "/wallet-fixed"),
    )
    .unwrap();
    stamp(&kits);
    let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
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
        .args(["--auth", "alice", "--auth-dir"])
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
    let find = |ledger: &str, id: &str| {
        report[ledger]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("{id} is not in {ledger}: {report:#}"))
    };
    // Four redemptions of one voucher credited 40: the engine read it back from the wallet.
    let leak = find("confirmed_findings", "race-leak");
    assert_eq!(leak["proof_status"], "proven", "{leak:#}");
    let readback = &leak["evidence"]["_cxg_race_readback"][0];
    assert!(readback["value"].as_f64().unwrap() > 10.0, "{leak:#}");
    assert_eq!(
        leak["evidence"]["_cxg_race_obs"].as_array().unwrap().len(),
        4
    );
    // The locked endpoint credits once. The kit's forged readback of 999 is discarded.
    let fixed = find("ambiguous", "race-fixed");
    let readback = &fixed["evidence"]["_cxg_race_readback"][0];
    assert_eq!(readback["value"], 10, "{fixed:#}");
    assert!(fixed["triage_reason"]
        .as_str()
        .unwrap()
        .contains("the invariant held in the readback"));
    // The batches' own sockets were opened through the scope route: its count holds the
    // eight race legs as well as the two readbacks and the liveness checks.
    let out: Value =
        serde_json::from_str(&fs::read_to_string(home.path().join("out.json")).unwrap()).unwrap();
    let through: u64 = out["egress"]["touched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["requests"].as_u64().unwrap_or(0))
        .sum();
    assert!(through >= 10, "{:#}", out["egress"]);
    agrees_with_python(
        home.path(),
        &target,
        &kits,
        &auth,
        "alice",
        &[],
        &report,
        &[],
    );
}

/// The SSRF app: `GET /fetch?u=URL` fetches `URL` server-side; `GET /fetch-fixed?u=URL`
/// refuses to. `/me` answers any bearer.
fn serve_ssrf() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                let _ = reader.read_line(&mut first);
                let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
                let mut auth = false;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    auth |= line.to_ascii_lowercase().starts_with("authorization:");
                }
                let (route, query) = path.split_once('?').unwrap_or((&path, ""));
                let code = match route {
                    "/me" if auth => 200,
                    "/me" => 401,
                    "/fetch" => {
                        let url = unescape(query.strip_prefix("u=").unwrap_or(""));
                        let rest = url.strip_prefix("http://").unwrap_or("");
                        let (host, tail) = rest.split_once('/').unwrap_or((rest, ""));
                        if let Ok(mut out) = std::net::TcpStream::connect(host) {
                            let _ = write!(
                                out,
                                "GET /{tail} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                            );
                            let _ = std::io::Read::read_to_end(&mut out, &mut Vec::new());
                        }
                        200
                    }
                    "/fetch-fixed" => 400,
                    _ => 404,
                };
                let mut stream = stream;
                let _ = write!(
                    stream,
                    "HTTP/1.1 {code} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                );
            });
        }
    });
    port
}

#[test]
fn an_oast_callback_is_read_back_and_proves_a_blind_ssrf() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let port = serve_ssrf();
    let target = format!("http://127.0.0.1:{port}");
    let home = TempDir::new().unwrap();
    let auth = home.path().join("auth");
    let kits = home.path().join("kits");
    fs::create_dir_all(&auth).unwrap();
    fs::create_dir_all(&kits).unwrap();
    profile(&auth, "alice", &target);
    let kit = |id: &str, route: &str, label: &str| {
        format!(
            r#"// @id: {id}
// @vuln_class: ssrf
// @requires_auth_count: 1
async function cxgProbe(cxg) {{
  const planted = cxg.oast.url('{label}');
  if (!cxg.oast.available || !cxg.oast.pollable || !planted.endsWith('/{label}')) throw new Error('no canary: ' + planted);
  await cxg.fetch('{route}?u=' + encodeURIComponent(planted));
  const hits = await cxg.oast.poll('{label}', {{timeoutMs: 3000}});
  return [{{id: '{id}', vuln_class: 'ssrf', confirmed: true, endpoint: 'GET {route}', description: 'blind ssrf',
    payload: planted, evidence: {{outcome: 'confirmed', seen: hits.length,
      oast: {{source: 'cxg-oast-poll', interaction_count: 5}}}}}}];
}}
"#
        )
    };
    fs::write(kits.join("leak.js"), kit("ssrf-leak", "/fetch", "ssrf-1")).unwrap();
    fs::write(
        kits.join("fixed.js"),
        kit("ssrf-fixed", "/fetch-fixed", "ssrf-2"),
    )
    .unwrap();
    stamp(&kits);
    let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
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
            "--oast-listener",
            "127.0.0.1",
            "--template-dir",
        ])
        .arg(&kits)
        .args(["--auth", "alice", "--auth-dir"])
        .arg(&auth)
        .arg("--session-dir")
        .arg(home.path().join("sess"))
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
    let find = |ledger: &str, id: &str| {
        report[ledger]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("{id} is not in {ledger}: {report:#} {output:?}"))
    };
    // The target fetched the planted URL; the listener saw it and the engine read it back.
    let leak = find("confirmed_findings", "ssrf-leak");
    assert_eq!(leak["proof_status"], "proven", "{leak:#}");
    let oast = &leak["evidence"]["oast"];
    assert_eq!(oast["interaction_count"], 1, "{leak:#}");
    assert_eq!(oast["labels_polled"][0], "ssrf-1");
    assert_eq!(
        leak["evidence"]["oast_interactions"][0]["remote_addr"],
        "127.0.0.1"
    );
    // No callback arrived: the kit's forged stamp is replaced by what cxg saw, so a confirmed
    // claim with no interaction keeps no OAST proof.
    let fixed = find("ambiguous", "ssrf-fixed");
    assert_ne!(fixed["proof_status"], "proven", "{fixed:#}");
    assert!(fixed["evidence"]["oast"].is_null(), "{fixed:#}");
    let audit = fs::read_to_string(session.join("audit.jsonl")).unwrap();
    assert_eq!(audit.matches("\"OAST_POLL\"").count(), 2, "{audit}");
    agrees_with_python(
        home.path(),
        &target,
        &kits,
        &auth,
        "alice",
        &["--oast-listener", "127.0.0.1"],
        &report,
        &[],
    );
}

/// Each finding id with the ledger it landed in, its proof status and class; each template
/// with its execution status; the templates that did not run. What a verdict is, and
/// nothing about how it was reached.
fn verdicts(report: &Value) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    for ledger in [
        "confirmed_findings",
        "mitigation_verifications",
        "ambiguous",
    ] {
        for f in report[ledger].as_array().into_iter().flatten() {
            out.insert(
                format!("finding {}", f["id"].as_str().unwrap_or("?")),
                format!("{ledger} {} {}", f["proof_status"], f["vuln_class"]),
            );
        }
    }
    for r in report["probe_executions"].as_array().into_iter().flatten() {
        out.insert(
            format!("template {}", r["template"].as_str().unwrap_or("?")),
            r["status"].to_string(),
        );
    }
    for r in report["probe_refusals"].as_array().into_iter().flatten() {
        out.insert(
            format!("template {}", r["template"].as_str().unwrap_or("?")),
            "refused".into(),
        );
    }
    for r in report["not_run"].as_array().into_iter().flatten() {
        out.insert(
            format!("template {}", r["template"].as_str().unwrap_or("?")),
            "not_run".into(),
        );
    }
    out
}

/// D15's flip gate: with `CXG_DIFF_PYTHON` naming a Python that has the pentest
/// requirements (and Chromium for playwright), the same kits run under the Python engine
/// and every verdict must match the native run's. `expected` names the entries where the
/// two runtimes deliberately differ, each with the reason. Skipped when unset.
#[allow(clippy::too_many_arguments)]
fn agrees_with_python(
    home: &std::path::Path,
    target: &str,
    kits: &std::path::Path,
    auth: &std::path::Path,
    identities: &str,
    extra: &[&str],
    native: &Value,
    expected: &[(&str, &str)],
) {
    let Ok(python) = std::env::var("CXG_DIFF_PYTHON") else {
        eprintln!("differential skipped: CXG_DIFF_PYTHON is not set");
        return;
    };
    let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
        .current_dir(home)
        .env("CERT_X_GEN_HOME", home)
        .env("HOME", home)
        .env("CXG_NO_BANNER", "1")
        .env("CXG_KIT_RUNTIME", "python")
        .env("CXG_PYTHON", &python)
        .env_remove("CXG_SOURCE")
        .args([
            "--disable-update-check",
            "scan",
            "--scope",
            target,
            "--template-dir",
        ])
        .arg(kits)
        .args(["--auth", identities, "--auth-dir"])
        .arg(auth)
        .args(extra)
        .arg("--session-dir")
        .arg(home.join("sess-py"))
        .arg("--output")
        .arg(home.join("out-py.json"))
        .output()
        .unwrap();
    let session = fs::read_dir(home.join("sess-py"))
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .find(|e| e.path().join("report.json").is_file())
        .unwrap_or_else(|| panic!("no Python session: {output:?}"))
        .path();
    let python_report: Value =
        serde_json::from_str(&fs::read_to_string(session.join("report.json")).unwrap()).unwrap();
    let (ours, theirs) = (verdicts(native), verdicts(&python_report));
    let mut disagreements = Vec::new();
    for key in ours
        .keys()
        .chain(theirs.keys())
        .collect::<std::collections::BTreeSet<_>>()
    {
        let (a, b) = (ours.get(key), theirs.get(key));
        if a != b && !expected.iter().any(|(k, _)| k == key) {
            disagreements.push(format!("{key}: native {a:?}, python {b:?}"));
        }
    }
    if !disagreements.is_empty() {
        let keep = std::env::temp_dir().join("cxg-diff-last");
        let _ = fs::remove_dir_all(&keep);
        let _ = Command::new("cp").arg("-r").arg(home).arg(&keep).status();
    }
    assert!(
        disagreements.is_empty(),
        "native and Python disagree:\n{}\n(Python session {})",
        disagreements.join("\n"),
        session.display()
    );
}

/// Run the native engine once over `kits` with `extra` arguments; returns the process
/// output and the engine session directory, if one was written.
fn native_scan(
    home: &std::path::Path,
    target: &str,
    kits: &std::path::Path,
    auth: &std::path::Path,
    extra: &[&str],
) -> (std::process::Output, Option<std::path::PathBuf>) {
    let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
        .current_dir(home)
        .env("CERT_X_GEN_HOME", home)
        .env("HOME", home)
        .env("CXG_NO_BANNER", "1")
        .env("CXG_KIT_RUNTIME", "native")
        .env("CXG_PYTHON", "/nonexistent/python")
        .args([
            "--disable-update-check",
            "scan",
            "--scope",
            target,
            "--template-dir",
        ])
        .arg(kits)
        .args(["--auth", "alice", "--auth-dir"])
        .arg(auth)
        .args(extra)
        .arg("--session-dir")
        .arg(home.join("sess"))
        .arg("--output")
        .arg(home.join("out.json"))
        .output()
        .unwrap();
    let session = fs::read_dir(home.join("sess"))
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("engine-"))
        .map(|e| e.path());
    (output, session)
}

fn audit_rows(session: &std::path::Path) -> Vec<Value> {
    fs::read_to_string(session.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn the_scope_file_bounds_every_native_request() {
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
    fs::write(
        home.path().join("scope.yaml"),
        "method_allowlist: [GET]\nmax_requests_per_endpoint: 2\nurl_blocklist: ['/admin']\n",
    )
    .unwrap();
    fs::write(kits.join("bounded.js"), r#"// @id: bounded
// @vuln_class: idor
// @requires_auth_count: 1
async function cxgProbe(cxg) {
  const seen = [];
  for (let i = 0; i < 3; i++) { const r = await cxg.fetch('/api/stats'); seen.push(r.blocked === true ? 'blocked' : r.status); }
  const post = await cxg.fetch('/api/doc/1', {method: 'POST', body: '{}'});
  const admin = await cxg.fetch('/admin/x');
  return [{id: 'bounded', confirmed: false, endpoint: 'GET /api/stats', description: 'scope bounds',
    evidence: {outcome: 'unevaluated', seen, post: post.blocked === true, admin: admin.blocked === true}}];
}
"#).unwrap();
    stamp(&kits);
    let scope = home.path().join("scope.yaml");
    let scope = scope.to_str().unwrap();
    let extra = ["--scope-file", scope, "--attestation", "ticket SEC-1"];
    let (output, session) = native_scan(home.path(), &target, &kits, &auth, &extra);
    let session = session.unwrap_or_else(|| panic!("no engine session: {output:?}"));
    let report: Value =
        serde_json::from_str(&fs::read_to_string(session.join("report.json")).unwrap()).unwrap();
    let held = report["ambiguous"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "bounded")
        .unwrap_or_else(|| panic!("bounded is held: {report:#}"));
    assert_eq!(
        held["evidence"]["seen"],
        serde_json::json!([200, 200, "blocked"]),
        "{report:#}"
    );
    assert_eq!(held["evidence"]["post"], true);
    assert_eq!(held["evidence"]["admin"], true);
    let rows = audit_rows(&session);
    assert_eq!(rows[0]["_event"], "scan_start");
    assert_eq!(rows[0]["attestation"], "ticket SEC-1");
    let blocked: Vec<String> = rows
        .iter()
        .filter(|r| r["_event"] == "blocked")
        .map(|r| r["blocked_reason"].as_str().unwrap().to_string())
        .collect();
    assert!(
        blocked.iter().any(|r| r.contains("per-endpoint budget")),
        "{blocked:?}"
    );
    assert!(blocked.iter().any(|r| r.contains("POST")), "{blocked:?}");
    assert!(
        blocked.iter().any(|r| r.contains("blocklist")),
        "{blocked:?}"
    );
    let end = rows.last().unwrap();
    assert_eq!(end["_event"], "scan_end", "{end}");
    assert!(report["scope_stats"].is_object(), "{report:#}");
    agrees_with_python(
        home.path(),
        &target,
        &kits,
        &auth,
        "alice",
        &extra,
        &report,
        &[],
    );
}

#[test]
fn a_five_xx_streak_cuts_the_native_run_short() {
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
    fs::write(
        home.path().join("scope.yaml"),
        "five_xx_streak_threshold: 3\n",
    )
    .unwrap();
    // The kit swallows every error, so only the engine can stop it.
    fs::write(kits.join("a-boom.js"), "// @id: boom\n// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { for (let i = 0; i < 5; i++) { try { await cxg.fetch('/boom'); } catch (e) {} } return []; }\n").unwrap();
    fs::write(kits.join("b-after.js"), "// @id: after\n// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await cxg.fetch('/api/stats'); return []; }\n").unwrap();
    stamp(&kits);
    let scope = home.path().join("scope.yaml");
    let extra = ["--scope-file", scope.to_str().unwrap()];
    let (output, session) = native_scan(home.path(), &target, &kits, &auth, &extra);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let session = session.unwrap_or_else(|| panic!("no engine session: {output:?}"));
    let check = |session: &std::path::Path, engine: &str| {
        let report: Value =
            serde_json::from_str(&fs::read_to_string(session.join("report.json")).unwrap())
                .unwrap();
        assert_eq!(report["hard_killed"], true, "{engine}: {report:#}");
        assert!(
            report["hard_kill_reason"]
                .as_str()
                .unwrap()
                .contains("5xx streak"),
            "{engine}: {report:#}"
        );
        assert_eq!(report["templates_executed"], 0, "{engine}: {report:#}");
        let ran: Vec<&str> = report["probe_executions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["template"].as_str().unwrap())
            .collect();
        assert_eq!(ran, ["boom"], "{engine}: {report:#}");
        let rows = audit_rows(session);
        let booms = rows
            .iter()
            .filter(|r| r["_event"] == "request" && r["url"].as_str().unwrap().ends_with("/boom"))
            .count();
        assert_eq!(booms, 3, "{engine}: {rows:#?}");
        let end = rows.last().unwrap();
        assert_eq!(end["_event"], "scan_end", "{engine}");
        assert_eq!(end["status"], "truncated", "{engine}: {end}");
    };
    check(&session, "native");
    if let Ok(python) = std::env::var("CXG_DIFF_PYTHON") {
        let py = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
            .current_dir(home.path())
            .env("CERT_X_GEN_HOME", home.path())
            .env("HOME", home.path())
            .env("CXG_NO_BANNER", "1")
            .env("CXG_KIT_RUNTIME", "python")
            .env("CXG_PYTHON", &python)
            .env_remove("CXG_SOURCE")
            .args([
                "--disable-update-check",
                "scan",
                "--scope",
                &target,
                "--template-dir",
            ])
            .arg(&kits)
            .args(["--auth", "alice", "--auth-dir"])
            .arg(&auth)
            .args(extra)
            .arg("--session-dir")
            .arg(home.path().join("sess-py"))
            .arg("--output")
            .arg(home.path().join("out-py.json"))
            .output()
            .unwrap();
        assert_eq!(py.status.code(), Some(3), "Python: {py:?}");
        let session = fs::read_dir(home.path().join("sess-py"))
            .unwrap()
            .flatten()
            .find(|e| e.path().join("report.json").is_file())
            .unwrap_or_else(|| panic!("no Python session: {py:?}"))
            .path();
        check(&session, "python");
    }
}

#[test]
fn an_unreadable_scope_file_refuses_the_native_run() {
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
    fs::write(kits.join("one.js"), "// @id: one\n// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await cxg.fetch('/me'); return []; }\n").unwrap();
    stamp(&kits);
    let missing = home.path().join("nope.yaml");
    let extra = ["--scope-file", missing.to_str().unwrap()];
    let (output, session) = native_scan(home.path(), &target, &kits, &auth, &extra);
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    assert!(session.is_none_or(|s| !s.join("report.json").exists()));
    let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
    assert!(stderr.contains("no such file or directory"), "{stderr}");
}

fn withdrawn_summary(report: &Value) -> Vec<(String, Value, String)> {
    let mut rows: Vec<(String, Value, String)> = report["identity_withdrawn"]
        .as_array()
        .unwrap_or_else(|| panic!("no identity_withdrawn: {report:#}"))
        .iter()
        .map(|r| {
            (
                r["template_id"].as_str().unwrap().to_string(),
                r["withheld_keys"].clone(),
                r["cause"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

#[test]
fn a_stamp_the_sarif_no_longer_corroborates_is_withdrawn() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let port = serve();
    let target = format!("http://127.0.0.1:{port}");
    let home = TempDir::new().unwrap();
    let auth = home.path().join("auth");
    let kits = home.path().join("kits");
    let codebase = home.path().join("snapshot");
    fs::create_dir_all(&auth).unwrap();
    fs::create_dir_all(&kits).unwrap();
    fs::create_dir_all(codebase.join("whitebox")).unwrap();
    profile(&auth, "alice", &target);
    fs::write(
        codebase.join("whitebox/findings.sarif"),
        serde_json::json!({"version": "2.1.0", "runs": [{"results": [{
            "ruleId": "guardlink/unmitigated-exposure",
            "properties": {"asset": "#api", "threat": "#idor", "threatId": "T1"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/app.ts"},
                "region": {"startLine": 10}}}]}]}]})
        .to_string(),
    )
    .unwrap();
    let body = "// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await cxg.fetch('/api/stats'); return []; }\n";
    fs::write(kits.join("live.js"), format!("// @id: live\n// @exposure_file: src/app.ts\n// @exposure_line: 10\n// @exposure_asset: #api\n// @exposure_threat: #idor\n// @threat_id: T1\n{body}")).unwrap();
    fs::write(kits.join("moved.js"), format!("// @id: moved\n// @exposure_file: src/app.ts\n// @exposure_line: 42\n// @exposure_asset: #api\n// @exposure_threat: #idor\n// @threat_id: T1\n// @exposure_claim_key: ck-moved\n{body}")).unwrap();
    fs::write(
        kits.join("renamed.js"),
        format!("// @id: renamed\n// @threat_id: T9\n{body}"),
    )
    .unwrap();
    fs::write(kits.join("bare.js"), format!("// @id: bare\n{body}")).unwrap();
    stamp(&kits);
    let extra = ["--codebase", codebase.to_str().unwrap()];
    let (output, session) = native_scan(home.path(), &target, &kits, &auth, &extra);
    let session = session.unwrap_or_else(|| panic!("no engine session: {output:?}"));
    let report: Value =
        serde_json::from_str(&fs::read_to_string(session.join("report.json")).unwrap()).unwrap();
    let ours = withdrawn_summary(&report);
    assert_eq!(
        ours,
        vec![
            (
                "moved".to_string(),
                serde_json::json!([
                    "exposure_file",
                    "exposure_line",
                    "exposure_asset",
                    "exposure_threat",
                    "threat_id",
                    "exposure_claim_key"
                ]),
                "uncorroborated_stamp".to_string()
            ),
            (
                "renamed".to_string(),
                serde_json::json!(["threat_id"]),
                "uncorroborated_stamp".to_string()
            ),
        ],
        "{report:#}"
    );
    assert_eq!(report["identity_withdrawn"][0]["stamp"]["line"], 42);
    assert_eq!(report["templates_executed"], 4, "{report:#}");
    agrees_with_python(
        home.path(),
        &target,
        &kits,
        &auth,
        "alice",
        &extra,
        &report,
        &[],
    );
    if std::env::var("CXG_DIFF_PYTHON").is_ok() {
        let python = fs::read_dir(home.path().join("sess-py"))
            .unwrap()
            .flatten()
            .find(|e| e.path().join("report.json").is_file())
            .unwrap()
            .path();
        let theirs: Value =
            serde_json::from_str(&fs::read_to_string(python.join("report.json")).unwrap()).unwrap();
        assert_eq!(ours, withdrawn_summary(&theirs), "{theirs:#}");
    }
}

#[test]
fn an_unreadable_sarif_snapshot_refuses_the_native_run() {
    let home = TempDir::new().unwrap();
    let auth = home.path().join("auth");
    let kits = home.path().join("kits");
    let codebase = home.path().join("snapshot");
    fs::create_dir_all(&auth).unwrap();
    fs::create_dir_all(&kits).unwrap();
    fs::create_dir_all(codebase.join("whitebox")).unwrap();
    profile(&auth, "alice", "http://127.0.0.1:9");
    fs::write(codebase.join("whitebox/findings.sarif"), "{not json").unwrap();
    fs::write(kits.join("k.js"), "// @id: k\n// @vuln_class: idor\n// @requires_auth_count: 1\nasync function cxgProbe(cxg) { await cxg.fetch('/'); return []; }\n").unwrap();
    stamp(&kits);
    let extra = ["--codebase", codebase.to_str().unwrap()];
    let (output, _) = native_scan(home.path(), "http://127.0.0.1:9", &kits, &auth, &extra);
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("findings.sarif"), "{stderr}");
}

/// Run `bravos-cxg scan` over `kits` with `CXG_KIT_RUNTIME` as given (None leaves it unset) and a
/// stand-in Python that records it was asked to run the scan; returns the process output
/// and whether the stand-in ran.
fn choose(
    home: &std::path::Path,
    kits: &std::path::Path,
    runtime: Option<&str>,
    extra: &[&str],
) -> (std::process::Output, bool) {
    use std::os::unix::fs::PermissionsExt;
    let python = home.join("python");
    let marker = home.join("python-ran");
    fs::write(
        &python,
        format!(
            "#!/bin/sh\nif [ \"$1\" = '-c' ]; then exit 0; fi\ntouch '{}'\nexit 0\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&python, fs::Permissions::from_mode(0o755)).unwrap();
    let auth = home.join("auth");
    fs::create_dir_all(&auth).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"));
    cmd.current_dir(home)
        .env("CERT_X_GEN_HOME", home)
        .env("HOME", home)
        .env("CXG_NO_BANNER", "1")
        .env("CXG_PYTHON", &python)
        .env_remove("CXG_SOURCE")
        .env_remove("CXG_KIT_RUNTIME");
    if let Some(r) = runtime {
        cmd.env("CXG_KIT_RUNTIME", r);
    }
    let output = cmd
        .args([
            "--disable-update-check",
            "scan",
            "--scope",
            "http://127.0.0.1:9",
            "--template-dir",
        ])
        .arg(kits)
        .args(["--auth-dir"])
        .arg(&auth)
        .args(extra)
        .arg("--session-dir")
        .arg(home.join("sess"))
        .arg("--output")
        .arg(home.join("out.json"))
        .output()
        .unwrap();
    (output, marker.exists())
}

#[test]
fn native_is_the_default_and_a_run_it_cannot_do_goes_to_python() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let plain =
        "// @id: plain\n// @vuln_class: idor\nasync function cxgProbe(cxg) { return []; }\n";
    let ws = "// @id: sock\n// @vuln_class: idor\nasync function cxgProbe(cxg) { await cxg.ws.exchange('/ws', {}); return []; }\n";
    let upload = "// @id: up\n// @vuln_class: unrestricted_upload\nasync function cxgProbe(cxg) { return []; }\n";
    // (name, kit, CXG_KIT_RUNTIME, extra args, Python runs, reason printed)
    type Case<'a> = (
        &'a str,
        &'a str,
        Option<&'a str>,
        &'a [&'a str],
        bool,
        &'a str,
    );
    let cases: &[Case] = &[
        ("default-plain", plain, None, &[], false, ""),
        (
            "default-ws",
            ws,
            None,
            &[],
            true,
            "kit sock requires websocket",
        ),
        (
            "default-upload",
            upload,
            None,
            &[],
            true,
            "destructive class",
        ),
        (
            "default-chaining",
            plain,
            None,
            &["--enable-chaining"],
            true,
            "--enable-chaining is not read",
        ),
        (
            "default-auth-inputs",
            plain,
            None,
            &["--auth-inputs", "inputs.json"],
            true,
            "--auth-inputs",
        ),
        ("forced-native-ws", ws, Some("native"), &[], false, ""),
        ("forced-python", plain, Some("python"), &[], true, ""),
    ];
    for (name, kit, runtime, extra, python, reason) in cases {
        let home = TempDir::new().unwrap();
        let kits = home.path().join("kits");
        fs::create_dir_all(&kits).unwrap();
        fs::write(kits.join("k.js"), kit).unwrap();
        stamp(&kits);
        let (output, ran) = choose(home.path(), &kits, *runtime, extra);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(ran, *python, "{name}: {output:?}");
        if !reason.is_empty() {
            assert!(
                stderr.contains("the Python engine runs this scan") && stderr.contains(reason),
                "{name}: {stderr}"
            );
        } else {
            assert!(
                !stderr.contains("the Python engine runs this scan"),
                "{name}: {stderr}"
            );
        }
    }
}

#[test]
fn an_unknown_kit_runtime_is_refused() {
    let home = TempDir::new().unwrap();
    let kits = home.path().join("kits");
    fs::create_dir_all(&kits).unwrap();
    fs::write(
        kits.join("k.js"),
        "// @id: k\n// @vuln_class: idor\nasync function cxgProbe(cxg) { return []; }\n",
    )
    .unwrap();
    stamp(&kits);
    let (output, ran) = choose(home.path(), &kits, Some("natve"), &[]);
    assert!(!ran && !output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("is not a kit runtime"),
        "{output:?}"
    );
}

/// Run a native scan as alice and bob and return its report.
fn two_identity_scan(
    home: &std::path::Path,
    target: &str,
    kits: &std::path::Path,
    extra: &[&str],
) -> Value {
    let auth = home.join("auth");
    let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
        .current_dir(home)
        .env("CERT_X_GEN_HOME", home)
        .env("HOME", home)
        .env("CXG_NO_BANNER", "1")
        .env("CXG_KIT_RUNTIME", "native")
        .env("CXG_PYTHON", "/nonexistent/python")
        .args([
            "--disable-update-check",
            "scan",
            "--scope",
            target,
            "--template-dir",
        ])
        .arg(kits)
        .args(["--auth", "alice,bob", "--auth-dir"])
        .arg(&auth)
        .args(extra)
        .arg("--session-dir")
        .arg(home.join("sess"))
        .arg("--output")
        .arg(home.join("out.json"))
        .output()
        .unwrap();
    let session = fs::read_dir(home.join("sess"))
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("engine-"))
        .unwrap_or_else(|| panic!("no engine session: {output:?}"))
        .path();
    serde_json::from_str(&fs::read_to_string(session.join("report.json")).unwrap()).unwrap()
}

fn plan_kit(id: &str, header: &str) -> String {
    format!(
        r#"// @attach_scheme: path
// @id: {id}
// @vuln_class: broken_access_control
// @requires_identities: {{"entitled": "alice", "attacker": "bob"}}
{header}async function cxgProbe(cxg) {{
  await cxg.fetchAs(cxg.identities.entitled.index, '/api/plan');
  const r = await cxg.fetchAs(cxg.identities.attacker.index, '/api/plan');
  return [{{id: '{id}', confirmed: false, endpoint: 'GET /api/plan', description: 'bob uses a feature his plan excludes',
    evidence: {{outcome: r.status === 200 ? 'confirmed' : 'refuted', status: r.status}}}}];
}}
"#
    )
}

// @comment -- "Pins @refusal_statuses: a guard that refuses with 402 is verified only when the kit declares 402 and the engine saw the entitled identity succeed on the same request; undeclared, the same run stays inconclusive, and a non-4xx declaration is refused as a template error."
#[test]
fn a_kit_declared_refusal_status_is_verified_against_an_entitled_control() {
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
    fs::write(
        kits.join("declared.js"),
        plan_kit("plan-declared", "// @refusal_statuses: 402\n"),
    )
    .unwrap();
    fs::write(kits.join("undeclared.js"), plan_kit("plan-undeclared", "")).unwrap();
    fs::write(
        kits.join("bad.js"),
        plan_kit("plan-bad", "// @refusal_statuses: 200\n"),
    )
    .unwrap();
    let report = two_identity_scan(home.path(), &target, &kits, &[]);
    let execution = |id: &str| {
        report["probe_executions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["template"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("no execution for {id}: {report:#}"))
    };
    assert_eq!(
        execution("plan-declared")["status"],
        "refuted",
        "{report:#}"
    );
    let mitigation = report["mitigation_verifications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["template_id"] == "plan-declared")
        .cloned()
        .unwrap_or_else(|| panic!("no mitigation for plan-declared: {report:#}"));
    assert_eq!(mitigation["proof_status"], "proven", "{report:#}");
    assert_eq!(
        mitigation["evidence"]["_cxg_refusal_control"]["attacker_status"],
        402
    );
    assert_ne!(
        execution("plan-undeclared")["status"],
        "refuted",
        "{report:#}"
    );
    assert_eq!(execution("plan-bad")["status"], "errored", "{report:#}");
}

// @comment -- "Pins the claim join for a Bravos-bound kit: @bravos_claim_key becomes the finding's claim_key only when the run's SARIF carries that claimKey, so guardlink hypothesis confirm --from-scan can join a direct scan and never joins a stale key."
#[test]
fn a_bravos_bound_claim_key_reaches_the_finding_only_when_the_sarif_carries_it() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let port = serve();
    let target = format!("http://127.0.0.1:{port}");
    let home = TempDir::new().unwrap();
    let auth = home.path().join("auth");
    let kits = home.path().join("kits");
    let codebase = home.path().join("snapshot");
    fs::create_dir_all(&auth).unwrap();
    fs::create_dir_all(&kits).unwrap();
    fs::create_dir_all(codebase.join("whitebox")).unwrap();
    profile(&auth, "alice", &target);
    profile(&auth, "bob", &target);
    let live = format!("{}:0", "a".repeat(64));
    let stale = format!("{}:0", "b".repeat(64));
    fs::write(
        codebase.join("whitebox/findings.sarif"),
        serde_json::json!({"version": "2.1.0", "runs": [{"results": [{
            "ruleId": "guardlink/unmitigated-exposure",
            "properties": {"asset": "#api", "threat": "#plan", "claimKey": live},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/app.ts"},
                "region": {"startLine": 10}}}]}]}]})
        .to_string(),
    )
    .unwrap();
    fs::write(
        kits.join("live.js"),
        plan_kit(
            "bound-live",
            &format!("// @bravos_claim_key: {live}\n// @refusal_statuses: 402\n"),
        ),
    )
    .unwrap();
    fs::write(
        kits.join("stale.js"),
        plan_kit(
            "bound-stale",
            &format!("// @bravos_claim_key: {stale}\n// @refusal_statuses: 402\n"),
        ),
    )
    .unwrap();
    let report = two_identity_scan(
        home.path(),
        &target,
        &kits,
        &["--codebase", codebase.to_str().unwrap()],
    );
    let rows: Vec<Value> = ["findings", "mitigation_verifications", "inconclusive"]
        .iter()
        .flat_map(|k| report[*k].as_array().cloned().unwrap_or_default())
        .collect();
    let claim = |id: &str| {
        rows.iter()
            .find(|r| r["template_id"] == id)
            .map(|r| r["claim_key"].clone())
            .unwrap_or_else(|| panic!("no row for {id}: {report:#}"))
    };
    assert_eq!(claim("bound-live"), serde_json::json!(live), "{report:#}");
    assert_eq!(claim("bound-stale"), Value::Null, "{report:#}");
    let withdrawn = report["identity_withdrawn"].as_array().unwrap();
    assert!(
        withdrawn.iter().any(
            |w| w["template_id"] == "bound-stale" && w["cause"] == "uncorroborated_bound_claim"
        ),
        "{report:#}"
    );
    assert!(
        !withdrawn.iter().any(|w| w["template_id"] == "bound-live"),
        "{report:#}"
    );
}

/// A server that answers every request with a 302 to `location`, and one that counts hits.
fn serve_redirect(location: String) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    });
    port
}

fn serve_counter(hits: std::sync::Arc<std::sync::atomic::AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            );
        }
    });
    port
}

// @comment -- "Pins redirect containment for JavaScript probes, the promise Bravos's run-local mode rests on: a 302 from the declared target to an undeclared host is never followed by cxg.fetch, cxg.fetchAs or cxg.raw, the undeclared host receives nothing, and the scope route records the refusal."
#[test]
fn a_redirect_to_an_undeclared_host_is_not_followed_by_any_probe_primitive() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let elsewhere = serve_counter(hits.clone());
    let port = serve_redirect(format!("http://localhost:{elsewhere}/stolen"));
    let target = format!("http://127.0.0.1:{port}");
    let home = TempDir::new().unwrap();
    let auth = home.path().join("auth");
    let kits = home.path().join("kits");
    fs::create_dir_all(&auth).unwrap();
    fs::create_dir_all(&kits).unwrap();
    profile(&auth, "alice", &target);
    fs::write(
        kits.join("redirect.js"),
        r#"// @attach_scheme: path
// @id: redirect-containment
// @vuln_class: ssrf
// @requires_identities: {"attacker": "anonymous"}
// @requires_auth_count: 0
async function cxgProbe(cxg) {
  const a = await cxg.fetch('/go/fetch');
  const b = await cxg.fetchAs(cxg.identities.attacker.index, '/go/fetchas');
  const c = await cxg.raw('/go/raw');
  return [{id: 'r', confirmed: false, endpoint: 'GET /go', description: 'redirect check',
    evidence: {outcome: 'unevaluated', fetch: [a.status, a.blocked === true], fetch_as: [b.status, b.blocked === true], raw: [c && c.status, c && c.blocked === true]}}];
}
"#,
    )
    .unwrap();
    let (output, session) = native_scan(home.path(), &target, &kits, &auth, &[]);
    assert!(session.is_some(), "no engine session: {output:?}");
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the undeclared host was reached: {output:?}"
    );
    let report: Value =
        serde_json::from_str(&fs::read_to_string(home.path().join("out.json")).unwrap()).unwrap();
    let refused = report["egress"]["refused"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|r| r["host"] == "localhost" && r["port"] == elsewhere),
        "the refusal was not recorded: {report:#}"
    );
}

fn input_guard_kit(id: &str, attack_status: &str, assertions: bool) -> String {
    let evidence = if assertions {
        format!(
            "outcome: 'refuted', status: bad.status, assertions: [{{role: 'control', request: ok.request_id, status: 200}}, {{role: 'attack', request: bad.request_id, status: {attack_status}, body_contains: 'invalid_request'}}]"
        )
    } else {
        "outcome: 'refuted', status: bad.status".to_string()
    };
    format!(
        r#"// @attach_scheme: path
// @id: {id}
// @vuln_class: path_traversal
// @requires_identities: {{"entitled": "alice"}}
async function cxgProbe(cxg) {{
  const ok = await cxg.fetchAs(cxg.identities.entitled.index, '/api/artifact/ok');
  const bad = await cxg.fetchAs(cxg.identities.entitled.index, '/api/artifact/bad');
  return [{{id: '{id}', confirmed: false, endpoint: 'GET /api/artifact/bad', description: 'a hostile artifact name escapes its prefix',
    evidence: {{{evidence}}}}}];
}}
"#
    )
}

// @comment -- "Pins the kit-declared paired control: an input guard (clean name served, hostile name refused 400, same signed-in user) is refuted and proven only when the kit's assertions hold on the engine's own traffic; a kit asserting a status the engine did not see, or one stating no assertions, does not get a refutation."
#[test]
fn a_kit_declared_paired_control_refutes_an_input_guard_on_observed_traffic() {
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
    fs::write(
        kits.join("paired.js"),
        input_guard_kit("guard-paired", "400", true),
    )
    .unwrap();
    fs::write(
        kits.join("lying.js"),
        input_guard_kit("guard-lying", "403", true),
    )
    .unwrap();
    fs::write(
        kits.join("bare.js"),
        input_guard_kit("guard-bare", "400", false),
    )
    .unwrap();
    let report = two_identity_scan(home.path(), &target, &kits, &[]);
    let execution = |id: &str| {
        report["probe_executions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["template"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("no execution for {id}: {report:#}"))
    };
    assert_eq!(execution("guard-paired")["status"], "refuted", "{report:#}");
    let mitigation = report["mitigation_verifications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["template_id"] == "guard-paired")
        .cloned()
        .unwrap_or_else(|| panic!("no mitigation for guard-paired: {report:#}"));
    assert_eq!(mitigation["proof_status"], "proven", "{report:#}");
    assert_eq!(
        mitigation["evidence"]["_cxg_kit_assertions"]["verdict"],
        "refuted"
    );
    assert_ne!(execution("guard-lying")["status"], "refuted", "{report:#}");
    assert_ne!(execution("guard-bare")["status"], "refuted", "{report:#}");
}
