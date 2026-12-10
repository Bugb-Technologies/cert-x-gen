//! The scope route: a scan's templates reach only the hosts declared for the
//! run, and the report says what went through and what was refused.
#![cfg(unix)]

use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"));
    cmd.current_dir(dir)
        .env("HOME", dir)
        .env("CERT_X_GEN_HOME", dir)
        .env("CXG_NO_BANNER", "1")
        .args(["--disable-update-check", "--no-color"]);
    cmd
}

/// A local server that answers every request on its own thread: `/redirect`
/// sends the client to an undeclared host, everything else says `hello`.
fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]);
            let reply = if head.starts_with("GET /redirect") {
                "HTTP/1.1 302 Found\r\nLocation: http://elsewhere.invalid/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_string()
            };
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    port
}

/// A Python template that fetches each URL with the standard library (which
/// follows redirects) and reports what it got, keyed by URL.
fn fetch_template(dir: &Path, urls: &[String]) {
    std::fs::create_dir_all(dir.join("pack")).unwrap();
    let urls = serde_json::to_string(urls).unwrap();
    std::fs::write(
        dir.join("pack/fetch.py"),
        format!(
            "# @id: fetch\n# @name: Fetch\n# @author: Test\n# @severity: info\n\
             # @description: Fetches URLs and reports what came back\n\
             import json, urllib.request, urllib.error\n\
             out = {{}}\n\
             for u in json.loads({urls:?}):\n\
             \x20   try:\n\
             \x20       out[u] = urllib.request.urlopen(u, timeout=10).read().decode()\n\
             \x20   except urllib.error.HTTPError as e:\n\
             \x20       out[u] = '%d %s' % (e.code, e.headers.get('X-Cxg-Scope'))\n\
             \x20   except Exception as e:\n\
             \x20       out[u] = 'error ' + type(e).__name__\n\
             print(json.dumps({{'findings': [], 'metadata': {{'status': 'refuted', 'detail': json.dumps(out, sort_keys=True)}}}}))\n"
        ),
    )
    .unwrap();
}

fn scan(dir: &Path, scope: &str, extra: &[&str]) -> Value {
    let _ = std::fs::remove_file(dir.join("result.json"));
    let out = cli(dir)
        .args(["scan", "--scope", scope, "--template-dir", "pack"])
        .args([
            "--output",
            "result",
            "--output-format",
            "json",
            "--retry",
            "0",
        ])
        .args(extra)
        .output()
        .unwrap();
    let raw = std::fs::read_to_string(dir.join("result.json"))
        .unwrap_or_else(|e| panic!("no report: {e}\n{}", String::from_utf8_lossy(&out.stderr)));
    serde_json::from_str(&raw).unwrap()
}

fn fetched(doc: &Value) -> Value {
    let detail = doc["executions"][0]["detail"].as_str().unwrap_or_else(|| {
        panic!("no detail: {doc:#}");
    });
    serde_json::from_str(detail).unwrap_or_else(|e| panic!("{e}: {detail}"))
}

#[test]
fn a_declared_target_is_reached_and_an_undeclared_host_is_refused_and_logged() {
    let dir = tempfile::tempdir().unwrap();
    let port = serve();
    let declared = format!("http://127.0.0.1:{port}/");
    let undeclared = "http://undeclared.invalid/".to_string();
    fetch_template(dir.path(), &[declared.clone(), undeclared.clone()]);

    let doc = scan(dir.path(), &format!("http://127.0.0.1:{port}"), &[]);
    let got = fetched(&doc);
    assert_eq!(got[&declared], "hello", "{doc:#}");
    assert_eq!(got[&undeclared], "403 refused", "{doc:#}");

    let egress = &doc["egress"];
    assert!(egress["route"]
        .as_str()
        .unwrap()
        .starts_with("http://127.0.0.1:"));
    assert_eq!(egress["declared"][0]["host"], "127.0.0.1");
    assert!(
        egress["touched"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["host"] == "127.0.0.1" && t["port"] == port),
        "{egress:#}"
    );
    let refused = &egress["refused"][0];
    assert_eq!(refused["host"], "undeclared.invalid");
    assert_eq!(refused["reason"], "undeclared-host");
}

#[test]
fn a_redirect_to_an_undeclared_host_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let port = serve();
    let url = format!("http://127.0.0.1:{port}/redirect");
    fetch_template(dir.path(), std::slice::from_ref(&url));

    let doc = scan(dir.path(), &format!("http://127.0.0.1:{port}"), &[]);
    assert_eq!(fetched(&doc)[&url], "403 refused", "{doc:#}");
    assert_eq!(doc["egress"]["refused"][0]["host"], "elsewhere.invalid");
}

#[test]
fn egress_allow_declares_another_host_for_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let port = serve();
    // `localhost` is a different name from the declared 127.0.0.1.
    let other = format!("http://localhost:{port}/");
    fetch_template(dir.path(), std::slice::from_ref(&other));
    let scope = format!("http://127.0.0.1:{port}");

    let doc = scan(dir.path(), &scope, &[]);
    assert_eq!(fetched(&doc)[&other], "403 refused", "{doc:#}");

    let doc = scan(dir.path(), &scope, &["--egress-allow", "localhost"]);
    assert_eq!(fetched(&doc)[&other], "hello", "{doc:#}");

    // A URL names its host.
    let doc = scan(
        dir.path(),
        &scope,
        &["--egress-allow", "http://localhost/login"],
    );
    assert_eq!(fetched(&doc)[&other], "hello", "{doc:#}");
}

#[test]
fn a_run_with_only_local_binary_targets_has_no_route() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("pack")).unwrap();
    std::fs::write(
        dir.path().join("pack/env.py"),
        "# @id: env\n# @name: Env\n# @author: Test\n# @severity: info\n\
         # @description: Reports whether it got a proxy\n\
         import json, os\n\
         print(json.dumps({'findings': [], 'metadata': {'status': 'refuted', 'detail': os.environ.get('CERT_X_GEN_PROXY', 'none')}}))\n",
    )
    .unwrap();
    let doc = scan(dir.path(), "cli:///bin/true", &[]);
    assert!(doc.get("egress").is_none(), "{doc:#}");
    assert_eq!(doc["executions"][0]["detail"], "none", "{doc:#}");
}

#[test]
fn a_yaml_check_whose_redirect_is_refused_could_not_test_rather_than_refuted() {
    // The route's 403 is not the target's answer, so no matcher may read it.
    let dir = tempfile::tempdir().unwrap();
    let port = serve();
    std::fs::create_dir_all(dir.path().join("pack")).unwrap();
    std::fs::write(
        dir.path().join("pack/check.yaml"),
        "id: check\nname: Check\nauthor: {name: Test}\nseverity: info\ndescription: Follows a redirect\n\
         language: yaml\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/redirect']\n    \
         matchers:\n      - type: status\n        status: [200]\n",
    )
    .unwrap();
    let doc = scan(
        dir.path(),
        &format!("http://127.0.0.1:{port}"),
        &["--follow-redirects"],
    );
    assert_eq!(doc["executions"][0]["status"], "errored", "{doc:#}");
    assert_eq!(
        doc["egress"]["refused"][0]["host"], "elsewhere.invalid",
        "{doc:#}"
    );
}
