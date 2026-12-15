//! `bravos-cxg auth` and the identities a scan hands to templates, through the real CLI.
#![cfg(unix)]

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"));
    cmd.current_dir(dir)
        .env("HOME", dir)
        .env("CERT_X_GEN_HOME", dir)
        .env("CXG_NO_BANNER", "1")
        .args(["--disable-update-check", "--no-color"]);
    cmd
}

fn run(dir: &Path, args: &[&str]) -> Output {
    cli(dir).args(args).output().unwrap()
}

fn add_alice(dir: &Path, target: &str) {
    let out = run(
        dir,
        &[
            "auth",
            "add",
            "--profile",
            "alice",
            "--target",
            target,
            "--header",
            "X-Api-Key: secret-alice-key",
        ],
    );
    assert!(out.status.success(), "{out:?}");
}

/// A Python template that reports the identities it was handed as its detail.
fn echo_template(dir: &Path, requires: Option<&str>) {
    std::fs::create_dir_all(dir.join("pack")).unwrap();
    let header = requires
        .map(|r| format!("# @requires_identities: {r}\n"))
        .unwrap_or_default();
    std::fs::write(
        dir.join("pack/echo.py"),
        format!(
            "# @id: echo\n# @name: Identity echo\n# @author: Test\n# @severity: info\n\
             # @description: Reports the identities it received\n{header}\
             import json, os\n\
             ids = json.loads(os.environ.get('CERT_X_GEN_IDENTITIES', 'null'))\n\
             print(json.dumps({{'findings': [], 'metadata': {{'status': 'refuted', 'detail': json.dumps(ids, sort_keys=True)}}}}))\n"
        ),
    )
    .unwrap();
}

fn scan(dir: &Path, extra: &[&str]) -> Value {
    let _ = std::fs::remove_file(dir.join("result.json"));
    let out = cli(dir)
        .args([
            "scan",
            "--scope",
            "http://127.0.0.1:1",
            "--template-dir",
            "pack",
        ])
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
    let doc: Value = serde_json::from_str(&raw).unwrap();
    doc["executions"][0].clone()
}

#[test]
fn list_names_profiles_and_never_prints_a_secret() {
    let dir = tempfile::tempdir().unwrap();
    add_alice(dir.path(), "http://127.0.0.1:8080");
    let out = run(dir.path(), &["auth", "list", "--json"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("secret-alice-key"), "{text}");
    let doc: Value = serde_json::from_str(&text).unwrap();
    let row = &doc["profiles"][0];
    assert_eq!(row["profile"], "alice");
    assert_eq!(row["header_names"][0], "X-Api-Key");
    assert!(row["fingerprint"].as_str().unwrap().starts_with("sha256:"));
    assert!(dir.path().join(".cert-x-gen/auth/alice.meta.json").exists());
}

#[test]
fn a_declared_role_gets_its_profile_and_anonymous_gets_nothing() {
    let dir = tempfile::tempdir().unwrap();
    add_alice(dir.path(), "http://127.0.0.1:1");
    echo_template(
        dir.path(),
        Some(r#"{"attacker": "alice", "guest": "anonymous"}"#),
    );
    let row = scan(dir.path(), &["--auth", "alice"]);
    assert_eq!(row["status"], "refuted", "{row:#}");
    let detail = row["detail"].as_str().unwrap();
    let ids: Value = serde_json::from_str(detail.split("; identities:").next().unwrap()).unwrap();
    assert_eq!(ids["attacker"]["headers"]["X-Api-Key"], "secret-alice-key");
    assert_eq!(ids["attacker"]["profile"], "alice");
    assert_eq!(ids["guest"]["anonymous"], true);
    assert_eq!(ids["guest"]["headers"], serde_json::json!({}));
    // The record names the profile and its fingerprint for each role.
    assert!(
        detail.contains("identities: attacker=alice(sha256:"),
        "{detail}"
    );
}

#[test]
fn a_profile_the_operator_did_not_supply_is_could_not_test() {
    let dir = tempfile::tempdir().unwrap();
    add_alice(dir.path(), "http://127.0.0.1:1");
    echo_template(dir.path(), Some(r#"{"attacker": "alice"}"#));
    // alice is saved, but this run was not given it.
    let row = scan(dir.path(), &[]);
    assert_eq!(row["status"], "skipped", "{row:#}");
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .contains("identity-unavailable(attacker=alice: not supplied with --auth)"));
}

#[test]
fn a_missing_profile_is_could_not_test_not_an_unauthenticated_run() {
    let dir = tempfile::tempdir().unwrap();
    echo_template(dir.path(), Some(r#"{"attacker": "nobody"}"#));
    let row = scan(dir.path(), &["--auth", "nobody"]);
    assert_eq!(row["status"], "skipped", "{row:#}");
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .starts_with("identity-unavailable(attacker=nobody:"));
}

#[test]
fn without_auth_a_template_gets_no_identities() {
    let dir = tempfile::tempdir().unwrap();
    echo_template(dir.path(), None);
    let row = scan(dir.path(), &[]);
    assert_eq!(row["status"], "refuted");
    assert_eq!(row["detail"], "null");
}

/// One-request HTTP server: 200 when the request carries the key, else 401.
fn key_server(key: &'static str) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut ok = false;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
            if line.to_ascii_lowercase().starts_with("x-api-key:") && line.contains(key) {
                ok = true;
            }
        }
        let status = if ok { "200 OK" } else { "401 Unauthorized" };
        let mut stream = stream;
        write!(
            stream,
            "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        )
        .unwrap();
    });
    (url, handle)
}

#[test]
fn verify_reports_alive_and_refused() {
    let dir = tempfile::tempdir().unwrap();

    let (url, server) = key_server("secret-alice-key");
    add_alice(dir.path(), &url);
    let out = run(dir.path(), &["auth", "verify", "--profile", "alice"]);
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");

    let (url, server) = key_server("a-different-key");
    let out = run(
        dir.path(),
        &["auth", "verify", "--profile", "alice", "--target", &url],
    );
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");

    let out = run(dir.path(), &["auth", "verify", "--profile", "nobody"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

fn yaml_check(dir: &Path) {
    std::fs::create_dir_all(dir.join("pack")).unwrap();
    std::fs::write(
        dir.join("pack/check.yaml"),
        "id: check\nname: Check\nauthor: {name: Test}\nseverity: info\ndescription: Needs a key\n\
         language: yaml\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/check']\n    matchers:\n      - type: word\n        words: [exposed]\n",
    )
    .unwrap();
}

fn scan_at(dir: &Path, target: &str, extra: &[&str]) -> Value {
    let _ = std::fs::remove_file(dir.join("result.json"));
    let out = cli(dir)
        .args(["scan", "--scope", target, "--template-dir", "pack"])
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
    serde_json::from_str::<Value>(&raw).unwrap()["executions"][0].clone()
}

/// YAML runs inside cxg, so it sends the identity's headers itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_yaml_template_sends_the_one_identity_it_was_given() {
    let mut server = mockito::Server::new_async().await;
    let authed = server
        .mock("GET", "/check")
        .match_header("x-api-key", "secret-alice-key")
        .with_body("exposed")
        .expect(1)
        .create_async()
        .await;
    let dir = tempfile::tempdir().unwrap();
    add_alice(dir.path(), &server.url());
    yaml_check(dir.path());
    let row = scan_at(dir.path(), &server.url(), &["--auth", "alice"]);
    authed.assert_async().await;
    assert_eq!(row["status"], "confirmed", "{row:#}");

    // Two identities cannot be expressed by one YAML request.
    let out = run(
        dir.path(),
        &[
            "auth",
            "add",
            "--profile",
            "bob",
            "--target",
            &server.url(),
            "--header",
            "X-Api-Key: bob",
        ],
    );
    assert!(out.status.success());
    let row = scan_at(dir.path(), &server.url(), &["--auth", "alice,bob"]);
    assert_eq!(row["status"], "skipped", "{row:#}");
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .starts_with("identities-unsupported("));
}

// @comment -- "Pins auth add's tier, label and liveness flags: they land in the profile's metadata in the shape both engines read, and auth list still prints no secret."
#[test]
fn auth_add_records_tier_label_and_liveness() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(
        dir.path(),
        &[
            "auth",
            "add",
            "--profile",
            "owner",
            "--target",
            "http://127.0.0.1:3000",
            "--header",
            "X-Api-Key: secret-owner-key",
            "--tier",
            "50",
            "--label",
            "owner",
            "--liveness-path",
            "/api/me",
            "--liveness-status",
            "200",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let meta_path = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .flat_map(|e| walk(&e.path()))
        .find(|p| p.ends_with("owner.meta.json"))
        .expect("no owner.meta.json written");
    let meta: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(meta_path).unwrap()).unwrap();
    assert_eq!(meta["tier"], 50);
    assert_eq!(meta["label"], "owner");
    assert_eq!(meta["liveness_check"]["path"], "/api/me");
    assert_eq!(meta["liveness_expected_status"], serde_json::json!([200]));
    let listed = run(dir.path(), &["auth", "list", "--json"]);
    assert!(!String::from_utf8_lossy(&listed.stdout).contains("secret-owner-key"));
}

fn walk(path: &Path) -> Vec<std::path::PathBuf> {
    if path.is_dir() {
        std::fs::read_dir(path)
            .unwrap()
            .flatten()
            .flat_map(|e| walk(&e.path()))
            .collect()
    } else {
        vec![path.to_path_buf()]
    }
}
