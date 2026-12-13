//! `cxg.app`: a desktop app built on Chromium (an Electron app is one) that cxg launches itself,
//! once per identity, on a copy of that identity's data directory, and asks over the app's own
//! debug protocol. Skips when Node or a Chromium browser is not installed.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const TOKENS: &[(&str, &str)] = &[("alice", "sess-a-5f2e91"), ("bob", "sess-b-0c47d8")];

/// The page the app shows. `notesApi.get` hands any signed-in user any note (the flaw),
/// `notesApi.getSafe` only the owner's, and `notesApi.public` needs no session at all.
const PAGE: &str = r#"<!doctype html><html><head><title>Notes</title></head><body>
<script>
const T = new URLSearchParams(location.search).get('token') || '';
const auth = { headers: { Authorization: 'Bearer ' + T } };
const read = (r) => r.ok ? r.text() : 'denied ' + r.status;
window.notesApi = {
  get: (id) => fetch('/notes/' + id, auth).then(read),
  getSafe: (id) => fetch('/safe-notes/' + id, auth).then(read),
  public: (id) => fetch('/public/' + id).then(read),
};
</script></body></html>"#;

/// The app's backend. Every note is alice's.
fn serve_notes() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut stream = stream;
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                if reader.read_line(&mut first).is_err() {
                    return;
                }
                let mut bearer = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            bearer = v.trim().trim_start_matches("Bearer ").to_string();
                        }
                    }
                }
                let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
                let user = TOKENS.iter().find(|(_, t)| *t == bearer).map(|(n, _)| *n);
                let note = "owner=alice diary=alice-diary-5512";
                let (status, ctype, body) = if path.starts_with("/app") {
                    // Slow on purpose: until the page arrives the window shows `about:blank`,
                    // whose empty document already reads `complete`. A launch that took that
                    // for the app's own page evaluates where `notesApi` does not exist.
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                    ("200 OK", "text/html", PAGE.to_string())
                } else if path == "/notes/alice-1" {
                    match user {
                        Some(_) => ("200 OK", "text/plain", note.to_string()),
                        None => ("401 Unauthorized", "text/plain", String::new()),
                    }
                } else if path == "/safe-notes/alice-1" {
                    match user {
                        Some("alice") => ("200 OK", "text/plain", note.to_string()),
                        _ => ("403 Forbidden", "text/plain", String::new()),
                    }
                } else if path == "/public/alice-1" {
                    ("200 OK", "text/plain", note.to_string())
                } else {
                    ("404 Not Found", "text/plain", String::new())
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    port
}

/// A Chromium browser to stand in for an Electron app's runtime.
fn chrome() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("CXG_TEST_CHROME") {
        return Some(PathBuf::from(p));
    }
    for name in ["google-chrome", "chromium", "chromium-browser"] {
        if let Ok(out) = Command::new("sh")
            .args(["-c", &format!("command -v {name}")])
            .output()
        {
            let found = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if out.status.success() && !found.is_empty() {
                return Some(PathBuf::from(found));
            }
        }
    }
    fs::read_dir("/opt/pw-browsers")
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("chromium-"))
        .map(|e| e.path().join("chrome-linux64/chrome"))
        .find(|p| p.is_file())
}

/// The desktop app: like an Electron app, it keeps its session in its data directory and
/// takes `--user-data-dir` and `--remote-debugging-port` from its command line.
fn desktop_app(dir: &Path, chrome: &Path, port: u16) -> PathBuf {
    let app = dir.join("notes-app.sh");
    fs::write(
        &app,
        format!(
            r#"#!/bin/sh
data=""
for a in "$@"; do
  case "$a" in --user-data-dir=*) data="${{a#--user-data-dir=}}" ;; esac
done
tok=""
[ -n "$data" ] && [ -f "$data/notes-session" ] && tok=$(cat "$data/notes-session")
exec "{chrome}" --headless=new --no-sandbox --disable-gpu --no-first-run "$@" "http://127.0.0.1:{port}/app?token=$tok"
"#,
            chrome = chrome.display()
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&app, fs::Permissions::from_mode(0o755)).unwrap();
    app
}

fn cxg(home: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"));
    c.current_dir(home)
        .env("CERT_X_GEN_HOME", home)
        .env("HOME", home)
        .env("CXG_NO_BANNER", "1")
        .env_remove("CXG_KIT_RUNTIME")
        .env("CXG_PYTHON", "/nonexistent/python");
    c
}

fn finding(report: &Value, id: &str) -> Value {
    for list in [
        "confirmed_findings",
        "ambiguous",
        "mitigation_verifications",
        "findings",
    ] {
        if let Some(f) = report[list]
            .as_array()
            .and_then(|a| a.iter().find(|f| f["id"] == id))
        {
            return f.clone();
        }
    }
    panic!("{id} is in no list: {report:#}")
}

/// Every app's stderr cxg kept under `root`, to say why a launch failed.
fn app_logs(root: &Path) -> String {
    let mut out = String::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() && !p.is_symlink() {
                stack.push(p);
            } else if p.to_string_lossy().ends_with(".stderr.log") {
                let text = fs::read_to_string(&p).unwrap_or_default();
                let tail: Vec<&str> = text
                    .lines()
                    .filter(|l| l.contains("FATAL") || l.contains("ERROR") || l.contains("failed"))
                    .rev()
                    .take(15)
                    .collect();
                out.push_str(&format!("== {}\n", p.display()));
                for line in tail.into_iter().rev() {
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
    }
    out
}

fn kit(id: &str, identities: &str, call: &str) -> String {
    format!(
        r#"// @attach_scheme: path
// @id: {id}
// @vuln_class: idor
// @requires_capability: app
// @requires_identities: {identities}
async function cxgProbe(cxg) {{
  const mine = await cxg.app.evaluateAs(cxg.identities.owner.index, "notesApi.{call}('alice-1')");
  const theirs = await cxg.app.evaluateAs(cxg.identities.attacker.index, "notesApi.{call}('alice-1')");
  return [{{id: '{id}', confirmed: true, endpoint: 'app notesApi.{call}',
    description: 'another user reads alice note', evidence: {{outcome: 'confirmed',
    mine: mine.value, theirs: theirs.value, theirs_identity: theirs.identity,
    errors: [mine.error || null, theirs.error || null],
    cross_identity_overlap: ['alice-diary-5512']}}}}];
}}
"#
    )
}

/// A value read out of the app counts for an identity only where cxg launched the app on that
/// identity's own data directory: two apps signed in as alice and bob that both hand back
/// alice's note prove a cross-identity leak; the owner-checked call that refuses bob does not;
/// two apps launched for profiles with no data directory carried no session, so the same note
/// read from both proves nothing. No session token reaches a record.
#[test]
fn a_desktop_app_is_driven_as_each_identity_through_its_own_data_directory() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let Some(chrome) = chrome() else {
        eprintln!("skipped: no Chromium browser to stand in for the app runtime");
        return;
    };
    let port = serve_notes();
    let home = TempDir::new().unwrap();
    let auth = home.path().join("auth");
    let kits = home.path().join("kits");
    fs::create_dir_all(&kits).unwrap();
    let app = desktop_app(home.path(), &chrome, port);
    let target = format!("cli://{}", app.display());

    // alice and bob each have the app signed in on their own data directory.
    for (name, token) in TOKENS {
        let data = home.path().join(format!("{name}-data"));
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("notes-session"), token).unwrap();
        fs::write(data.join("SingletonLock"), "stale").unwrap();
        let added = cxg(home.path())
            .args(["--disable-update-check", "auth", "--auth-dir"])
            .arg(&auth)
            .args([
                "add",
                "--profile",
                name,
                "--target",
                &target,
                "--user-data-dir",
            ])
            .arg(&data)
            .output()
            .unwrap();
        assert!(added.status.success(), "{added:?}");
    }
    // carol and dave hold a bearer header, which a desktop app never sees.
    for name in ["carol", "dave"] {
        fs::write(
            auth.join(format!("{name}.meta.json")),
            serde_json::json!({"name": name, "target": target, "kind": "storage_state",
                "extra_headers": {"Authorization": format!("Bearer {name}")}})
            .to_string(),
        )
        .unwrap();
    }

    let pair = r#"{"owner": "alice", "attacker": "bob"}"#;
    fs::write(kits.join("app-idor.js"), kit("app-idor", pair, "get")).unwrap();
    fs::write(kits.join("app-safe.js"), kit("app-safe", pair, "getSafe")).unwrap();
    fs::write(
        kits.join("app-sessionless.js"),
        kit(
            "app-sessionless",
            r#"{"owner": "carol", "attacker": "dave"}"#,
            "public",
        ),
    )
    .unwrap();
    fs::write(
        kits.join("app-edges.js"),
        r#"// @attach_scheme: path
// @id: app-edges
// @vuln_class: idor
// @requires_capability: app
// @requires_identities: {"owner": "alice"}
async function cxgProbe(cxg) {
  const wrong = [];
  for (const bad of [() => cxg.app.evaluateAs(-1, '1'), () => cxg.app.evaluate(''),
                     () => cxg.app.evaluate('1', {}, 3), () => cxg.app.evaluate('1', [])]) {
    try { await bad(); } catch (e) { wrong.push(e.name); }
  }
  let range = '';
  try { await cxg.app.evaluateAs(9, '1'); } catch (e) { range = e.name; }
  const sum = await cxg.app.evaluate('20 + 22');
  const thrown = await cxg.app.evaluate('(() => { throw new Error("boom") })()');
  const object = await cxg.app.evaluate('({a: [1, "two"]})');
  return [{id: 'app-edges', confirmed: false, endpoint: 'app', description: 'edges',
    evidence: {outcome: 'unevaluated', wrong, range, sum: sum.value, thrown_ok: thrown.ok,
      thrown_reached: thrown.reached, thrown_error: thrown.error, object: object.value}}];
}
"#,
    )
    .unwrap();

    let sess = home.path().join("sess");
    let output = cxg(home.path())
        .args(["--disable-update-check", "scan", "--scope", &target])
        .arg("--template-dir")
        .arg(&kits)
        .args(["--auth", "alice,bob,carol,dave", "--auth-dir"])
        .arg(&auth)
        .arg("--session-dir")
        .arg(&sess)
        .output()
        .unwrap();
    let session = fs::read_dir(&sess)
        .unwrap_or_else(|e| panic!("{e}: {output:?}"))
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("engine-"))
        .unwrap_or_else(|| panic!("no engine session: {output:?}"))
        .path();
    let raw = fs::read_to_string(session.join("report.json"))
        .unwrap_or_else(|e| panic!("{e}: {output:?}"));
    let report: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["runtime"], "native", "{output:?}");

    let leak = finding(&report, "app-idor");
    assert_eq!(
        leak["proof_status"],
        "proven",
        "{leak:#}\n{}",
        app_logs(&sess)
    );
    assert_eq!(
        leak["evidence"]["_cxg_overlap_observed"]["via"]["bob"],
        serde_json::json!(["app"]),
        "{leak:#}"
    );
    assert_eq!(leak["evidence"]["theirs_identity"], "bob", "{leak:#}");

    let held = finding(&report, "app-safe");
    assert_eq!(held["proof_status"], "unverified", "{held:#}");
    assert_eq!(held["evidence"]["theirs"], "denied 403", "{held:#}");
    assert!(held["evidence"]["mine"]
        .to_string()
        .contains("alice-diary-5512"));

    // Both apps showed alice's note, and neither was signed in as anyone.
    let sessionless = finding(&report, "app-sessionless");
    assert_eq!(
        sessionless["proof_status"], "unsupported",
        "{sessionless:#}"
    );
    assert!(sessionless["evidence"]["theirs"]
        .to_string()
        .contains("alice-diary-5512"));
    assert_eq!(
        sessionless["evidence"]["theirs_identity"], "(no credential)",
        "{sessionless:#}"
    );

    let edges = &finding(&report, "app-edges")["evidence"];
    assert_eq!(
        edges["wrong"],
        serde_json::json!([
            "CxgPrimitiveArgumentError",
            "CxgPrimitiveArgumentError",
            "CxgPrimitiveArgumentError",
            "CxgPrimitiveArgumentError"
        ]),
        "{edges:#}"
    );
    assert_eq!(edges["range"], "RangeError", "{edges:#}");
    assert_eq!(edges["sum"], 42, "{edges:#}");
    assert_eq!(edges["thrown_ok"], false, "{edges:#}");
    assert_eq!(edges["thrown_reached"], true, "{edges:#}");
    assert!(
        edges["thrown_error"].to_string().contains("boom"),
        "{edges:#}"
    );
    assert_eq!(edges["object"], serde_json::json!({"a": [1, "two"]}));

    let audit = fs::read_to_string(session.join("audit.jsonl")).unwrap();
    let launches = audit
        .lines()
        .filter(|l| l.contains("\"app_launch\""))
        .count();
    // Each kit launches the app once for each identity it drives: 2 + 2 + 2 + 1.
    assert_eq!(launches, 7, "one app per identity per kit: {audit}");
    for (_, token) in TOKENS {
        assert!(!raw.contains(token), "session token in the report");
        assert!(!audit.contains(token), "session token in the audit log");
    }
    // The identities' own data directories were copied, never used: Chrome wrote nothing
    // into them and the stale lock is where it was.
    for (name, _) in TOKENS {
        let data = home.path().join(format!("{name}-data"));
        let mut names: Vec<String> = fs::read_dir(&data)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["SingletonLock", "notes-session"], "{name}");
    }
    // Every app cxg launched is gone.
    let left = Command::new("sh")
        .args([
            "-c",
            &format!("pgrep -f 'app-dat[a]-.*127.0.0.1:{port}' || true"),
        ])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&left.stdout).trim().is_empty(),
        "apps still running: {}",
        String::from_utf8_lossy(&left.stdout)
    );
}
