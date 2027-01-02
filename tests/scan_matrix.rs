//! `bravos-cxg scan`, one row per flag, each run against a flawed and a fixed local target.
//!
//! Each flag's scan runs one kit (an owner-only order, read as another user) and one
//! detection template (a debug page). `docs/scan-matrix.md` is the table a person reads, and
//! one test here holds it to `scan --help`.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use serde_json::Value;

const KIT: &str = r#"// @id: orders-idor
// @vuln_class: idor
// @severity: high
// @tags: demo
// @attach_scheme: path
// @requires_identities: {"owner": "alice", "attacker": "bob"}
async function cxgProbe(cxg) {
  const own = await cxg.fetchAs(cxg.identities.owner.index, '/orders/1');
  const other = await cxg.fetchAs(cxg.identities.attacker.index, '/orders/1');
  const leaked = other.status === 200;
  return [{id: 'orders-idor', vuln_class: 'idor', severity: 'high', endpoint: 'GET /orders/1',
    confirmed: leaked, description: leaked ? 'another user can read the order' : 'refused',
    evidence: {outcome: leaked ? 'confirmed' : 'refuted', status: other.status,
      benign_status: own.status, cross_identity_overlap: leaked ? ['alice'] : []}}];
}
"#;

// A code-language template: cxg skips a YAML one when `--auth` names two profiles.
const DETECTION: &str = r#"# @id: debug-page
# @name: Debug page is public
# @severity: high
# @tags: demo
import json, os, urllib.request
base = 'http://%s:%s' % (os.environ['CERT_X_GEN_TARGET_HOST'], os.environ['CERT_X_GEN_TARGET_PORT'])
try:
    body = urllib.request.urlopen(base + '/debug').read().decode()
except urllib.error.HTTPError:
    body = ''
found = [{'title': 'Debug page is public', 'severity': 'high', 'description': 'No sign-in.'}]
print(json.dumps(found if 'CXG-MARKER' in body else []))
"#;

/// `/orders/1` is alice's. The flawed server hands it to anyone signed in and shows `/debug`.
fn serve(flawed: bool) -> u16 {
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
                let mut user = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("authorization") {
                            user = value.trim().trim_start_matches("Bearer ").to_string();
                        }
                    }
                }
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                let path = path.split('?').next().unwrap_or("/");
                let (status, body) = match path {
                    "/me" | "/api/me" if !user.is_empty() => {
                        (200, format!(r#"{{"user":"{user}"}}"#))
                    }
                    "/orders/1" if user == "alice" || (flawed && !user.is_empty()) => {
                        (200, r#"{"id":"1","owner":"alice","total":12}"#.to_string())
                    }
                    "/orders/1" if !user.is_empty() => {
                        (403, r#"{"error":"not yours"}"#.to_string())
                    }
                    "/debug" if flawed => (200, "CXG-MARKER-DEBUG".to_string()),
                    "/me" | "/api/me" | "/orders/1" => (401, r#"{"error":"sign in"}"#.to_string()),
                    _ => (404, "{}".to_string()),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    port
}

/// What one scan must leave behind: the exit code, the kit's verdict record (verdict and
/// cause), and whether the detection template reported its finding.
#[derive(Debug, Clone, PartialEq)]
struct Seen {
    exit: i32,
    kit: Option<(String, String)>,
    detection: bool,
}

fn seen(exit: i32, kit: Option<(&str, &str)>, detection: bool) -> Seen {
    Seen {
        exit,
        kit: kit.map(|(v, c)| (v.to_string(), c.to_string())),
        detection,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Engine {
    /// The native kit runtime, cxg's default.
    Native,
    /// The flag makes cxg hand the kit to the Python engine, which needs Playwright.
    Python,
}

#[derive(Clone, Copy)]
enum Expect {
    /// The flag changes nothing about the answer.
    Same,
    /// The same, but `--fail-on` moves the exit code.
    Exits(i32, i32),
    /// The kit is filtered out: no record is due. The detection template still runs.
    NoKit,
    /// `--passive` leaves the kit out and says so (`inconclusive`, `not_run`).
    LeftOut,
    /// The detection template is filtered out. The kit still runs.
    NoDetection,
    /// Both are filtered out.
    Nothing,
    /// The kit is refused before it runs (`inconclusive`, `not_run`); exit 4.
    Refused,
    /// The target cannot be reached through the flag; exit 5, never a refutation.
    Unreached,
    /// The command line is refused before anything runs; nothing is written.
    Usage,
}

impl Expect {
    fn on(self, flawed: bool) -> Seen {
        let kit = if flawed {
            Some(("confirmed", ""))
        } else {
            Some(("refuted", ""))
        };
        let exit = if flawed { 2 } else { 0 };
        match self {
            Expect::Same => seen(exit, kit, flawed),
            Expect::Exits(a, b) => seen(if flawed { a } else { b }, kit, flawed),
            Expect::NoKit => seen(0, None, flawed),
            Expect::LeftOut => seen(0, Some(("inconclusive", "not_run")), flawed),
            Expect::NoDetection => seen(exit, kit, false),
            Expect::Nothing => seen(0, None, false),
            Expect::Refused => seen(4, Some(("inconclusive", "not_run")), flawed),
            Expect::Unreached => seen(5, Some(("inconclusive", "errored")), false),
            Expect::Usage => seen(4, None, false),
        }
    }
}

use Engine::{Native, Python};
use Expect::{Exits, LeftOut, NoDetection, NoKit, Nothing, Refused, Same, Unreached, Usage};

/// `{dir}` is the scan's own directory, `{port}` the target's port.
const FLAGS: &[(&[&str], Engine, Expect)] = &[
    (&[], Native, Same),
    // Targets
    (&["--scope", "@{dir}/targets.txt"], Native, Same),
    // Ports widen what detection templates try; a kit keeps to the scope as written
    (&["--ports", "1"], Native, Same),
    (&["--top-ports", "1"], Native, Same),
    (&["--override-ports", "1"], Native, Same),
    // Templates
    (&["--templates", "orders-idor"], Native, NoDetection),
    (&["--templates", "debug-page"], Native, NoKit),
    (&["--template-language", "javascript"], Native, NoDetection),
    (&["--template-language", "java-script"], Native, NoDetection),
    (&["--template-language", "python"], Native, NoKit),
    (&["--severity", "high"], Native, Same),
    (&["--severity", "critical"], Native, Nothing),
    (&["--tags", "demo"], Native, Same),
    (&["--tags", "absent"], Native, Nothing),
    (&["--exclude-templates", "orders"], Native, NoKit),
    (&["--exclude-templates", "orders-*"], Native, NoKit),
    (&["--exclude-templates", "debug-pag?"], Native, NoDetection),
    (&["--exclude-templates", "absent-*,"], Native, Same),
    (&["--batch-group", "no-such-group"], Native, Nothing),
    (&["--context", "{}"], Native, Same),
    // Probe inputs
    (&["--no-author"], Native, Same),
    (
        &["--commit", "4b342e6a1c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f"],
        Native,
        Same,
    ),
    (&["--codebase", "{dir}"], Native, Same),
    (&["--scope-file", "{dir}/scope.yaml"], Native, Same),
    (&["--scope-file", "{dir}/absent.yaml"], Native, Refused),
    (&["--scope-file", "{dir}/typo.yaml"], Native, Refused),
    (&["--session-dir", "{dir}/again"], Native, Same),
    // Command-line program targets; a web target ignores them
    (&["--arg", "x"], Native, Same),
    (&["--stdin-file", "{dir}/stdin.txt"], Native, Same),
    (&["--input", "{dir}/corpus"], Native, Same),
    (&["--target-env", "A=b"], Native, Same),
    (&["--require-instrumentation"], Native, Same),
    // Performance
    (&["--parallel-targets", "2"], Native, Same),
    (&["--parallel-templates", "2"], Native, Same),
    (&["--timeout", "30s"], Native, Same),
    (&["--retry", "1"], Native, Same),
    (&["--rate-limit", "100"], Native, Same),
    (&["--aggressive"], Native, Same),
    (&["--stealth"], Native, Same),
    (&["--safe"], Native, Same),
    (&["--passive"], Native, LeftOut),
    // Output
    (
        &["--output-format", "json,csv,sarif,html,markdown"],
        Native,
        Same,
    ),
    (&["--output-format", "json,yaml"], Native, Usage),
    (&["--no-such-flag"], Native, Usage),
    (&["--quiet"], Native, Same),
    (&["--verbose"], Native, Same),
    (&["--no-color"], Native, Same),
    (&["--config", "{dir}/config.yaml"], Native, Same),
    (&["--fail-on", "confirmed"], Native, Exits(2, 0)),
    (&["--fail-on", "refuted"], Native, Exits(2, 2)),
    (&["--fail-on", "errored"], Native, Exits(2, 0)),
    // Network options of detection templates; a kit signs in through --auth instead
    (&["--proxy", "http://127.0.0.1:1"], Native, Unreached),
    (&["--user-agent", "demo"], Native, Same),
    (&["--header", "X-Demo: 1"], Native, Same),
    (&["--cookie", "a=b"], Native, Same),
    (&["--follow-redirects"], Native, Same),
    (&["--max-redirects", "2"], Native, Same),
    (&["--egress-allow", "localhost"], Native, Same),
    // Accepted and not implemented; help says so
    (&["--protocol", "https"], Native, Same),
    (&["--protocols", "http,https"], Native, Same),
    (&["--threads", "2"], Native, Same),
    (&["--stream"], Native, Same),
    (&["--resume", "{dir}/none"], Native, Same),
    (&["--distributed"], Native, Same),
    (&["--coordinator", "127.0.0.1:1"], Native, Same),
    (&["--worker-id", "w"], Native, Same),
    (&["--profile", "p"], Native, Same),
    (&["--template-lang", "js"], Native, Same),
    // Kit capabilities
    (&["--allow-raw-socket"], Native, Same),
    (&["--allow-grpc"], Native, Same),
    (&["--allow-grpc", "--no-grpc-reflection"], Native, Same),
    (&["--grpc-descriptor-set", "{dir}/absent.pb"], Native, Same),
    (&["--destructive-ok"], Native, Same),
    (&["--attestation", "owned local target"], Native, Same),
    (&["--no-code-graph"], Native, Same),
    (&["--oast-listener"], Native, Same),
    (&["--oast", "127.0.0.1"], Native, Same),
    (&["--oast-listener", "--oast-listener-dns"], Native, Same),
    (
        &[
            "--oast-listener",
            "--oast-redirect-location",
            "http://127.0.0.1:{port}/debug",
        ],
        Native,
        Same,
    ),
    (
        &[
            "--oast-listener",
            "--oast-redirect-location",
            "http://127.0.0.1:{port}/debug",
            "--oast-redirect-status",
            "307",
        ],
        Native,
        Same,
    ),
    (
        &[
            "--oast-listener",
            "--oast-listener-dns",
            "--oast-dns-rebind-ip",
            "127.0.0.1",
        ],
        Native,
        Same,
    ),
    (&["--oast-interactsh", "http://127.0.0.1:1"], Native, Same),
    (&["--template-timeout", "30"], Native, Same),
    (&["--ci"], Native, Same),
    // Options only the Python engine reads
    (&["--auth-inputs", "{dir}/inputs.json"], Python, Same),
    (&["--auth-profile", "alice"], Python, Same),
    (&["--auth-numbers", "2"], Python, Same),
    (&["--creds-file", "{dir}/creds"], Python, Same),
    (&["--creds-file", "{dir}/absent"], Python, Refused),
    (&["--interactive-auth", "1"], Python, Refused),
    (&["--mitigation-mode", "any"], Python, Same),
    (&["--mitigation-mode", "most"], Native, Usage),
    (&["--me-path", "/me"], Python, Same),
    (&["--skip-health-check"], Python, Same),
    (&["--insecure-tls"], Python, Same),
    (
        &[
            "--client-cert",
            "{dir}/client.pem",
            "--client-key",
            "{dir}/client.key",
        ],
        Python,
        Same,
    ),
    (&["--attacker-origin"], Python, Same),
    (&["--enable-chaining"], Python, Same),
    (&["--discover-routes"], Python, Same),
    (&["--capture-http"], Python, Same),
    (&["--stall-timeout", "60"], Python, Same),
    (&["--no-restart"], Python, Same),
    (&["--target-type", "web"], Python, Same),
    // Without --app-cmd or --app-binary the command line itself is refused
    (&["--target-type", "electron"], Native, Usage),
    (&["--app-cmd", "true"], Python, Same),
    (&["--app-binary", "{dir}/absent"], Python, Same),
    (&["--host-scan-path", "{dir}"], Python, Refused),
];

/// Flags no row above runs, and where they are covered instead (or why they are not).
const ELSEWHERE: &[&str] = &[
    "--help",
    "--auth",                  // every row signs in with it
    "--auth-dir",              // every row
    "--output",                // every row
    "--template-dir",          // every row
    "--headed",                // opens a window: needs a display
    "--instrumented-manifest", // tests/build_instrument.rs
];

/// The Python interpreter and browser store the Python-engine rows need, if this machine has
/// them.
fn python_engine() -> Option<(String, Option<PathBuf>)> {
    let python = std::env::var("CXG_PYTHON").unwrap_or_else(|_| "python3".to_string());
    let probe = "import yaml\nfrom playwright.sync_api import sync_playwright\n\
                 with sync_playwright() as p:\n    p.chromium.launch().close()\n\
                 \x20   print(p.chromium.executable_path)\n";
    let out = Command::new(&python).args(["-c", probe]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let executable = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let store = executable
        .ancestors()
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("chromium"))
        })
        .and_then(Path::parent)
        .map(Path::to_path_buf);
    Some((python, store))
}

/// A scan's own directory: the two templates, two signed-in profiles and the input files.
fn workspace(target: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    for sub in ["pack", "auth", "corpus"] {
        std::fs::create_dir(at(sub)).unwrap();
    }
    std::fs::set_permissions(at("auth"), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(at("pack/orders-idor.js"), KIT).unwrap();
    std::fs::write(at("pack/debug-page.py"), DETECTION).unwrap();
    for name in ["alice", "bob"] {
        std::fs::write(
            at(&format!("auth/{name}.meta.json")),
            serde_json::json!({"name": name, "target": target, "kind": "storage_state",
                "extra_headers": {"Authorization": format!("Bearer {name}")},
                "liveness_check": {"path": "/me"}})
            .to_string(),
        )
        .unwrap();
    }
    std::fs::write(at("targets.txt"), format!("{target}\n")).unwrap();
    std::fs::write(at("scope.yaml"), "url_allowlist:\n  - http://127.0.0.1\n").unwrap();
    std::fs::write(at("typo.yaml"), "url_allow_list:\n  - http://127.0.0.1\n").unwrap();
    std::fs::write(at("inputs.json"), "{}").unwrap();
    std::fs::write(at("creds"), "# no profile to refresh\n").unwrap();
    std::fs::write(at("stdin.txt"), "x").unwrap();
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("cert-x-gen.example.yaml"),
        at("config.yaml"),
    )
    .unwrap();
    dir
}

fn command(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"));
    c.current_dir(dir)
        .env("CERT_X_GEN_HOME", dir)
        .env("HOME", dir)
        .env("CXG_NO_BANNER", "1")
        .env_remove("CXG_CI")
        .env_remove("CXG_SOURCE")
        .env_remove("CXG_KIT_RUNTIME")
        .stdin(Stdio::null())
        .args(["--disable-update-check", "scan"]);
    c
}

/// Run one scan and read back what it left.
fn scan(dir: &Path, target: &str, args: &[String], envs: &[(&str, String)]) -> (Seen, String) {
    let mut c = command(dir);
    if !args.iter().any(|a| a == "--scope") {
        c.args(["--scope", target]);
    }
    c.args(args)
        .arg("--template-dir")
        .arg(dir.join("pack"))
        .args(["--auth", "alice,bob", "--auth-dir"])
        .arg(dir.join("auth"))
        .arg("--output")
        .arg(dir.join("out"));
    if !args.iter().any(|a| a == "--session-dir") {
        c.arg("--session-dir").arg(dir.join("sessions"));
    }
    for (k, v) in envs {
        c.env(k, v);
    }
    let out = c.output().expect("run bravos-cxg");
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    let report: Value = std::fs::read_to_string(dir.join("out.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null);
    let list = |key: &str| report[key].as_array().cloned().unwrap_or_default();
    let kit = list("verdicts")
        .iter()
        .find(|v| v["template_id"] == "orders-idor")
        .map(|v| {
            (
                v["verdict"].as_str().unwrap_or_default().to_string(),
                v["cause"].as_str().unwrap_or_default().to_string(),
            )
        });
    let detection = list("findings")
        .iter()
        .any(|f| f["template_id"] == "debug-page");
    let exit = out.status.code().unwrap_or(-1);
    let detail = format!("{said}\n{:#}", report["errors"]);
    (
        Seen {
            exit,
            kit,
            detection,
        },
        detail,
    )
}

#[test]
fn every_flag_gives_the_right_answer_on_a_flawed_and_a_fixed_target() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let python = python_engine();
    if python.is_none() {
        // The CI job that installs the engine's requirements must not skip its rows.
        assert!(
            std::env::var_os("CXG_TEST_REQUIRE_PYTHON_ENGINE").is_none(),
            "the Python engine is required here and is not usable"
        );
        eprintln!(
            "skipped the Python-engine rows: Python with PyYAML, Playwright and Chromium is not \
             installed"
        );
    }
    let targets = [(true, serve(true)), (false, serve(false))];
    let rows: Vec<_> = FLAGS
        .iter()
        .filter(|(_, engine, _)| *engine == Native || python.is_some())
        .flat_map(|row| targets.iter().map(move |t| (row, *t)))
        .collect();
    let next = AtomicUsize::new(0);
    let wrong = Mutex::new(Vec::new());
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().min(6));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while let Some(((flags, engine, expect), (flawed, port))) =
                    rows.get(next.fetch_add(1, Ordering::SeqCst))
                {
                    let target = format!("http://127.0.0.1:{port}");
                    let dir = workspace(&target);
                    // A client certificate is read only on a TLS connection, so the
                    // files need not hold one.
                    let args: Vec<String> = flags
                        .iter()
                        .map(|a| {
                            a.replace("{dir}", &dir.path().display().to_string())
                                .replace("{port}", &port.to_string())
                        })
                        .collect();
                    std::fs::write(dir.path().join("client.pem"), "").unwrap();
                    std::fs::write(dir.path().join("client.key"), "").unwrap();
                    let mut envs = Vec::new();
                    if *engine == Python {
                        let (interpreter, store) = python.as_ref().unwrap();
                        envs.push(("CXG_PYTHON", interpreter.clone()));
                        if let Some(store) = store {
                            envs.push(("PLAYWRIGHT_BROWSERS_PATH", store.display().to_string()));
                        }
                    } else {
                        // A native row must not fall back to Python unnoticed.
                        envs.push(("CXG_PYTHON", "/nonexistent/python".to_string()));
                    }
                    let (got, detail) = scan(dir.path(), &target, &args, &envs);
                    let want = expect.on(*flawed);
                    if got != want {
                        let twin = if *flawed { "flawed" } else { "fixed" };
                        wrong.lock().unwrap().push(format!(
                            "{flags:?} on the {twin} target: want {want:?}, got {got:?}\n{detail}"
                        ));
                    }
                }
            });
        }
    });
    let wrong = wrong.into_inner().unwrap();
    assert!(
        wrong.is_empty(),
        "{} rows are wrong:\n{}",
        wrong.len(),
        wrong.join("\n---\n")
    );
}

#[test]
fn ci_mode_refuses_an_auth_store_other_users_can_read() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let target = format!("http://127.0.0.1:{}", serve(true));
    for (args, env) in [(Some("--ci"), None), (None, Some("1"))] {
        let dir = workspace(&target);
        std::fs::set_permissions(
            dir.path().join("auth"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let envs: Vec<(&str, String)> = env.iter().map(|v| ("CXG_CI", v.to_string())).collect();
        let (got, detail) = scan(dir.path(), &target, &args, &envs);
        assert_eq!(got, Refused.on(true), "{detail}");
        assert!(detail.contains("world-accessible"), "{detail}");
    }
    // Without CI mode the same store is used.
    let dir = workspace(&target);
    std::fs::set_permissions(
        dir.path().join("auth"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let (got, detail) = scan(dir.path(), &target, &[], &[]);
    assert_eq!(got, Same.on(true), "{detail}");
}

#[test]
fn the_published_table_has_every_flag_scan_help_lists() {
    let dir = tempfile::tempdir().unwrap();
    let help = command(dir.path()).arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&help.stdout);
    let option = regex::Regex::new(r"(?m)^\s+(?:-[a-zA-Z], )?(--[a-z][a-z0-9-]*)").unwrap();
    let table =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/scan-matrix.md"))
            .expect("docs/scan-matrix.md");
    let flags: std::collections::BTreeSet<&str> = option
        .captures_iter(&help)
        .map(|c| c.get(1).unwrap().as_str())
        .collect();
    assert!(flags.len() > 80, "{flags:?}");
    for flag in flags {
        if flag != "--help" {
            assert!(
                table.contains(&format!("`{flag}")),
                "docs/scan-matrix.md has no row for {flag}"
            );
        }
        assert!(
            ELSEWHERE.contains(&flag) || FLAGS.iter().any(|(args, ..)| args.contains(&flag)),
            "no test row runs {flag}"
        );
    }
}

/// One detection template per language, in `tests/fixtures/scan-matrix/detect`.
const LANGUAGES: &[&str] = &[
    "d-c",
    "d-cpp",
    "d-go",
    "d-java",
    "d-javascript",
    "d-perl",
    "d-php",
    "d-python",
    "d-ruby",
    "d-rust",
    "d-shell",
    "d-yaml",
];

/// A detection template confirms the flaw or refutes it, and leaves no verdict record.
#[test]
fn every_detection_template_language_tells_the_flawed_target_from_the_fixed_one() {
    let pack = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scan-matrix/detect");
    let real_home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    for (flawed, want) in [(true, "confirmed"), (false, "refuted")] {
        let dir = tempfile::tempdir().unwrap();
        let mut c = command(dir.path());
        // The Rust toolchain is looked up under HOME, which this scan does not share.
        for (key, under) in [("RUSTUP_HOME", ".rustup"), ("CARGO_HOME", ".cargo")] {
            if std::env::var_os(key).is_none() {
                c.env(key, real_home.join(under));
            }
        }
        let out = c
            .args(["--scope", &format!("http://127.0.0.1:{}", serve(flawed))])
            .arg("--template-dir")
            .arg(&pack)
            .arg("--output")
            .arg(dir.path().join("out"))
            .output()
            .unwrap();
        let report: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("out.json"))
                .unwrap_or_else(|e| panic!("{e}: {out:?}")),
        )
        .unwrap();
        assert_eq!(report["verdicts"].as_array().map_or(0, Vec::len), 0);
        for id in LANGUAGES {
            let run = report["executions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["template_id"] == *id)
                .unwrap_or_else(|| panic!("{id} did not run: {report:#}"));
            let detail = run["detail"].as_str().unwrap_or_default();
            if run["status"] == "skipped" && detail.starts_with("runtime-unavailable") {
                eprintln!("skipped {id}: {detail}");
                continue;
            }
            assert_eq!(run["status"], want, "{id}: {run:#}");
        }
    }
}

/// Each output format is written with both results in it, and a session directory can be
/// used again.
#[test]
fn every_output_format_carries_both_results_and_a_session_directory_is_reusable() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let target = format!("http://127.0.0.1:{}", serve(true));
    let dir = workspace(&target);
    let args = ["--output-format", "json,csv,sarif,html,markdown"].map(String::from);
    for pass in ["first", "second"] {
        let (got, detail) = scan(dir.path(), &target, &args, &[]);
        assert_eq!(got, Same.on(true), "{pass}: {detail}");
    }
    // Without --commit and with no SARIF file to name one, the record claims no commit.
    let report: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("out.json")).unwrap())
            .unwrap();
    assert_eq!(report["verdicts"][0]["commit"], Value::Null);
    for extension in ["json", "csv", "sarif", "html", "markdown"] {
        let path = dir.path().join(format!("out.{extension}"));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        for id in ["orders-idor", "debug-page"] {
            assert!(text.contains(id), "{extension} does not name {id}");
        }
    }
}

#[test]
fn a_refused_command_line_exits_4_and_says_why_while_help_and_version_exit_0() {
    let dir = workspace("http://127.0.0.1:1");
    for (args, word) in [
        (vec!["--no-such-flag"], "--no-such-flag"),
        (vec!["--output-format", "json,yaml"], "\"yaml\""),
        (vec!["--scope-file", ""], "--scope-file"),
    ] {
        let out = command(dir.path()).args(&args).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(4), "{args:?}: {said}");
        assert!(said.contains(word), "{args:?}: {said}");
    }
    // A top-level flag before `scan` is still a scan command line.
    for (args, code) in [
        (vec!["--verbose", "scan", "--no-such-flag"], 4),
        (vec!["--config", "scan.yaml", "scan", "--no-such-flag"], 4),
        (vec!["scan", "--help"], 0),
        (vec!["--version"], 0),
        (vec!["template", "--no-such-flag"], 2),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
            .env("CERT_X_GEN_HOME", dir.path())
            .env("HOME", dir.path())
            .env("CXG_NO_BANNER", "1")
            .arg("--disable-update-check")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?}: {out:?}");
    }
}

#[test]
fn port_flags_send_a_kit_nowhere_new_and_the_run_says_so() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let target = format!("http://127.0.0.1:{}", serve(true));
    let dir = workspace(&target);
    // Anything that reaches this port was not named by --scope.
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    other.set_nonblocking(true).unwrap();
    let port = other.local_addr().unwrap().port().to_string();
    let args: Vec<String> = [
        "--templates",
        "orders-idor",
        "--ports",
        &port,
        "--override-ports",
        &port,
    ]
    .map(String::from)
    .to_vec();
    let (seen, detail) = scan(dir.path(), &target, &args, &[]);
    assert_eq!(seen.exit, 2, "{detail}");
    let line = "--ports, --override-ports not applied to kits: \
                each kit tests the address in --scope as written";
    assert!(
        detail.contains(&format!("[NOT APPLIED] {line}")),
        "{detail}"
    );
    let report: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("out.json")).unwrap())
            .unwrap();
    assert_eq!(report["probe_results"]["not_applied"][0], line);
    assert_eq!(
        other.accept().map(|_| ()).map_err(|e| e.kind()),
        Err(std::io::ErrorKind::WouldBlock),
        "a connection reached a port --scope does not name"
    );
}

#[test]
fn a_kit_left_out_by_passive_or_safe_has_a_record_with_the_reason() {
    let target = "http://127.0.0.1:1";
    let dir = workspace(target);
    let intrusive = KIT
        .replace("@id: orders-idor", "@id: orders-wipe")
        .replacen("// @id:", "// @tags: intrusive\n// @id:", 1);
    assert_ne!(intrusive, KIT);
    std::fs::write(dir.path().join("pack/orders-wipe.js"), intrusive).unwrap();
    for (mode, kit) in [("--passive", "orders-idor"), ("--safe", "orders-wipe")] {
        let args = [mode, "--templates", kit, "--fail-on", "skipped"]
            .map(String::from)
            .to_vec();
        let (seen, detail) = scan(dir.path(), target, &args, &[]);
        assert_eq!(seen.exit, 2, "{mode} --fail-on skipped: {detail}");
        let report: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join("out.json")).unwrap())
                .unwrap();
        let record = &report["verdicts"][0];
        assert_eq!(record["template_id"], kit, "{report:#}");
        assert_eq!(record["cause"], "not_run", "{report:#}");
        assert!(
            record["reason"].as_str().unwrap().contains(mode),
            "{record:#}"
        );
        assert_eq!(record["evidence"]["requests"], 0);
        assert_eq!(report["executions"][0]["status"], "skipped");
    }
}
