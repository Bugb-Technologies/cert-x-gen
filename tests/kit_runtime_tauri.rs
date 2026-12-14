//! `cxg.app` on a Tauri app on Linux: the app draws its window with WebKitGTK, so cxg starts it
//! with WebKit's remote inspector on a loopback port, once per identity, with HOME and the XDG
//! base directories on a copy of that identity's data, and evaluates the kit's expression in its
//! window over the inspector's protocol.
//!
//! The app is `tests/fixtures/tauri-notes`, built here. Skips when Node, WebKitGTK's development
//! files or a display (or Xvfb to make one) are missing, and when the build cannot fetch its
//! crates; a build that fails for any other reason fails the test.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;

const IDENTIFIER: &str = "io.bugb.notestauri";
const SESSIONS: &[(&str, &str)] = &[("alice", "sess-a-91c3e0"), ("bob", "sess-b-27f5ab")];

fn fixture_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tauri-notes")
}

fn have(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Build the fixture app, or say why it could not be built here. `Err` is a reason to skip.
fn build_app() -> Result<PathBuf, String> {
    let work = TempDir::new().unwrap();
    let src = fixture_src();
    let into = work.path();
    for (from, to) in [
        ("cargo-manifest.toml", "Cargo.toml"),
        ("cargo-lock.toml", "Cargo.lock"),
        ("build.rs", "build.rs"),
        ("tauri.conf.json", "tauri.conf.json"),
        ("src/main.rs", "src/main.rs"),
        ("dist/index.html", "dist/index.html"),
        ("icons/icon.png", "icons/icon.png"),
    ] {
        let dest = into.join(to);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::copy(src.join(from), &dest).unwrap_or_else(|e| panic!("{from}: {e}"));
    }
    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/tauri-notes-fixture");
    let out = Command::new(env!("CARGO"))
        .args(["build", "--locked", "--quiet"])
        .current_dir(into)
        .env("CARGO_TARGET_DIR", &target)
        .output()
        .unwrap();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let offline = [
            "failed to download",
            "failed to get",
            "Couldn't resolve",
            "failed to query replaced source",
            "network",
        ]
        .iter()
        .any(|m| err.contains(m));
        if offline {
            return Err(format!("the fixture's crates could not be fetched: {err}"));
        }
        panic!("the Tauri fixture did not build:\n{err}");
    }
    Ok(target.join("debug/notes-tauri"))
}

/// An X display for the app's window: the operator's, or an Xvfb this test starts and stops.
struct Display {
    name: String,
    xvfb: Option<Child>,
}

impl Drop for Display {
    fn drop(&mut self) {
        if let Some(child) = self.xvfb.as_mut() {
            // SIGTERM, so Xvfb removes its lock and socket files; SIGKILL leaves them behind.
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
            let _ = child.wait();
        }
    }
}

fn display() -> Option<Display> {
    if let Ok(name) = std::env::var("DISPLAY") {
        if !name.is_empty() {
            return Some(Display { name, xvfb: None });
        }
    }
    if !have("sh", &["-c", "command -v Xvfb"]) {
        return None;
    }
    for n in 140u32..160 {
        if display_in_use(n) {
            continue;
        }
        // A display left by a server that is gone: Xvfb replaces a stale lock, not its socket.
        let _ = fs::remove_file(format!("/tmp/.X11-unix/X{n}"));
        let mut child = Command::new("Xvfb")
            .arg(format!(":{n}"))
            .args(["-screen", "0", "1024x768x24", "-nolisten", "tcp"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        for _ in 0..50 {
            if Path::new(&format!("/tmp/.X11-unix/X{n}")).exists() {
                return Some(Display {
                    name: format!(":{n}"),
                    xvfb: Some(child),
                });
            }
            if let Ok(Some(_)) = child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    None
}

/// Whether an X server that is still running holds display `n`.
fn display_in_use(n: u32) -> bool {
    let Ok(lock) = fs::read_to_string(format!("/tmp/.X{n}-lock")) else {
        return Path::new(&format!("/tmp/.X11-unix/X{n}")).exists()
            && !Path::new("/proc/self").exists();
    };
    match lock.trim().parse::<u32>() {
        Ok(pid) => Path::new(&format!("/proc/{pid}")).exists() || !Path::new("/proc/self").exists(),
        Err(_) => true,
    }
}

fn cxg(home: &Path, display: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"));
    c.current_dir(home)
        .env("CERT_X_GEN_HOME", home)
        .env("HOME", home)
        .env("DISPLAY", display)
        .env_remove("WAYLAND_DISPLAY")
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

fn kit(id: &str, identities: &str, call: &str) -> String {
    format!(
        r#"// @attach_scheme: path
// @id: {id}
// @vuln_class: idor
// @requires_capability: app
// @requires_identities: {identities}
async function cxgProbe(cxg) {{
  const mine = await cxg.app.evaluateAs(cxg.identities.owner.index, "notesApi.{call}('n-1')");
  const theirs = await cxg.app.evaluateAs(cxg.identities.attacker.index, "notesApi.{call}('n-1')");
  return [{{id: '{id}', confirmed: true, endpoint: 'app notesApi.{call}',
    description: 'another user reads alice note', evidence: {{outcome: 'confirmed',
    mine: mine.value, theirs: theirs.value, theirs_ok: theirs.ok, theirs_error: theirs.error,
    theirs_identity: theirs.identity, via: theirs.via,
    cross_identity_overlap: ['alice-diary-5512']}}}}];
}}
"#
    )
}

/// The Tauri app signed in as bob hands back alice's note through the leaky command, so the
/// leak is proven; the owner-checked command throws "denied" for bob, so nothing is; and apps
/// started for profiles that carry no data directory were signed in as nobody, so the same
/// note read from both proves nothing. The identities' own directories are never written, no
/// session reaches a record, and no app outlives the run.
#[test]
fn a_tauri_app_is_driven_over_webkits_inspector_as_each_identity() {
    if !have("node", &["--version"]) {
        eprintln!("skipped: node is not installed");
        return;
    }
    if !have("pkg-config", &["--exists", "webkit2gtk-4.1"]) {
        eprintln!("skipped: WebKitGTK 4.1 development files are not installed");
        return;
    }
    let Some(display) = display() else {
        eprintln!("skipped: no DISPLAY and no Xvfb to make one");
        return;
    };
    let app = match build_app() {
        Ok(app) => app,
        Err(why) => {
            eprintln!("skipped: {why}");
            return;
        }
    };
    assert_eq!(
        cert_x_gen::kit_runtime::app::engine(&app),
        cert_x_gen::kit_runtime::app::Engine::WebKitGtk
    );

    let home = TempDir::new().unwrap();
    let auth = home.path().join("auth");
    let kits = home.path().join("kits");
    fs::create_dir_all(&kits).unwrap();
    let target = format!("cli://{}", fs::canonicalize(&app).unwrap().display());

    for (name, session) in SESSIONS {
        let data = home.path().join(format!("{name}-data"));
        fs::create_dir_all(data.join(IDENTIFIER)).unwrap();
        fs::write(
            data.join(IDENTIFIER).join("session.json"),
            serde_json::json!({"user": name, "token": session}).to_string(),
        )
        .unwrap();
        let added = cxg(home.path(), &display.name)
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
    fs::write(kits.join("tauri-idor.js"), kit("tauri-idor", pair, "get")).unwrap();
    fs::write(
        kits.join("tauri-safe.js"),
        kit("tauri-safe", pair, "getSafe"),
    )
    .unwrap();
    fs::write(
        kits.join("tauri-sessionless.js"),
        kit(
            "tauri-sessionless",
            r#"{"owner": "carol", "attacker": "dave"}"#,
            "get",
        ),
    )
    .unwrap();

    let sess = home.path().join("sess");
    let output = cxg(home.path(), &display.name)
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

    let leak = finding(&report, "tauri-idor");
    assert_eq!(leak["proof_status"], "proven", "{leak:#}\n{output:?}");
    assert_eq!(leak["evidence"]["theirs_identity"], "bob", "{leak:#}");
    assert!(leak["evidence"]["theirs"]
        .to_string()
        .contains("alice-diary-5512"));

    let held = finding(&report, "tauri-safe");
    assert_eq!(held["proof_status"], "unverified", "{held:#}");
    assert_eq!(held["evidence"]["theirs_ok"], false, "{held:#}");
    assert!(
        held["evidence"]["theirs_error"]
            .to_string()
            .contains("denied"),
        "{held:#}"
    );
    assert!(held["evidence"]["mine"]
        .to_string()
        .contains("alice-diary-5512"));

    // Signed in as nobody, the app refuses both: nothing was read as anyone.
    let sessionless = finding(&report, "tauri-sessionless");
    assert_ne!(sessionless["proof_status"], "proven", "{sessionless:#}");
    assert!(
        sessionless["evidence"]["theirs_error"]
            .to_string()
            .contains("signed out"),
        "{sessionless:#}"
    );

    let audit = fs::read_to_string(session.join("audit.jsonl")).unwrap();
    let launches: Vec<&str> = audit
        .lines()
        .filter(|l| l.contains("\"app_launch\""))
        .collect();
    assert_eq!(launches.len(), 6, "one app per identity per kit: {audit}");
    assert!(
        launches.iter().all(|l| l.contains("\"webkit\"")),
        "every launch went through WebKit's inspector: {audit}"
    );
    for (_, session) in SESSIONS {
        assert!(!raw.contains(session), "session in the report");
        assert!(!audit.contains(session), "session in the audit log");
    }
    // The identities' own directories were copied, never written.
    for (name, _) in SESSIONS {
        let data = home.path().join(format!("{name}-data"));
        let mut names: Vec<String> = walk(&data)
            .into_iter()
            .map(|p| {
                p.strip_prefix(&data)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names, [format!("{IDENTIFIER}/session.json")], "{name}");
    }
    let left = Command::new("sh")
        .args(["-c", &format!("pgrep -f '^{}' || true", app.display())])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&left.stdout).trim().is_empty(),
        "apps still running: {}",
        String::from_utf8_lossy(&left.stdout)
    );
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                files.push(p);
            }
        }
    }
    files
}
