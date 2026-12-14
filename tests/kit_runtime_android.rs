//! `cxg.app` on an Android app: cxg stops the app, writes a copy of the identity's private data
//! into it through `run-as`, starts its launcher activity, forwards the WebView devtools socket of
//! the process that started to a port on 127.0.0.1, and evaluates the kit's expression over the
//! Chrome DevTools Protocol. One identity is live at a time; what the app held before the kit is
//! put back when the kit ends.
//!
//! The app is `tests/fixtures/android-notes`, built here with the SDK's own tools. Skips with a
//! reason when adb, the emulator, an AVD, the build tools or a bootable device are missing (CI
//! has none of them). Uses a device adb already lists, or boots an AVD headless
//! (`CXG_ANDROID_AVD`, else the first `emulator -list-avds` names) and stops only what it
//! started: the emulator, the adb server, and the app it installed.
#![cfg(unix)]

// @comment -- "Integration test for cxg.app on android:// targets: proves the leak only from what cxg itself received, and checks nothing cxg started outlives the run"

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const PACKAGE: &str = "io.bugb.notesandroid";
const SESSIONS: &[(&str, &str)] = &[("alice", "sess-a-91c3e0"), ("bob", "sess-b-27f5ab")];
const OPERATOR: &str = "operator-own-4f1d";

fn sdk() -> Option<PathBuf> {
    ["ANDROID_HOME", "ANDROID_SDK_ROOT"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .chain(std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Android/sdk")))
        .find(|p| p.join("platform-tools/adb").is_file())
}

fn run(cmd: &Path, args: &[&str]) -> (bool, String, String) {
    match Command::new(cmd).args(args).stdin(Stdio::null()).output() {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ),
        Err(e) => (false, String::new(), e.to_string()),
    }
}

/// What this test started, stopped when it ends however it ends.
struct Started {
    adb: PathBuf,
    serial: String,
    emulator: Option<Child>,
    adb_server: bool,
    installed: bool,
}

impl Drop for Started {
    fn drop(&mut self) {
        if self.installed {
            let _ = run(&self.adb, &["-s", &self.serial, "uninstall", PACKAGE]);
        }
        if let Some(child) = self.emulator.as_mut() {
            let _ = run(&self.adb, &["-s", &self.serial, "emu", "kill"]);
            let deadline = Instant::now() + Duration::from_secs(30);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        if self.adb_server {
            let _ = run(&self.adb, &["kill-server"]);
        }
    }
}

fn ready(adb: &Path) -> Vec<String> {
    run(adb, &["devices"])
        .1
        .lines()
        .skip(1)
        .filter_map(|l| {
            let mut c = l.split_whitespace();
            let s = c.next()?;
            (c.next() == Some("device")).then(|| s.to_string())
        })
        .collect()
}

/// A booted device: one adb already lists, or an AVD this test boots. `Err` is a reason to skip.
fn device(sdk: &Path) -> Result<Started, String> {
    let adb = sdk.join("platform-tools/adb");
    let (_, _, err) = run(&adb, &["start-server"]);
    let adb_server = err.contains("daemon started");
    let mut started = Started {
        adb: adb.clone(),
        serial: String::new(),
        emulator: None,
        adb_server,
        installed: false,
    };
    if let Some(serial) = ready(&adb).into_iter().next() {
        started.serial = serial;
        return Ok(started);
    }
    let emulator = sdk.join("emulator/emulator");
    if !emulator.is_file() {
        return Err("no device attached and the emulator is not installed".into());
    }
    let avd = match std::env::var("CXG_ANDROID_AVD") {
        Ok(avd) if !avd.is_empty() => avd,
        _ => run(&emulator, &["-list-avds"])
            .1
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with("INFO"))
            .map(str::to_string)
            .ok_or("no device attached and no AVD to boot")?,
    };
    let child = Command::new(&emulator)
        .args([
            "-avd",
            &avd,
            "-no-window",
            "-no-audio",
            "-no-snapshot-save",
            "-no-boot-anim",
        ])
        .env("ANDROID_HOME", sdk)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start the emulator: {e}"))?;
    started.emulator = Some(child);
    let deadline = Instant::now() + Duration::from_secs(300);
    while Instant::now() < deadline {
        if let Some(serial) = ready(&adb).into_iter().next() {
            started.serial = serial;
            let (_, booted, _) = run(
                &adb,
                &[
                    "-s",
                    &started.serial,
                    "shell",
                    "getprop",
                    "sys.boot_completed",
                ],
            );
            if booted.trim() == "1" {
                return Ok(started);
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    Err(format!("the AVD {avd} did not boot within 300s"))
}

/// Build the fixture APK, or say why it cannot be built here.
fn build_apk(sdk: &Path, out: &Path) -> Result<PathBuf, String> {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/android-notes/build.sh");
    let o = Command::new("sh")
        .arg(&script)
        .arg(out)
        .env("ANDROID_HOME", sdk)
        .output()
        .unwrap();
    match o.status.code() {
        Some(0) => Ok(out.join("android-notes.apk")),
        Some(3) => Err(format!(
            "the fixture's build tools are missing: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        _ => panic!(
            "the Android fixture did not build:\n{}",
            String::from_utf8_lossy(&o.stderr)
        ),
    }
}

fn shell(started: &Started, command: &str) -> String {
    run(&started.adb, &["-s", &started.serial, "shell", command]).1
}

fn session_xml(user: &str, token: &str) -> String {
    format!(
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <string name=\"user\">{user}</string>\n    <string name=\"token\">{token}</string>\n</map>\n"
    )
}

fn cxg(home: &Path, sdk: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"));
    c.current_dir(home)
        .env("CERT_X_GEN_HOME", home)
        .env("HOME", home)
        .env("ANDROID_HOME", sdk)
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

/// The Android app signed in as bob hands back alice's note through the leaky bridge call, so
/// the leak is proven; the owner-checked call rejects bob with "denied", so nothing is; and
/// profiles that carry no data directory run the app signed out, so they prove nothing. The
/// identities' own directories are never written, no session reaches a record, the app's own
/// data is put back as it was, and nothing cxg started is left running.
#[test]
fn an_android_app_is_driven_over_its_webview_as_each_identity() {
    let Some(sdk) = sdk() else {
        eprintln!("skipped: adb is not installed (no ANDROID_HOME/platform-tools/adb)");
        return;
    };
    let work = TempDir::new().unwrap();
    let apk = match build_apk(&sdk, &work.path().join("apk")) {
        Ok(apk) => apk,
        Err(why) => {
            eprintln!("skipped: {why}");
            return;
        }
    };
    let mut started = match device(&sdk) {
        Ok(d) => d,
        Err(why) => {
            eprintln!("skipped: {why}");
            return;
        }
    };
    let serial = started.serial.clone();
    let adb = started.adb.clone();
    // The package is this test's own fixture, signed by a key made for each build, so a copy
    // left by an earlier run cannot be updated in place: it is replaced, and removed at the end.
    let _ = run(&adb, &["-s", &serial, "uninstall", PACKAGE]);
    let (ok, out, err) = run(&adb, &["-s", &serial, "install", apk.to_str().unwrap()]);
    assert!(ok, "install: {out} {err}");
    started.installed = true;

    // The operator's own state of the app, which the run must put back. It is signed out, so
    // an identity that was never written into the app could read nothing as anyone.
    let seeded = Command::new(&adb)
        .args(["-s", &serial, "shell", "-T"])
        .arg(format!(
            "run-as {PACKAGE} sh -c 'mkdir -p files && cat > files/operator.txt'"
        ))
        .stdin(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.take().unwrap().write_all(OPERATOR.as_bytes())?;
            c.wait()
        })
        .unwrap();
    assert!(seeded.success());
    let forwards_before = run(&adb, &["-s", &serial, "forward", "--list"]).1;

    let home = TempDir::new().unwrap();
    let auth = home.path().join("auth");
    let kits = home.path().join("kits");
    fs::create_dir_all(&kits).unwrap();
    let target = format!("android://{serial}/{PACKAGE}");

    for (name, session) in SESSIONS {
        let data = home.path().join(format!("{name}-data"));
        fs::create_dir_all(data.join("shared_prefs")).unwrap();
        fs::write(
            data.join("shared_prefs/session.xml"),
            session_xml(name, session),
        )
        .unwrap();
        let added = cxg(home.path(), &sdk)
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
    fs::write(
        kits.join("android-idor.js"),
        kit("android-idor", pair, "get"),
    )
    .unwrap();
    fs::write(
        kits.join("android-safe.js"),
        kit("android-safe", pair, "getSafe"),
    )
    .unwrap();
    fs::write(
        kits.join("android-sessionless.js"),
        kit(
            "android-sessionless",
            r#"{"owner": "carol", "attacker": "dave"}"#,
            "get",
        ),
    )
    .unwrap();

    let sess = home.path().join("sess");
    let output = cxg(home.path(), &sdk)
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
    // The passing run's report, kept where a person can read it after the run.
    let kept = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/android-proof");
    fs::create_dir_all(&kept).unwrap();
    fs::write(kept.join("report.json"), &raw).unwrap();
    fs::copy(session.join("audit.jsonl"), kept.join("audit.jsonl")).unwrap();
    let report: Value = serde_json::from_str(&raw).unwrap();

    let leak = finding(&report, "android-idor");
    assert_eq!(leak["proof_status"], "proven", "{leak:#}\n{output:?}");
    assert_eq!(leak["evidence"]["theirs_identity"], "bob", "{leak:#}");
    assert_eq!(leak["evidence"]["via"], "cdp", "{leak:#}");
    assert!(leak["evidence"]["theirs"]
        .to_string()
        .contains("alice-diary-5512"));

    let held = finding(&report, "android-safe");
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
    let sessionless = finding(&report, "android-sessionless");
    assert_ne!(sessionless["proof_status"], "proven", "{sessionless:#}");
    assert!(
        sessionless["evidence"]["theirs_error"]
            .to_string()
            .contains("signed out"),
        "{sessionless:#}"
    );

    let audit = fs::read_to_string(session.join("audit.jsonl")).unwrap();
    let launches: Vec<Value> = audit
        .lines()
        .filter(|l| l.contains("\"app_launch\""))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        launches.len(),
        6,
        "one launch per identity per kit: {audit}"
    );
    for l in &launches {
        assert_eq!(l["via"], "cdp", "{l}");
        assert_eq!(l["seeded_via"], "run-as", "{l}");
        assert_eq!(l["program"], target.as_str(), "{l}");
        assert!(l.get("error").is_none(), "{l}");
    }
    let restores: Vec<&str> = audit
        .lines()
        .filter(|l| l.contains("\"app_restore\""))
        .collect();
    assert_eq!(
        restores.len(),
        3,
        "the app put back after each kit: {audit}"
    );
    assert!(restores.iter().all(|l| !l.contains("\"error\"")), "{audit}");
    for (_, session) in SESSIONS {
        assert!(!raw.contains(session), "session in the report");
        assert!(!audit.contains(session), "session in the audit log");
    }
    // The identities' own directories were copied, never written.
    for (name, session) in SESSIONS {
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
        assert_eq!(names, ["shared_prefs/session.xml"], "{name}");
        assert_eq!(
            fs::read_to_string(data.join("shared_prefs/session.xml")).unwrap(),
            session_xml(name, session)
        );
    }
    // The app holds the operator's own state again, and nothing cxg started is running.
    let now = shell(
        &started,
        &format!("run-as {PACKAGE} cat files/operator.txt"),
    );
    assert_eq!(now.trim(), OPERATOR, "the app's own data was not put back");
    let left = shell(&started, &format!("run-as {PACKAGE} ls shared_prefs"));
    assert!(
        !left.contains("session.xml"),
        "an identity's session stayed on the device: {left}"
    );
    assert!(
        shell(&started, &format!("pidof {PACKAGE}"))
            .trim()
            .is_empty(),
        "the app is still running"
    );
    assert_eq!(
        run(&adb, &["-s", &serial, "forward", "--list"]).1,
        forwards_before,
        "a forward cxg made is still in place"
    );
    drop(started);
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
