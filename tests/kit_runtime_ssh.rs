//! `cxg.ssh`: a command run on an SSH server as each identity, by the machine's own OpenSSH
//! client over a connection cxg holds. Skips when Node, the OpenSSH client or sshd is missing.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The server's one program: every login runs it, told which user the key belongs to.
/// `read-any` hands any user any note (the flaw), `read` only the owner's.
const NOTES_SHELL: &str = r#"#!/bin/sh
who=$1
set -- $SSH_ORIGINAL_COMMAND
note="owner=alice vault=alice-vault-3307"
case "$1" in
  read-any) [ "$2" = alice-1 ] && echo "$note" ;;
  read) if [ "$who" = alice ] && [ "$2" = alice-1 ]; then echo "$note"; else echo "denied" >&2; exit 1; fi ;;
  whoami) echo "$who" ;;
  echo-stdin) cat ;;
  *) echo "unknown command" >&2; exit 64 ;;
esac
"#;

fn which(name: &str) -> Option<PathBuf> {
    for dir in std::env::split_paths(&std::env::var_os("PATH")?)
        .chain(["/usr/sbin".into(), "/usr/local/sbin".into()])
    {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn keygen(path: &Path) -> String {
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    fs::read_to_string(path.with_extension("pub")).unwrap()
}

struct Sshd(Child);

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An sshd on 127.0.0.1 that knows alice's and bob's keys, each forced into the notes shell.
fn serve_sshd(dir: &Path, sshd: &Path, alice: &str, bob: &str) -> (Sshd, u16) {
    let shell = dir.join("notes-shell");
    fs::write(&shell, NOTES_SHELL).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&shell, fs::Permissions::from_mode(0o755)).unwrap();
    keygen(&dir.join("host_ed25519"));
    fs::write(
        dir.join("authorized_keys"),
        format!(
            "command=\"{s} alice\",restrict {alice}command=\"{s} bob\",restrict {bob}",
            s = shell.display()
        ),
    )
    .unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = dir.join("sshd_config");
    fs::write(
        &config,
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host_ed25519\nAuthorizedKeysFile {d}/authorized_keys\nPidFile {d}/sshd.pid\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nPermitRootLogin yes\nLogLevel ERROR\n",
            d = dir.display()
        ),
    )
    .unwrap();
    // sshd started as root needs its privilege-separation directory.
    if Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| o.stdout.starts_with(b"0"))
    {
        let _ = fs::create_dir_all("/run/sshd");
    }
    let child = Command::new(sshd)
        .args(["-D", "-e", "-f"])
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "sshd did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    (Sshd(child), port)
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

fn kit(id: &str, identities: &str, command: &str, opts: &str) -> String {
    format!(
        r#"// @attach_scheme: path
// @id: {id}
// @vuln_class: idor
// @requires_capability: ssh
// @requires_identities: {identities}
async function cxgProbe(cxg) {{
  const mine = await cxg.ssh.execAs(cxg.identities.owner.index, '{command}', {opts});
  const theirs = await cxg.ssh.execAs(cxg.identities.attacker.index, '{command}', {opts});
  return [{{id: '{id}', confirmed: true, endpoint: 'ssh {command}',
    description: 'another user reads alice note', evidence: {{outcome: 'confirmed',
    mine: mine.stdout, theirs: theirs.stdout, theirs_exit: theirs.exit_code,
    theirs_identity: theirs.identity, theirs_denied: theirs.denied, errors: [mine.error, theirs.error],
    cross_identity_overlap: ['alice-vault-3307']}}}}];
}}
"#
    )
}

/// What a command printed counts for an identity only where its own key logged in: two
/// logins with alice's and bob's keys that both print alice's note prove a cross-identity
/// leak; the owner-checked command that refuses bob does not; two tries with no key log in as
/// nobody and prove nothing. The connection is cxg's own, so an undeclared server is refused
/// before anything is sent, and no private key reaches a record.
#[test]
fn a_command_run_over_ssh_proves_a_cross_identity_leak() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipped: node is not installed");
        return;
    }
    let (Some(_), Some(_), Some(sshd)) = (which("ssh"), which("ssh-keygen"), which("sshd")) else {
        eprintln!("skipped: the OpenSSH client or server is not installed");
        return;
    };
    let home = TempDir::new().unwrap();
    let server = home.path().join("server");
    let keys = home.path().join("keys");
    fs::create_dir_all(&server).unwrap();
    fs::create_dir_all(&keys).unwrap();
    let alice_pub = keygen(&keys.join("alice"));
    let bob_pub = keygen(&keys.join("bob"));
    let (_sshd, port) = serve_sshd(&server, &sshd, &alice_pub, &bob_pub);
    let user = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_string();
    let target = format!("ssh://127.0.0.1:{port}");
    let auth = home.path().join("auth");
    for name in ["alice", "bob"] {
        let added = cxg(home.path())
            .args(["--disable-update-check", "auth", "--auth-dir"])
            .arg(&auth)
            .args([
                "add",
                "--profile",
                name,
                "--target",
                &target,
                "--ssh-user",
                &user,
            ])
            .arg("--ssh-key")
            .arg(keys.join(name))
            .output()
            .unwrap();
        assert!(added.status.success(), "{added:?}");
    }
    // carol and dave hold only a bearer header, which an SSH server never sees.
    for name in ["carol", "dave"] {
        fs::write(
            auth.join(format!("{name}.meta.json")),
            serde_json::json!({"name": name, "target": target, "kind": "storage_state",
                "extra_headers": {"Authorization": format!("Bearer {name}")}})
            .to_string(),
        )
        .unwrap();
    }

    let kits = home.path().join("kits");
    fs::create_dir_all(&kits).unwrap();
    let pair = r#"{"owner": "alice", "attacker": "bob"}"#;
    fs::write(
        kits.join("ssh-idor.js"),
        kit("ssh-idor", pair, "read-any alice-1", "{}"),
    )
    .unwrap();
    fs::write(
        kits.join("ssh-safe.js"),
        kit("ssh-safe", pair, "read alice-1", "{}"),
    )
    .unwrap();
    fs::write(
        kits.join("ssh-keyless.js"),
        kit(
            "ssh-keyless",
            r#"{"owner": "carol", "attacker": "dave"}"#,
            "read-any alice-1",
            &format!("{{user: '{user}'}}"),
        ),
    )
    .unwrap();
    fs::write(
        kits.join("ssh-edges.js"),
        r#"// @attach_scheme: path
// @id: ssh-edges
// @vuln_class: idor
// @requires_capability: ssh
// @requires_identities: {"owner": "alice"}
async function cxgProbe(cxg) {
  const wrong = [];
  for (const bad of [() => cxg.ssh.execAs(-1, 'id'), () => cxg.ssh.exec(''),
                     () => cxg.ssh.exec('id', {}, 3), () => cxg.ssh.exec('id', {stdin: 4})]) {
    try { await bad(); } catch (e) { wrong.push(e.name); }
  }
  let range = '';
  try { await cxg.ssh.execAs(9, 'id'); } catch (e) { range = e.name; }
  const who = await cxg.ssh.exec('whoami');
  const piped = await cxg.ssh.exec('echo-stdin', {stdin: 'piped-through'});
  const other = await cxg.ssh.exec('whoami', {user: 'someone-else'});
  const away = await cxg.ssh.exec('whoami', {host: '10.255.255.1'});
  return [{id: 'ssh-edges', confirmed: false, endpoint: 'ssh', description: 'edges',
    evidence: {outcome: 'unevaluated', wrong, range, who: who.stdout, who_ok: who.ok,
      piped: piped.stdout, other_error: other.error, away_blocked: away.blocked,
      away_reason: away.blocked_reason}}];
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

    let leak = finding(&report, "ssh-idor");
    assert_eq!(leak["proof_status"], "proven", "{leak:#}");
    assert_eq!(
        leak["evidence"]["_cxg_overlap_observed"]["via"]["bob"],
        serde_json::json!(["ssh"]),
        "{leak:#}"
    );
    assert_eq!(leak["evidence"]["theirs_identity"], "bob", "{leak:#}");

    let held = finding(&report, "ssh-safe");
    assert_eq!(held["proof_status"], "unverified", "{held:#}");
    assert_eq!(held["evidence"]["theirs_exit"], 1, "{held:#}");
    assert!(held["evidence"]["mine"]
        .to_string()
        .contains("alice-vault-3307"));

    // No key went out, so the server let neither in, and neither try was anyone's.
    let keyless = finding(&report, "ssh-keyless");
    assert_ne!(keyless["proof_status"], "proven", "{keyless:#}");
    assert_eq!(
        keyless["evidence"]["theirs_identity"], "(no credential)",
        "{keyless:#}"
    );
    assert_eq!(keyless["evidence"]["theirs_denied"], true, "{keyless:#}");

    let edges = &finding(&report, "ssh-edges")["evidence"];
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
    assert_eq!(edges["who"], "alice\n", "{edges:#}");
    assert_eq!(edges["who_ok"], true, "{edges:#}");
    assert_eq!(edges["piped"], "piped-through", "{edges:#}");
    assert!(
        edges["other_error"].to_string().contains("logs in as"),
        "{edges:#}"
    );
    assert_eq!(edges["away_blocked"], true, "{edges:#}");
    assert!(
        edges["away_reason"].to_string().contains("out of scope"),
        "{edges:#}"
    );

    let audit = fs::read_to_string(session.join("audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"method\":\"SSH\"") && audit.contains("10.255.255.1"),
        "{audit}"
    );
    for name in ["alice", "bob"] {
        let key = fs::read_to_string(keys.join(name)).unwrap();
        let body = key.lines().nth(1).unwrap();
        assert!(!raw.contains(body), "{name}'s key in the report");
        assert!(!audit.contains(body), "{name}'s key in the audit log");
    }
}
