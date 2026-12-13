//! A program target (`cli://<binary>`): cxg runs the binary itself and reads back what it left.
//!
//! `cxg.cli.run` starts the declared binary, and only it, as a child cxg owns: its own process
//! group, a scrubbed environment, a home directory of its own under the session, and a
//! deadline after which cxg kills the whole group. What comes back (exit code, the signal
//! that ended it, a sanitizer report on stderr, a timeout) is recorded as cxg observed it, so
//! a proof rule can read a crash the way it reads an HTTP response. `cxg.file.read` reads a
//! file back from that home, with its mode, so a rule can see what the program stored and who
//! may read it.
//!
//! @comment -- "The child's environment is built, not inherited: PATH, the locale and the operator's --target-env, with HOME, TMPDIR and the XDG directories pointed at a directory cxg made for this template under the session. No proxy variable, token or credential of the operator's shell reaches the program, and what it writes lands where cxg reads it back."
//! @comment -- "Open risk, not mitigated here: the program under test is the operator's own binary and runs natively, and cxg does not contain its network egress, so a program a template drives can reach any host the machine can. Holding it to the run's scope needs an OS sandbox (a network namespace or equivalent), which is a separate decision."

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

/// Bytes kept from each of a run's stdout and stderr; the rest is counted, not kept.
pub const OUTPUT_CAP: usize = 1024 * 1024;
/// Bytes of a file read back that are returned as text.
pub const FILE_CAP: usize = 1024 * 1024;
/// A run's deadline when the kit names none.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The program a run targets, with the operator's probe inputs (`--arg`, `--stdin-file`,
/// `--input`, `--target-env`).
#[derive(Debug, Clone, Default)]
pub struct Program {
    /// The binary, canonicalised.
    pub path: PathBuf,
    /// `--arg`: the argument vector a run uses when the kit names none.
    pub argv: Vec<String>,
    /// `--target-env`: set on every run, after cxg's own variables.
    pub env: Vec<(String, String)>,
    /// `--stdin-file`: fed to a run that asks for it.
    pub stdin_file: Option<PathBuf>,
    /// `--input`: the operator's seed corpus, handed to the kit by path.
    pub input_dir: Option<PathBuf>,
    /// An `android://` target: the app `cxg.app` drives on a device. `path` is then empty and
    /// nothing runs it as a local binary.
    pub android: Option<super::android::App>,
}

impl Program {
    /// `cli://<path>` (or `android://<serial>/<package>`), the run's target string.
    pub fn target(&self) -> String {
        match &self.android {
            Some(app) => app.target(),
            None => format!("cli://{}", self.path.display()),
        }
    }

    /// What the kit sees as `cxg.program`.
    pub fn descriptor(&self, home: &Path) -> Value {
        json!({
            "path": self.path,
            "argv": self.argv,
            "stdin_file": self.stdin_file,
            "input_dir": self.input_dir,
            "home": home,
            "android": self.android.as_ref().map(|a| json!({"serial": a.device.serial, "package": a.package})),
        })
    }
}

/// The variables a run starts from: nothing of the operator's shell but the search path and
/// the locale, then the home cxg made for the template.
pub fn base_env(home: &Path) -> Vec<(String, String)> {
    let mut env = Vec::new();
    for key in [
        "PATH",
        "LANG",
        "LC_ALL",
        "TZ",
        "SYSTEMROOT",
        "SystemRoot",
        "COMSPEC",
    ] {
        if let Ok(v) = std::env::var(key) {
            env.push((key.to_string(), v));
        }
    }
    let at = |rel: &str| home.join(rel).to_string_lossy().into_owned();
    let home_s = home.to_string_lossy().into_owned();
    env.extend([
        ("HOME".into(), home_s.clone()),
        ("USERPROFILE".into(), home_s),
        ("TMPDIR".into(), at("tmp")),
        ("TEMP".into(), at("tmp")),
        ("TMP".into(), at("tmp")),
        ("XDG_CONFIG_HOME".into(), at(".config")),
        ("XDG_CACHE_HOME".into(), at(".cache")),
        ("XDG_DATA_HOME".into(), at(".local/share")),
        ("XDG_STATE_HOME".into(), at(".local/state")),
        ("APPDATA".into(), at("AppData/Roaming")),
        ("LOCALAPPDATA".into(), at("AppData/Local")),
    ]);
    env
}

/// Make a fresh home for one template: an empty directory with its `tmp`.
pub fn make_home(root: &Path, template: &str) -> std::io::Result<PathBuf> {
    let safe: String = template
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let base = if safe.is_empty() { "kit".into() } else { safe };
    let mut home = root.join(&base);
    let mut n = 1;
    while home.exists() {
        n += 1;
        home = root.join(format!("{base}-{n}"));
    }
    std::fs::create_dir_all(home.join("tmp"))?;
    home.canonicalize()
}

/// One run's request, as the kit gave it.
#[derive(Debug, Default)]
pub struct RunRequest {
    /// Arguments after the binary.
    pub argv: Vec<String>,
    /// Bytes written to stdin, which is then closed.
    pub stdin: Vec<u8>,
    /// Extra variables, set last.
    pub env: Vec<(String, String)>,
    /// When cxg kills the run's process group.
    pub timeout: Duration,
}

/// What cxg observed of one run.
#[derive(Debug, Default)]
pub struct Outcome {
    /// The exit code, when the program exited.
    pub exit_code: Option<i32>,
    /// The signal that ended it, when one did.
    pub signal: Option<i32>,
    /// Whether cxg killed it at the deadline.
    pub timed_out: bool,
    /// Start to exit.
    pub duration_ms: u64,
    /// The first `OUTPUT_CAP` bytes of stdout.
    pub stdout: Vec<u8>,
    /// Every byte of stdout, counted.
    pub stdout_total: usize,
    /// The first `OUTPUT_CAP` bytes of stderr.
    pub stderr: Vec<u8>,
    /// Every byte of stderr, counted.
    pub stderr_total: usize,
    /// Why the program could not be started.
    pub spawn_error: Option<String>,
}

async fn drain<R: AsyncRead + Unpin>(mut r: R) -> (Vec<u8>, usize) {
    let mut kept = Vec::new();
    let mut total = 0usize;
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                total += n;
                let room = OUTPUT_CAP.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
    (kept, total)
}

#[cfg(unix)]
pub(crate) fn kill_group(pid: u32) {
    // The child leads its own process group (`process_group(0)`), so its pid names the group.
    if let Some(pid) = rustix::process::Pid::from_raw(pid as i32) {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

// @comment -- "Only the declared binary is ever started: the path comes from the run's cli:// target, never from the kit, which supplies arguments, stdin and extra environment only. The child runs in its own process group and the whole group is killed at the deadline, so a program that forks cannot outlive its run."
/// Run the program once.
pub async fn run(program: &Program, home: &Path, req: RunRequest) -> Outcome {
    let mut cmd = tokio::process::Command::new(&program.path);
    cmd.args(&req.argv)
        .env_clear()
        .envs(base_env(home))
        .envs(program.env.iter().cloned())
        .envs(req.env.iter().cloned())
        .current_dir(home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    let started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Outcome {
                spawn_error: Some(format!("could not start {}: {e}", program.path.display())),
                ..Outcome::default()
            }
        }
    };
    let pid = child.id();
    let mut stdin = child.stdin.take();
    let input = req.stdin;
    let feed = tokio::spawn(async move {
        if let Some(s) = stdin.as_mut() {
            let _ = s.write_all(&input).await;
            let _ = s.shutdown().await;
        }
        drop(stdin);
    });
    let out = tokio::spawn(drain(child.stdout.take().expect("piped stdout")));
    let err = tokio::spawn(drain(child.stderr.take().expect("piped stderr")));
    let status = tokio::time::timeout(req.timeout, child.wait()).await;
    let (status, timed_out) = match status {
        Ok(s) => (s.ok(), false),
        Err(_) => {
            #[cfg(unix)]
            if let Some(pid) = pid {
                kill_group(pid);
            }
            #[cfg(not(unix))]
            let _ = pid;
            let _ = child.kill().await;
            (child.wait().await.ok(), true)
        }
    };
    let duration_ms = started.elapsed().as_millis() as u64;
    // Descendants that kept the pipes open are killed with the group; a pipe held past that
    // is given a short grace, then dropped.
    #[cfg(unix)]
    if let Some(pid) = pid {
        kill_group(pid);
    }
    let grace = Duration::from_secs(2);
    let (stdout, stdout_total) = tokio::time::timeout(grace, out)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let (stderr, stderr_total) = tokio::time::timeout(grace, err)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    feed.abort();
    let (exit_code, signal) = match status {
        Some(s) => {
            #[cfg(unix)]
            let signal = std::os::unix::process::ExitStatusExt::signal(&s);
            #[cfg(not(unix))]
            let signal = None;
            (s.code(), signal)
        }
        None => (None, None),
    };
    Outcome {
        exit_code,
        signal,
        timed_out,
        duration_ms,
        stdout,
        stdout_total,
        stderr,
        stderr_total,
        spawn_error: None,
    }
}

/// The POSIX name of a signal number, where it is one of the standard ones.
pub fn signal_name(signal: i32) -> Option<&'static str> {
    #[cfg(unix)]
    {
        use rustix::process::Signal;
        let named = [
            (Signal::SEGV, "SIGSEGV"),
            (Signal::BUS, "SIGBUS"),
            (Signal::ABORT, "SIGABRT"),
            (Signal::ILL, "SIGILL"),
            (Signal::FPE, "SIGFPE"),
            (Signal::KILL, "SIGKILL"),
            (Signal::TERM, "SIGTERM"),
            (Signal::TRAP, "SIGTRAP"),
            (Signal::SYS, "SIGSYS"),
            (Signal::PIPE, "SIGPIPE"),
        ];
        named
            .iter()
            .find(|(n, _)| n.as_raw() == signal)
            .map(|(_, s)| *s)
    }
    #[cfg(not(unix))]
    {
        let _ = signal;
        None
    }
}

/// Signals that mean the program touched memory it does not own.
pub fn is_memory_fault(signal: i32) -> bool {
    matches!(signal_name(signal), Some("SIGSEGV" | "SIGBUS"))
}

/// The opening line of each sanitizer runtime's report, as the runtimes print it.
static SANITIZER: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"(?m)^(?:==\d+==\s*)?(?:ERROR|WARNING): (AddressSanitizer|LeakSanitizer|ThreadSanitizer|MemorySanitizer|HWAddressSanitizer)\b[^\n]*|^[^\n]*?: runtime error: [^\n]*",
    )
    .unwrap()
});

/// The first sanitizer report on `stderr` that none of the run's own inputs carried, as
/// `(runtime, line)`. A line the program could have echoed from its input is not a report.
pub fn sanitizer_report(stderr: &str, inputs: &[&str]) -> Option<(String, String)> {
    for m in SANITIZER.captures_iter(stderr) {
        let line = m.get(0).map(|l| l.as_str().trim()).unwrap_or_default();
        if line.is_empty() || inputs.iter().any(|i| !i.is_empty() && i.contains(line)) {
            continue;
        }
        // Echoed text is matched on the report's own words too, without the pid prefix.
        let words = line.trim_start_matches(|c: char| c == '=' || c.is_ascii_digit());
        if inputs.iter().any(|i| i.contains(words.trim())) {
            continue;
        }
        let runtime = m
            .get(1)
            .map(|r| r.as_str().to_string())
            .unwrap_or_else(|| "UndefinedBehaviorSanitizer".into());
        return Some((runtime, line.to_string()));
    }
    None
}

/// Lower-case hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Resolve a kit's path inside the home. `None` when it names anything outside it: an
/// absolute path elsewhere, a `..` that climbs out, or a link that leads out.
pub fn resolve_in_home(home: &Path, wanted: &str) -> Option<PathBuf> {
    let p = Path::new(wanted);
    let rel = if p.is_absolute() {
        p.strip_prefix(home).ok()?.to_path_buf()
    } else {
        p.to_path_buf()
    };
    if rel
        .components()
        .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return None;
    }
    let joined = home.join(&rel);
    match joined.canonicalize() {
        Ok(real) => real.starts_with(home).then_some(real),
        // Not there (yet): lexically inside, so it can be reported as absent.
        Err(_) => Some(joined),
    }
}

// @comment -- "cxg.file.read reads only inside the home cxg made for the template, after resolving links, so a kit cannot use it to read the operator's own files; what it returns is what is on disk now, with the mode the program left."
/// Read a file back from the home.
pub fn read_back(home: &Path, wanted: &str) -> Value {
    let Some(path) = resolve_in_home(home, wanted) else {
        return json!({"path": wanted, "exists": false, "refused": true,
            "reason": "cxg.file.read reads only inside the program's home (cxg.program.home)"});
    };
    let shown = path
        .strip_prefix(home)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| wanted.to_string());
    let meta = match std::fs::metadata(&path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => return json!({"path": shown, "exists": false, "reason": "not a regular file"}),
        Err(_) => return json!({"path": shown, "exists": false}),
    };
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => return json!({"path": shown, "exists": true, "error": e.to_string()}),
    };
    #[cfg(unix)]
    let (mode, group_readable, other_readable) = {
        use std::os::unix::fs::PermissionsExt;
        let m = meta.permissions().mode() & 0o7777;
        (
            Some(format!("{m:04o}")),
            Some(m & 0o040 != 0),
            Some(m & 0o004 != 0),
        )
    };
    #[cfg(not(unix))]
    let (mode, group_readable, other_readable): (Option<String>, Option<bool>, Option<bool>) =
        (None, None, None);
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(FILE_CAP)]).into_owned();
    json!({
        "path": shown,
        "exists": true,
        "size": meta.len(),
        "mode": mode,
        "group_readable": group_readable,
        "other_readable": other_readable,
        "sha256": sha256_hex(&bytes),
        "text": text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_dispatch_of_a_kit_gets_a_home_of_its_own() {
        let root = tempfile::TempDir::new().unwrap();
        let names: Vec<String> = (0..3)
            .map(|_| {
                let h = make_home(root.path(), "a/b").unwrap();
                assert!(h.join("tmp").is_dir());
                h.file_name().unwrap().to_string_lossy().into_owned()
            })
            .collect();
        assert_eq!(names, ["a_b", "a_b-2", "a_b-3"]);
    }

    #[test]
    fn a_sanitizer_report_counts_only_when_no_input_carried_it() {
        let report = "==4242==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020\nREAD of size 1";
        let (rt, line) = sanitizer_report(report, &["--name", "AAAA"]).unwrap();
        assert_eq!(rt, "AddressSanitizer");
        assert!(line.contains("heap-buffer-overflow"));
        // The program printed back what it was given: not a report.
        let echoed = "ERROR: AddressSanitizer: heap-buffer-overflow";
        assert_eq!(
            sanitizer_report(
                "==7==ERROR: AddressSanitizer: heap-buffer-overflow\n",
                &[echoed]
            ),
            None
        );
        let ub = "src/a.c:3:9: runtime error: signed integer overflow";
        assert_eq!(
            sanitizer_report(ub, &[]).unwrap().0,
            "UndefinedBehaviorSanitizer"
        );
        assert_eq!(sanitizer_report("all good\n", &[]), None);
    }

    #[test]
    fn a_path_outside_the_home_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().canonicalize().unwrap();
        assert!(resolve_in_home(&home, "../x").is_none());
        assert!(resolve_in_home(&home, "/etc/passwd").is_none());
        assert!(resolve_in_home(&home, ".app/config.json").is_some());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc", home.join("out")).unwrap();
            assert!(resolve_in_home(&home, "out/passwd").is_none());
            assert_eq!(read_back(&home, "out/passwd")["refused"], true);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_read_back_carries_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(home.join(".app")).unwrap();
        let f = home.join(".app/config.json");
        std::fs::write(&f, "{\"token\":\"t\"}").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let v = read_back(&home, ".app/config.json");
        assert_eq!(v["mode"], "0644");
        assert_eq!(v["other_readable"], true);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let v = read_back(&home, ".app/config.json");
        assert_eq!(v["other_readable"], false);
        assert_eq!(v["group_readable"], false);
        assert_eq!(read_back(&home, "nope")["exists"], false);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_run_reports_its_signal_and_a_hang_is_killed_with_its_group() {
        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let sh = Program {
            path: PathBuf::from("/bin/sh"),
            ..Program::default()
        };
        let run1 = run(
            &sh,
            &home,
            RunRequest {
                argv: vec!["-c".into(), "echo $HOME; kill -SEGV $$".into()],
                timeout: Duration::from_secs(5),
                ..RunRequest::default()
            },
        )
        .await;
        assert_eq!(run1.signal.map(is_memory_fault), Some(true), "{run1:?}");
        assert_eq!(
            String::from_utf8_lossy(&run1.stdout).trim(),
            home.to_string_lossy()
        );
        let marker = home.join("child-alive");
        let hang = run(
            &sh,
            &home,
            RunRequest {
                argv: vec![
                    "-c".into(),
                    format!("(sleep 2; touch {}) & sleep 30", marker.display()),
                ],
                timeout: Duration::from_millis(300),
                ..RunRequest::default()
            },
        )
        .await;
        assert!(hang.timed_out, "{hang:?}");
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(!marker.exists(), "a forked child outlived the run");
    }
}
