//! A desktop app built on a Chromium-family runtime (Electron, a WebView2 shell, CEF, NW.js),
//! driven through its own debug protocol, one instance per identity.
//!
//! cxg starts the program target once per identity a kit asks for, with the identity's own
//! app data directory (a copy of it, so the identity's session is never written by the run)
//! and a debug port the OS picks. It reads the DevTools address the runtime prints, finds the
//! app's window, waits for it to load, and then evaluates the kit's expression in that window
//! over the Chrome DevTools Protocol. Whatever the app's own code returns is what cxg received
//! as that identity, so a proof rule reads it the way it reads an HTTP body.
//!
//! @comment -- "The debug port is bound by the app on loopback and only cxg is told its number; the instance runs in its own process group, which cxg kills when the kit ends, so no debug port outlives the kit that opened it."
//! @comment -- "An identity's app data directory is copied, never pointed at: the copy is owner-only, the runtime's own single-instance lock files are left behind, and the run cannot change the session the operator saved."

use super::program::{self, Program};
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

/// How long an instance may take from start to a loaded window.
pub const LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);
/// An evaluation's deadline when the kit names none.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
/// Characters of a returned value kept as received.
pub const VALUE_CAP: usize = 1_000_000;

/// The files Chromium-family runtimes use to claim a data directory for one process. A copy
/// that kept them would defer to a process that no longer exists.
const LOCK_FILES: &[&str] = &[
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
    "lockfile",
    "DevToolsActivePort",
];

static DEVTOOLS_LINE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"DevTools listening on (ws://[^\s]+)").expect("static regex")
});

/// One running instance of the app, as one identity.
#[derive(Debug)]
pub struct Instance {
    child: tokio::process::Child,
    pid: Option<u32>,
    /// The app window's debug socket.
    page: String,
    /// The data directory it runs with.
    pub dir: PathBuf,
    /// The runtime's own temporary directory, removed with the instance.
    _scratch: tempfile::TempDir,
}

impl Instance {
    /// Stop the instance and everything it started.
    pub async fn stop(mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.pid {
            program::kill_group(pid);
        }
        #[cfg(not(unix))]
        let _ = self.pid;
        let _ = self.child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await;
    }
}

/// Copy an identity's app data directory to `dest`, leaving the runtime's lock files behind.
/// The copy is owner-only.
pub fn seed(source: &Path, dest: &Path) -> std::io::Result<()> {
    fn walk(from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            let name = entry.file_name();
            if LOCK_FILES.iter().any(|l| name == *l) {
                continue;
            }
            let kind = entry.file_type()?;
            let target = to.join(&name);
            if kind.is_dir() {
                walk(&entry.path(), &target)?;
            } else if kind.is_file() {
                std::fs::copy(entry.path(), &target)?;
            }
            // A symlink is not followed: it could name anything on the machine.
        }
        Ok(())
    }
    if !source.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{} is not a directory", source.display()),
        ));
    }
    walk(source, dest)?;
    restrict(dest)
}

/// Make `dir` readable by its owner only.
pub fn restrict(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Start the app with `dir` as its data directory and wait for its window to load.
// @comment -- "Only the declared binary is started, with the operator's own arguments: the kit chooses the expression, never the program or its flags. cxg adds only the data directory and a debug port the OS picks."
pub async fn launch(program: &Program, home: &Path, dir: &Path) -> Result<Instance, String> {
    // @comment -- "a Chromium runtime keeps its single-instance socket under TMPDIR, and a Unix socket path is capped near 104 bytes, so a long program home would crash the app before it starts. It gets a short owner-only directory of its own, removed when the instance stops"
    let scratch = short_scratch()
        .map_err(|e| format!("could not make a temporary directory for the app: {e}"))?;
    let tmp = scratch.path().to_string_lossy().into_owned();
    let mut cmd = tokio::process::Command::new(&program.path);
    cmd.args(&program.argv)
        .arg("--remote-debugging-port=0")
        .arg(format!("--user-data-dir={}", dir.display()))
        .env_clear()
        .envs(program::base_env(home))
        .envs(["TMPDIR", "TEMP", "TMP"].map(|k| (k, tmp.as_str())))
        .envs(program.env.iter().cloned())
        .current_dir(home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not start {}: {e}", program.path.display()))?;
    let pid = child.id();
    let stop = |mut child: tokio::process::Child| async move {
        #[cfg(unix)]
        if let Some(pid) = pid {
            program::kill_group(pid);
        }
        let _ = child.kill().await;
    };
    let deadline = Instant::now() + LAUNCH_TIMEOUT;
    let stderr = child.stderr.take().expect("piped stderr");
    let (tx, rx) = tokio::sync::oneshot::channel::<String>();
    // The runtime prints its DevTools address on stderr; the rest of stderr is drained so the
    // app never blocks on a full pipe, into a log beside its data directory. The log stays on
    // this machine and out of every record: an app may print what its data directory holds.
    let log_path = stderr_log(dir);
    let mut log = std::fs::File::create(&log_path).ok();
    tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        let mut tx = Some(tx);
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(f) = log.as_mut() {
                use std::io::Write;
                let _ = writeln!(f, "{line}");
            }
            if let Some(m) = DEVTOOLS_LINE.captures(&line) {
                if let Some(tx) = tx.take() {
                    let _ = tx.send(m[1].to_string());
                }
            }
        }
    });
    let browser = match tokio::time::timeout_at(deadline.into(), rx).await {
        Ok(Ok(url)) => url,
        _ => {
            let note = match child.try_wait() {
                Ok(Some(status)) => format!("it exited ({status}) first"),
                _ => format!("none within {}s", LAUNCH_TIMEOUT.as_secs()),
            };
            stop(child).await;
            return Err(format!(
                "{} printed no DevTools address ({note}); it must be a Chromium-family app that takes --remote-debugging-port and --user-data-dir (its stderr is in {})",
                program.path.display(),
                log_path.display()
            ));
        }
    };
    let Some(origin) = devtools_origin(&browser) else {
        stop(child).await;
        return Err(format!(
            "the DevTools address {browser} is not on this machine"
        ));
    };
    let mut last = String::from("no window listed");
    let page = loop {
        if let Some(page) = first_page(&origin).await {
            match ready(&page).await {
                Ok(()) => break page,
                Err(why) => last = why,
            }
        }
        if Instant::now() >= deadline {
            stop(child).await;
            return Err(format!(
                "the app opened no window that finished loading within {}s ({last})",
                LAUNCH_TIMEOUT.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    Ok(Instance {
        child,
        pid,
        page,
        dir: dir.to_path_buf(),
        _scratch: scratch,
    })
}

/// A short, owner-only temporary directory: under `/tmp` where there is one, since the
/// platform's own temporary directory can itself be long (macOS's is about fifty bytes).
fn short_scratch() -> std::io::Result<tempfile::TempDir> {
    let base = Path::new("/tmp");
    let base = if cfg!(unix) && base.is_dir() {
        base.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    tempfile::Builder::new().prefix("cxg-app-").tempdir_in(base)
}

/// Where the app's stderr goes: beside its data directory, in the kit's program home.
pub fn stderr_log(dir: &Path) -> PathBuf {
    let mut name = dir.file_name().unwrap_or_default().to_os_string();
    name.push(".stderr.log");
    dir.with_file_name(name)
}

/// `host:port` of a DevTools address, when the host is this machine.
fn devtools_origin(ws_url: &str) -> Option<String> {
    let url = url::Url::parse(ws_url).ok()?;
    let host = url.host_str()?;
    let port = url.port()?;
    let local = matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1");
    local.then(|| format!("{host}:{port}"))
}

/// The first app window the runtime lists.
async fn first_page(origin: &str) -> Option<String> {
    let mut stream = tokio::net::TcpStream::connect(origin).await.ok()?;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let request = format!("GET /json/list HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.ok()?;
    // The runtime keeps the connection open whatever the request says, so the answer ends
    // where its Content-Length says, not where the socket closes.
    let read = async {
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            if let Some(body) = complete_body(&raw) {
                return Some(body.to_vec());
            }
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return complete_body(&raw).map(<[u8]>::to_vec);
            }
            raw.extend_from_slice(&chunk[..n]);
        }
    };
    let body = tokio::time::timeout(Duration::from_secs(3), read)
        .await
        .ok()??;
    let targets: Value = serde_json::from_slice(&body).ok()?;
    targets.as_array()?.iter().find_map(|t| {
        let url = t["url"].as_str().unwrap_or_default();
        (t["type"] == "page" && !url.starts_with("devtools://"))
            .then(|| t["webSocketDebuggerUrl"].as_str().map(str::to_string))
            .flatten()
    })
}

/// The body of an HTTP answer in `raw`, once all of it has arrived.
fn complete_body(raw: &[u8]) -> Option<&[u8]> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let length: usize = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())
            .flatten()
    })?;
    raw.get(end + 4..end + 4 + length)
}

/// Whether the window has finished loading. A new window starts on `about:blank`, whose
/// empty document is already `complete` before the app's own page has been navigated to,
/// so a window still showing it has not loaded yet: an evaluation run then lands in the
/// blank document, or in the one that replaces it mid-call, and the app's code is absent.
async fn ready(page: &str) -> Result<(), String> {
    const STATE: &str = "location.href === 'about:blank' ? 'blank' : document.readyState";
    match cdp_evaluate(page, STATE, Duration::from_secs(3)).await {
        Ok(Evaluated::Value(v)) if v == "complete" => Ok(()),
        Ok(Evaluated::Value(v)) => Err(format!("the window is {}", value_text(&v))),
        Ok(Evaluated::Threw(e)) => Err(e),
        Err(e) => Err(e),
    }
}

/// What one evaluation gave back.
#[derive(Debug)]
pub enum Evaluated {
    /// The expression's value (a promise's, once settled), as JSON.
    Value(Value),
    /// The app's own code threw, or its promise rejected.
    Threw(String),
}

/// Evaluate `expression` in the window over the DevTools Protocol, awaiting a promise.
/// `Err` is cxg's own failure: the socket, the protocol or the deadline.
pub async fn cdp_evaluate(
    page: &str,
    expression: &str,
    timeout: Duration,
) -> Result<Evaluated, String> {
    let work = async {
        let url = url::Url::parse(page).map_err(|e| format!("bad debug address: {e}"))?;
        let origin = format!(
            "{}:{}",
            url.host_str().unwrap_or("127.0.0.1"),
            url.port().unwrap_or(80)
        );
        let stream = tokio::net::TcpStream::connect(&origin)
            .await
            .map_err(|e| format!("debug port {origin}: {e}"))?;
        let request = page
            .into_client_request()
            .map_err(|e| format!("bad debug address: {e}"))?;
        let (mut socket, _) = tokio_tungstenite::client_async(request, stream)
            .await
            .map_err(|e| format!("debug socket: {e}"))?;
        let call = json!({"id": 1, "method": "Runtime.evaluate", "params": {
            "expression": expression, "awaitPromise": true, "returnByValue": true,
            "userGesture": true}});
        socket
            .send(Message::Text(call.to_string().into()))
            .await
            .map_err(|e| format!("debug socket: {e}"))?;
        while let Some(message) = socket.next().await {
            let message = message.map_err(|e| format!("debug socket: {e}"))?;
            let Message::Text(text) = message else {
                continue;
            };
            let reply: Value = match serde_json::from_str(text.as_str()) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if reply["id"] != 1 {
                continue;
            }
            let _ = socket.close(None).await;
            if let Some(error) = reply.get("error") {
                return Err(format!(
                    "the debug protocol refused the call: {}",
                    error["message"].as_str().unwrap_or("unknown error")
                ));
            }
            let result = &reply["result"];
            if let Some(details) = result.get("exceptionDetails") {
                let text = details["exception"]["description"]
                    .as_str()
                    .or_else(|| details["text"].as_str())
                    .unwrap_or("the app threw")
                    .to_string();
                return Ok(Evaluated::Threw(text));
            }
            return Ok(Evaluated::Value(
                result["result"]
                    .get("value")
                    .cloned()
                    .unwrap_or(Value::Null),
            ));
        }
        Err("the debug socket closed before the app answered".into())
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(r) => r,
        Err(_) => Err(format!(
            "the app did not answer within {}ms",
            timeout.as_millis()
        )),
    }
}

impl Instance {
    /// Evaluate in this instance's window.
    pub async fn evaluate(&self, expression: &str, timeout: Duration) -> Result<Evaluated, String> {
        cdp_evaluate(&self.page, expression, timeout).await
    }
}

/// The text a returned value counts as: a string as itself, anything else as JSON.
pub fn value_text(value: &Value) -> String {
    let text = match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    text.chars().take(VALUE_CAP).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_local_devtools_address_is_used() {
        assert_eq!(
            devtools_origin("ws://127.0.0.1:41234/devtools/browser/x").as_deref(),
            Some("127.0.0.1:41234")
        );
        assert_eq!(
            devtools_origin("ws://10.0.0.5:9222/devtools/browser/x"),
            None
        );
        assert_eq!(devtools_origin("not a url"), None);
        let line = "DevTools listening on ws://127.0.0.1:9333/devtools/browser/4482e3b5";
        assert_eq!(
            &DEVTOOLS_LINE.captures(line).unwrap()[1],
            "ws://127.0.0.1:9333/devtools/browser/4482e3b5"
        );
    }

    #[test]
    fn a_seeded_copy_leaves_the_lock_files_behind_and_is_owner_only() {
        let src = tempfile::TempDir::new().unwrap();
        std::fs::write(src.path().join("session"), "s").unwrap();
        std::fs::write(src.path().join("SingletonLock"), "x").unwrap();
        std::fs::create_dir_all(src.path().join("Default")).unwrap();
        std::fs::write(src.path().join("Default/Cookies"), "c").unwrap();
        let dest = tempfile::TempDir::new().unwrap();
        let to = dest.path().join("copy");
        seed(src.path(), &to).unwrap();
        assert!(to.join("session").exists());
        assert!(to.join("Default/Cookies").exists());
        assert!(!to.join("SingletonLock").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&to).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        assert!(seed(&src.path().join("missing"), &dest.path().join("x")).is_err());
    }

    #[test]
    fn a_listing_ends_at_its_content_length() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length:4\r\n\r\n";
        let mut raw = head.to_vec();
        raw.extend_from_slice(b"[1]");
        assert_eq!(complete_body(&raw), None);
        raw.extend_from_slice(b" tail");
        assert_eq!(complete_body(&raw), Some(&b"[1] "[..]));
        assert_eq!(complete_body(b"HTTP/1.1 200 OK\r\n\r\n[]"), None);
    }

    #[test]
    fn a_value_counts_as_its_text() {
        assert_eq!(value_text(&json!("owner=alice")), "owner=alice");
        assert_eq!(value_text(&json!({"a": 1})), r#"{"a":1}"#);
        assert_eq!(value_text(&Value::Null), "");
    }
}
