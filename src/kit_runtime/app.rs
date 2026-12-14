//! A desktop app built on a Chromium-family runtime (Electron, a WebView2 shell, CEF, NW.js)
//! or on WebKitGTK (Tauri on Linux, any GTK app with a WebKit view), driven through its own
//! debug protocol, one instance per identity.
//!
//! Which engine an app uses is read from the libraries its binary links: one that links
//! WebKitGTK is started with WebKit's remote inspector on a loopback port the run chose and
//! with HOME and the XDG base directories on the identity's copy; any other is started as a
//! Chromium runtime. Both are asked the same way, an expression evaluated in the app's window.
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

use super::android;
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

/// Variables a window needs to reach the operator's display, passed through when set. They
/// name a display server, never a credential.
const DISPLAY_VARS: &[&str] = &["DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"];

/// How cxg reaches an app's window.
#[derive(Debug, Clone)]
enum Window {
    /// A Chromium-family runtime's DevTools socket for the window.
    Cdp(String),
    /// WebKitGTK's remote inspector: one connection to the page, kept for the instance's life.
    WebKit(Inspector),
}

/// A connection to WebKit's remote inspector for one page, opened once and reused. The
/// inspector serves one frontend per page: a connection opened while a closed one is still
/// being torn down is announced nothing and answers nothing, so cxg keeps the one it has.
// @comment -- "one inspector connection per instance, reused for every evaluation; a connection that failed or ran out of time is dropped and opened again on the next call"
#[derive(Clone)]
struct Inspector {
    /// `ws://…/socket/<c>/<t>/WebPage`.
    url: String,
    link: std::sync::Arc<tokio::sync::Mutex<Option<InspectorLink>>>,
}

impl std::fmt::Debug for Inspector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inspector").field("url", &self.url).finish()
    }
}

impl Inspector {
    fn new(url: String) -> Self {
        Inspector {
            url,
            link: Default::default(),
        }
    }
}

/// The open connection: the socket, the page target its commands go to, the next command id.
struct InspectorLink {
    socket: DebugSocket,
    target: String,
    next: u64,
}

/// The engine a desktop app draws its window with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// Electron, CEF, NW.js, a WebView2 shell: takes `--remote-debugging-port`.
    Chromium,
    /// WebKitGTK (Tauri on Linux): opens WebKit's remote inspector when asked by environment.
    WebKitGtk,
}

/// The engine `path` uses, read from the shared libraries its ELF binary links. A binary that
/// links WebKitGTK is a WebKit app; anything else (including a script that starts the app) is
/// taken to be a Chromium runtime, which is what it must be for `--remote-debugging-port`.
// @comment -- "the decision reads the ELF dynamic section (DT_NEEDED), never the file's bytes: a binary that merely names a library in a string is not linked against it"
pub fn engine(path: &Path) -> Engine {
    let Ok(data) = std::fs::read(path) else {
        return Engine::Chromium;
    };
    let webkit = needed_libraries(&data)
        .iter()
        .any(|lib| lib.starts_with("libwebkit2gtk-") || lib.starts_with("libwebkitgtk-"));
    if webkit {
        Engine::WebKitGtk
    } else {
        Engine::Chromium
    }
}

/// The libraries an ELF binary declares it needs (`DT_NEEDED`); empty for anything else.
fn needed_libraries(data: &[u8]) -> Vec<String> {
    use object::read::elf::{Dyn, FileHeader};
    fn read<Elf: FileHeader<Endian = object::Endianness>>(data: &[u8]) -> Option<Vec<String>> {
        let header = Elf::parse(data).ok()?;
        let endian = header.endian().ok()?;
        let sections = header.sections(endian, data).ok()?;
        let (dynamic, index) = sections.dynamic(endian, data).ok()??;
        let strings = sections.strings(endian, data, index).ok()?;
        Some(
            dynamic
                .iter()
                .filter(|d| d.tag32(endian) == Some(object::elf::DT_NEEDED))
                .filter_map(|d| d.string(endian, strings).ok())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect(),
        )
    }
    match object::FileKind::parse(data) {
        Ok(object::FileKind::Elf64) => read::<object::elf::FileHeader64<object::Endianness>>(data),
        Ok(object::FileKind::Elf32) => read::<object::elf::FileHeader32<object::Endianness>>(data),
        _ => None,
    }
    .unwrap_or_default()
}

/// The operator's display variables that are set.
fn display_env() -> Vec<(String, String)> {
    DISPLAY_VARS
        .iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v)))
        .collect()
}

/// One running instance of the app, as one identity.
#[derive(Debug)]
pub struct Instance {
    /// The local process cxg started; `None` for an app on an Android device.
    child: Option<tokio::process::Child>,
    pid: Option<u32>,
    /// The app window's debug socket.
    window: Window,
    /// The data directory it runs with.
    pub dir: PathBuf,
    /// The runtime's own temporary directory, removed with the instance.
    _scratch: Option<tempfile::TempDir>,
    /// An Android app: the app, the local port its devtools socket is forwarded to, and how
    /// its data was written.
    android: Option<(android::App, u16, android::SeededVia)>,
}

impl Instance {
    /// Stop the instance and everything it started.
    pub async fn stop(mut self) {
        if let Some((app, port, _)) = self.android.take() {
            app.device.unforward(port).await;
            let _ = app.device.force_stop(&app.package).await;
            return;
        }
        #[cfg(unix)]
        if let Some(pid) = self.pid {
            program::kill_group(pid);
        }
        #[cfg(not(unix))]
        let _ = self.pid;
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
        }
    }

    /// How an Android app's data was written for this identity (`run-as` or `root`).
    pub fn seeded_via(&self) -> Option<&'static str> {
        self.android.as_ref().map(|(_, _, via)| via.as_str())
    }
}

/// Start an Android app as the identity whose copy is `dir`: stop it, replace its private data
/// with that copy, start its launcher activity, forward the WebView devtools socket of the
/// process that started, and wait for the window to load.
// @comment -- "the identity's copy is streamed into the app's own data directory with the authority the lease found (run-as, or root on a debuggable image) and nowhere else on the device; the forward is bound to 127.0.0.1 and removed, and the app stopped, when the instance stops"
pub async fn launch_android(
    app: &android::App,
    via: android::SeededVia,
    dir: &Path,
) -> Result<Instance, String> {
    let deadline = Instant::now() + LAUNCH_TIMEOUT;
    let device = &app.device;
    device.force_stop(&app.package).await?;
    let tar = android::pack(dir).map_err(|e| format!("could not read {}: {e}", dir.display()))?;
    device.restore(&app.package, via, &tar).await?;
    let (pid, port) = device.start(&app.package, deadline).await?;
    let fail = |why: String| async move {
        device.unforward(port).await;
        let _ = device.force_stop(&app.package).await;
        Err(why)
    };
    let origin = format!("127.0.0.1:{port}");
    let mut last = String::from("no window listed");
    let page = loop {
        if let Some(page) = first_page(&origin).await {
            match ready(&Window::Cdp(page.clone())).await {
                Ok(()) => break page,
                Err(why) => last = why,
            }
        }
        if Instant::now() >= deadline {
            return fail(format!(
                "{} (pid {pid}) opened no WebView page that finished loading within {}s ({last})",
                app.package,
                LAUNCH_TIMEOUT.as_secs()
            ))
            .await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    Ok(Instance {
        child: None,
        pid: None,
        window: Window::Cdp(page),
        dir: dir.to_path_buf(),
        _scratch: None,
        android: Some((app.clone(), port, via)),
    })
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
// @comment -- "Only the declared binary is started, with the operator's own arguments: the kit chooses the expression, never the program or its flags. cxg adds only the data directory and a debug port on this machine."
pub async fn launch(program: &Program, home: &Path, dir: &Path) -> Result<Instance, String> {
    match engine(&program.path) {
        Engine::WebKitGtk => launch_webkit(program, home, dir).await,
        Engine::Chromium => launch_chromium(program, home, dir).await,
    }
}

/// Drain the app's stderr into a log beside its data directory, so it never blocks on a full
/// pipe, handing the first DevTools address it prints to `devtools` when asked. The log stays
/// on this machine and out of every record: an app may print what its data directory holds.
fn drain_stderr(
    stderr: tokio::process::ChildStderr,
    log_path: &Path,
    devtools: Option<tokio::sync::oneshot::Sender<String>>,
) {
    let mut log = std::fs::File::create(log_path).ok();
    tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        let mut tx = devtools;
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
}

/// A port on this machine that nothing listens on now, for a runtime that must be told one.
fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

/// Start a WebKitGTK app with WebKit's remote inspector on a loopback port and the identity's
/// copy as its HOME and XDG base directories, and wait for its page to finish loading.
// @comment -- "the inspector is bound to 127.0.0.1 on a port cxg chose, set after the operator's own --target-env so nothing the run declares can move it off this machine; the instance runs in its own process group, killed when the kit ends"
// @comment -- "the identity's copy is the app's XDG data and config home: a Tauri app keeps its session in <XDG_DATA_HOME>/<identifier>, so the directory a profile names is the one that holds that folder"
async fn launch_webkit(program: &Program, home: &Path, dir: &Path) -> Result<Instance, String> {
    let scratch = short_scratch()
        .map_err(|e| format!("could not make a temporary directory for the app: {e}"))?;
    let tmp = scratch.path().to_string_lossy().into_owned();
    let port = free_port().map_err(|e| format!("could not pick a port for the inspector: {e}"))?;
    let origin = format!("127.0.0.1:{port}");
    let data = dir.to_string_lossy().into_owned();
    let under = |rel: &str| dir.join(rel).to_string_lossy().into_owned();
    let mut cmd = tokio::process::Command::new(&program.path);
    cmd.args(&program.argv)
        .env_clear()
        .envs(program::base_env(home))
        .envs(display_env())
        .envs(["HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME"].map(|k| (k, data.as_str())))
        .env("XDG_CACHE_HOME", under(".cache"))
        .env("XDG_STATE_HOME", under(".state"))
        .envs(["TMPDIR", "TEMP", "TMP"].map(|k| (k, tmp.as_str())))
        .envs(program.env.iter().cloned())
        .env("WEBKIT_INSPECTOR_HTTP_SERVER", &origin)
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
    let log_path = stderr_log(dir);
    drain_stderr(child.stderr.take().expect("piped stderr"), &log_path, None);
    let stop = |mut child: tokio::process::Child| async move {
        #[cfg(unix)]
        if let Some(pid) = pid {
            program::kill_group(pid);
        }
        let _ = child.kill().await;
    };
    let deadline = Instant::now() + LAUNCH_TIMEOUT;
    let mut last = String::from("the inspector listed no page");
    let mut inspector: Option<Inspector> = None;
    let socket = loop {
        if let Ok(Some(status)) = child.try_wait() {
            let display = if display_env().iter().any(|(k, _)| k != "XDG_RUNTIME_DIR") {
                ""
            } else {
                "; a WebKit app draws a window, and no DISPLAY or WAYLAND_DISPLAY is set"
            };
            stop(child).await;
            return Err(format!(
                "{} exited ({status}) before its window loaded{display} (its stderr is in {})",
                program.path.display(),
                log_path.display()
            ));
        }
        if inspector.is_none() {
            inspector = webkit_page(&origin).await.map(Inspector::new);
        }
        if let Some(window) = &inspector {
            match ready(&Window::WebKit(window.clone())).await {
                Ok(()) => break window.clone(),
                Err(why) => last = why,
            }
        }
        if Instant::now() >= deadline {
            stop(child).await;
            return Err(format!(
                "the app opened no window that finished loading within {}s ({last}; its stderr is in {})",
                LAUNCH_TIMEOUT.as_secs(),
                log_path.display()
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    Ok(Instance {
        child: Some(child),
        pid,
        window: Window::WebKit(socket),
        dir: dir.to_path_buf(),
        _scratch: Some(scratch),
        android: None,
    })
}

/// Start a Chromium-family app with a DevTools port and `dir` as its user data directory.
async fn launch_chromium(program: &Program, home: &Path, dir: &Path) -> Result<Instance, String> {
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
        .envs(display_env())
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
    // The runtime prints its DevTools address on stderr.
    let (tx, rx) = tokio::sync::oneshot::channel::<String>();
    let log_path = stderr_log(dir);
    drain_stderr(
        child.stderr.take().expect("piped stderr"),
        &log_path,
        Some(tx),
    );
    let browser = match tokio::time::timeout_at(deadline.into(), rx).await {
        Ok(Ok(url)) => url,
        _ => {
            let note = match child.try_wait() {
                Ok(Some(status)) => format!("it exited ({status}) first"),
                _ => format!("none within {}s", LAUNCH_TIMEOUT.as_secs()),
            };
            stop(child).await;
            return Err(format!(
                "{} printed no DevTools address ({note}); it must be a Chromium-family app that takes --remote-debugging-port and --user-data-dir, or a binary that links WebKitGTK (its stderr is in {})",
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
            match ready(&Window::Cdp(page.clone())).await {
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
        child: Some(child),
        pid,
        window: Window::Cdp(page),
        dir: dir.to_path_buf(),
        _scratch: Some(scratch),
        android: None,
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
    let body = http_get(origin, "/json/list").await?;
    pick_page(&serde_json::from_slice(&body).ok()?)
}

/// The window to drive from a `/json/list`: the first page on screen, where the runtime says
/// which are (an Android WebView describes each page as `{"attached":…,"visible":…}`), else
/// the first page. A DevTools window of the runtime's own is never one.
// @comment -- "an Android app can hold several WebViews; the one attached and visible is the screen the user sees, and a desktop runtime that describes none falls back to its first page as before"
fn pick_page(targets: &Value) -> Option<String> {
    let pages: Vec<&Value> = targets
        .as_array()?
        .iter()
        .filter(|t| {
            t["type"] == "page"
                && !t["url"]
                    .as_str()
                    .unwrap_or_default()
                    .starts_with("devtools://")
                && t["webSocketDebuggerUrl"].is_string()
        })
        .collect();
    let on_screen = |t: &&&Value| {
        t["description"]
            .as_str()
            .and_then(|d| serde_json::from_str::<Value>(d).ok())
            .is_some_and(|d| d["attached"] == true && d["visible"] == true)
    };
    pages
        .iter()
        .find(on_screen)
        .or(pages.first())
        .and_then(|t| t["webSocketDebuggerUrl"].as_str().map(str::to_string))
}

static WEBKIT_PAGE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"/socket/(\d+)/(\d+)/WebPage").expect("static regex"));

/// The page socket WebKit's inspector lists first on its target page, at `origin`.
async fn webkit_page(origin: &str) -> Option<String> {
    let body = http_get(origin, "/").await?;
    webkit_socket(origin, &String::from_utf8_lossy(&body))
}

/// The first page socket in WebKit's target listing, an HTML page with an Inspect button per
/// target whose script names `/socket/<connection>/<target>/WebPage`.
fn webkit_socket(origin: &str, listing: &str) -> Option<String> {
    let m = WEBKIT_PAGE.captures(listing)?;
    Some(format!("ws://{origin}/socket/{}/{}/WebPage", &m[1], &m[2]))
}

/// A GET to a debug port on this machine: the answer's body, read to its Content-Length.
async fn http_get(origin: &str, path: &str) -> Option<Vec<u8>> {
    let mut stream = tokio::net::TcpStream::connect(origin).await.ok()?;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let request = format!("GET {path} HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n");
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
    tokio::time::timeout(Duration::from_secs(3), read)
        .await
        .ok()?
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
async fn ready(window: &Window) -> Result<(), String> {
    const STATE: &str = "location.href === 'about:blank' ? 'blank' : document.readyState";
    match evaluate_in(window, STATE, Duration::from_secs(3)).await {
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

/// Evaluate in a window, by its engine's protocol.
async fn evaluate_in(
    window: &Window,
    expression: &str,
    timeout: Duration,
) -> Result<Evaluated, String> {
    match window {
        Window::Cdp(page) => cdp_evaluate(page, expression, timeout).await,
        Window::WebKit(inspector) => webkit_evaluate(inspector, expression, timeout).await,
    }
}

/// Open a WebSocket to a debug socket on this machine.
async fn debug_socket(address: &str) -> Result<DebugSocket, String> {
    let url = url::Url::parse(address).map_err(|e| format!("bad debug address: {e}"))?;
    let origin = format!(
        "{}:{}",
        url.host_str().unwrap_or("127.0.0.1"),
        url.port().unwrap_or(80)
    );
    let stream = tokio::net::TcpStream::connect(&origin)
        .await
        .map_err(|e| format!("debug port {origin}: {e}"))?;
    let request = address
        .into_client_request()
        .map_err(|e| format!("bad debug address: {e}"))?;
    let (socket, _) = tokio_tungstenite::client_async(request, stream)
        .await
        .map_err(|e| format!("debug socket: {e}"))?;
    Ok(socket)
}

/// What to do with one WebKit inspector reply to an evaluation step.
#[derive(Debug, PartialEq)]
enum WebKitStep {
    /// The evaluation is over.
    Done(Result<Evaluated, String>),
    /// Ask again: a promise to await, or an object to read by value.
    Then(&'static str, Value),
}

impl PartialEq for Evaluated {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Evaluated::Value(a), Evaluated::Value(b)) => a == b,
            (Evaluated::Threw(a), Evaluated::Threw(b)) => a == b,
            _ => false,
        }
    }
}

/// Read one reply of WebKit's `Runtime` domain. WebKit's `Runtime.evaluate` cannot await a
/// promise, so the first step evaluates by reference: a promise is then awaited, any other
/// object read back by value, and a primitive is the answer itself.
fn webkit_step(reply: &Value, first: bool) -> WebKitStep {
    if let Some(error) = reply.get("error") {
        return WebKitStep::Done(Err(format!(
            "the debug protocol refused the call: {}",
            error["message"].as_str().unwrap_or("unknown error")
        )));
    }
    let outcome = &reply["result"];
    let object = &outcome["result"];
    if outcome["wasThrown"] == true {
        let text = object["description"]
            .as_str()
            .map(str::to_string)
            .or_else(|| object.get("value").map(value_text))
            .unwrap_or_else(|| "the app threw".into());
        return WebKitStep::Done(Ok(Evaluated::Threw(text)));
    }
    if first {
        if let Some(id) = object["objectId"].as_str() {
            return if object["className"] == "Promise" {
                WebKitStep::Then(
                    "Runtime.awaitPromise",
                    json!({"promiseObjectId": id, "returnByValue": true}),
                )
            } else {
                WebKitStep::Then(
                    "Runtime.callFunctionOn",
                    json!({"objectId": id, "functionDeclaration": "function() { return this; }",
                        "returnByValue": true}),
                )
            };
        }
    }
    WebKitStep::Done(Ok(Evaluated::Value(
        object.get("value").cloned().unwrap_or(Value::Null),
    )))
}

type DebugSocket = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

/// The next JSON text message on a debug socket.
async fn next_json(socket: &mut DebugSocket) -> Result<Value, String> {
    loop {
        let message = socket
            .next()
            .await
            .ok_or("the debug socket closed before the app answered")?
            .map_err(|e| format!("debug socket: {e}"))?;
        if let Message::Text(text) = message {
            if let Ok(v) = serde_json::from_str::<Value>(text.as_str()) {
                return Ok(v);
            }
        }
    }
}

/// Evaluate `expression` in a WebKitGTK page over WebKit's remote inspector protocol. The
/// inspector first announces the page as a target; every command is sent to that target,
/// wrapped in `Target.sendMessageToTarget`, and its answer comes back wrapped the same way.
/// `Err` is cxg's own failure: the socket, the protocol or the deadline.
async fn webkit_evaluate(
    inspector: &Inspector,
    expression: &str,
    timeout: Duration,
) -> Result<Evaluated, String> {
    let mut held = inspector.link.lock().await;
    let work = async {
        if held.is_none() {
            *held = Some(webkit_connect(&inspector.url).await.map_err(Lost)?);
        }
        let link = held.as_mut().expect("connected above");
        let mut step: (&str, Value) = (
            "Runtime.evaluate",
            json!({"expression": expression, "returnByValue": false, "emulateUserGesture": true}),
        );
        for first in [true, false] {
            let reply = webkit_call(link, step.0, &step.1).await?;
            match webkit_step(&reply, first) {
                WebKitStep::Done(done) => return Ok(done),
                WebKitStep::Then(method, params) => step = (method, params),
            }
        }
        Ok(Err(
            "the app gave no value after its promise or object was read".into(),
        ))
    };
    let outcome = match tokio::time::timeout(timeout, work).await {
        Ok(Ok(done)) => return done,
        Ok(Err(Lost(why))) => Err(why),
        Err(_) => Err(format!(
            "the app did not answer within {}ms",
            timeout.as_millis()
        )),
    };
    // The connection may be half-way through an exchange: drop it, and open a new one next time.
    if let Some(mut link) = held.take() {
        let _ = link.socket.close(None).await;
    }
    outcome
}

/// The connection itself failed, as opposed to the app answering with an error.
struct Lost(String);

/// Open the inspector socket and wait for it to announce the page.
async fn webkit_connect(url: &str) -> Result<InspectorLink, String> {
    let mut socket = debug_socket(url).await?;
    loop {
        let m = next_json(&mut socket).await?;
        let info = &m["params"]["targetInfo"];
        if m["method"] == "Target.targetCreated" && info["type"] == "page" {
            let target = info["targetId"].as_str().unwrap_or_default().to_string();
            return Ok(InspectorLink {
                socket,
                target,
                next: 0,
            });
        }
    }
}

/// Send one command to the page and read its reply, following the page when WebKit swaps it
/// for a new target (a navigation that commits a provisional page).
async fn webkit_call(
    link: &mut InspectorLink,
    method: &str,
    params: &Value,
) -> Result<Value, Lost> {
    link.next += 1;
    let n = link.next;
    let inner = json!({"id": n, "method": method, "params": params}).to_string();
    let outer = json!({"id": n, "method": "Target.sendMessageToTarget",
        "params": {"targetId": link.target, "message": inner}});
    link.socket
        .send(Message::Text(outer.to_string().into()))
        .await
        .map_err(|e| Lost(format!("debug socket: {e}")))?;
    loop {
        let m = next_json(&mut link.socket).await.map_err(Lost)?;
        if m["id"] == n && m.get("error").is_some() {
            return Ok(m);
        }
        match m["method"].as_str() {
            Some("Target.didCommitProvisionalTarget") => {
                if let Some(new) = m["params"]["newTargetId"].as_str() {
                    link.target = new.to_string();
                }
            }
            Some("Target.targetDestroyed") if m["params"]["targetId"] == link.target.as_str() => {
                return Err(Lost("the page closed before it answered".into()));
            }
            Some("Target.dispatchMessageFromTarget") => {
                let Some(text) = m["params"]["message"].as_str() else {
                    continue;
                };
                let Ok(r) = serde_json::from_str::<Value>(text) else {
                    continue;
                };
                if r["id"] == n {
                    return Ok(r);
                }
            }
            _ => {}
        }
    }
}

impl Instance {
    /// Evaluate in this instance's window.
    pub async fn evaluate(&self, expression: &str, timeout: Duration) -> Result<Evaluated, String> {
        evaluate_in(&self.window, expression, timeout).await
    }

    /// The protocol this instance is asked over: `cdp` or `webkit`.
    pub fn via(&self) -> &'static str {
        match self.window {
            Window::Cdp(_) => "cdp",
            Window::WebKit(_) => "webkit",
        }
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
    fn a_binary_that_names_webkit_without_linking_it_is_not_a_webkit_app() {
        // This test binary carries "libwebkit2gtk-" as a string literal in `engine` itself.
        let me = std::env::current_exe().unwrap();
        assert!(std::fs::read(&me)
            .unwrap()
            .windows(14)
            .any(|w| w == b"libwebkit2gtk-"));
        assert_eq!(engine(&me), Engine::Chromium);
        let dir = tempfile::TempDir::new().unwrap();
        let script = dir.path().join("start.sh");
        std::fs::write(&script, "#!/bin/sh\n# libwebkit2gtk-4.1.so.0\nexec app\n").unwrap();
        assert_eq!(engine(&script), Engine::Chromium);
        assert_eq!(engine(&dir.path().join("missing")), Engine::Chromium);
        // A real ELF's needed list is read: this binary links the C library.
        #[cfg(target_os = "linux")]
        assert!(needed_libraries(&std::fs::read(&me).unwrap())
            .iter()
            .any(|l| l.starts_with("libc.")));
    }

    #[test]
    fn the_page_socket_is_read_from_webkits_target_listing() {
        let listing = r#"<html><script>function inspect(url) { new WebSocket('ws://' + window.location.host + url); }</script>
            <td><input type="button" value="Inspect" onclick="window.open('/socket/1/1/WebPage', '_blank')"></td></html>"#;
        assert_eq!(
            webkit_socket("127.0.0.1:4100", listing).as_deref(),
            Some("ws://127.0.0.1:4100/socket/1/1/WebPage")
        );
        assert_eq!(
            webkit_socket("127.0.0.1:4100", "<html>no targets</html>"),
            None
        );
        assert_eq!(
            webkit_socket("127.0.0.1:4100", "/socket/2/7/WebPage /socket/1/1/WebPage").as_deref(),
            Some("ws://127.0.0.1:4100/socket/2/7/WebPage")
        );
    }

    #[test]
    fn webkit_replies_are_read_step_by_step() {
        // A primitive is the answer itself.
        let string = json!({"id": 1, "result": {"result": {"type": "string", "value": "owner=alice"}, "wasThrown": false}});
        assert_eq!(
            webkit_step(&string, true),
            WebKitStep::Done(Ok(Evaluated::Value(json!("owner=alice"))))
        );
        // A throw is the app's answer, not cxg's failure.
        let threw = json!({"id": 1, "result": {"result": {"type": "object", "objectId": "{\"injectedScriptId\":1,\"id\":2}", "className": "Error", "description": "Error: denied"}, "wasThrown": true}});
        assert_eq!(
            webkit_step(&threw, true),
            WebKitStep::Done(Ok(Evaluated::Threw("Error: denied".into())))
        );
        // A promise is awaited by its object id.
        let promise = json!({"id": 1, "result": {"result": {"type": "object", "objectId": "p-1", "className": "Promise"}}});
        assert_eq!(
            webkit_step(&promise, true),
            WebKitStep::Then(
                "Runtime.awaitPromise",
                json!({"promiseObjectId": "p-1", "returnByValue": true})
            )
        );
        // Any other object is read back by value.
        let object = json!({"id": 1, "result": {"result": {"type": "object", "objectId": "o-1", "className": "Object"}}});
        match webkit_step(&object, true) {
            WebKitStep::Then(method, params) => {
                assert_eq!(method, "Runtime.callFunctionOn");
                assert_eq!(params["objectId"], "o-1");
                assert_eq!(params["returnByValue"], true);
            }
            other => panic!("expected a second step, got {other:?}"),
        }
        // The second step's object is the value, never asked for again.
        let by_value = json!({"id": 2, "result": {"result": {"type": "object", "objectId": "o-2", "value": {"owner": "bob"}}}});
        assert_eq!(
            webkit_step(&by_value, false),
            WebKitStep::Done(Ok(Evaluated::Value(json!({"owner": "bob"}))))
        );
        // A refused call is cxg's own failure.
        let refused =
            json!({"id": 1, "error": {"code": -32601, "message": "'Runtime.nope' was not found"}});
        assert!(
            matches!(webkit_step(&refused, true), WebKitStep::Done(Err(e)) if e.contains("was not found"))
        );
    }

    #[test]
    fn the_page_on_screen_is_the_one_driven() {
        let page = |id: &str, desc: &str| {
            json!({"type": "page", "url": "file:///android_asset/index.html", "description": desc,
                "webSocketDebuggerUrl": format!("ws://127.0.0.1:1/devtools/page/{id}")})
        };
        let hidden = r#"{"attached":false,"visible":false}"#;
        let shown = r#"{"attached":true,"visible":true}"#;
        let list = json!([page("a", hidden), page("b", shown)]);
        assert_eq!(
            pick_page(&list).as_deref(),
            Some("ws://127.0.0.1:1/devtools/page/b")
        );
        // A runtime that describes nothing: its first page, as before.
        let desktop = json!([
            {"type": "page", "url": "devtools://devtools/x", "webSocketDebuggerUrl": "ws://127.0.0.1:1/d"},
            page("c", ""), page("d", "")]);
        assert_eq!(
            pick_page(&desktop).as_deref(),
            Some("ws://127.0.0.1:1/devtools/page/c")
        );
        assert_eq!(pick_page(&json!([])), None);
    }

    #[test]
    fn a_value_counts_as_its_text() {
        assert_eq!(value_text(&json!("owner=alice")), "owner=alice");
        assert_eq!(value_text(&json!({"a": 1})), r#"{"a":1}"#);
        assert_eq!(value_text(&Value::Null), "");
    }
}
