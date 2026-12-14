//! An Android app as a `cxg.app` target (`android://<serial>/<package>`), driven through the
//! devtools socket its WebView opens, one identity at a time.
//!
//! Android runs one process per package per device user, so two identities cannot both be live
//! the way two desktop instances can. Before an identity's launch cxg stops the app, replaces its
//! private data with a copy of that identity's (streamed in as a tar, written by the app's own
//! uid through `run-as`, or by root on an image that allows it), starts the launcher activity
//! the package manager names, waits for `@webview_devtools_remote_<pid>` of that very process,
//! and forwards it to a port on 127.0.0.1. From there the window is evaluated over the Chrome
//! DevTools Protocol by the same code as a desktop app.
//!
//! What the app held before the kit is read out first and put back when the kit ends, so a run
//! leaves the device's copy of the app as it found it.
//!
//! @comment -- "The package and serial come from the operator's target and are checked against a strict alphabet before any of them reaches a device shell; the kit chooses only the expression evaluated in the window."
//! @comment -- "Seeding never uses pm clear: that also deletes the app's Android Keystore keys, so a restored session the Keystore protects could no longer be read."
//!
//! The attacker vantage is `cxg-probe.apk` (`packaging/android/cxg-probe`), a separate app with
//! no permission and no credential. cxg installs it only from the APK whose SHA-256 the
//! operator pins, checks the device's copy against the same pin, runs it through instrumentation
//! so each call is made from the probe's own process and uid, and refuses an answer that names
//! any other uid. A component reached from `adb shell` is never asked and never counts.
//!
//! @comment -- "The probe's answer counts only when it names the uid the package manager gave the probe package cxg installed from the pinned APK: shell (2000) and root (0) never pass, so nothing reached from adb shell can stand in for an app on the device."

use base64::Engine as _;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

/// How long one adb call may take.
const ADB_TIMEOUT: Duration = Duration::from_secs(60);

/// Top-level entries of an app's data directory that are never seeded, backed up or wiped:
/// caches the app rebuilds, and the native-library link the installer owns.
pub const NOT_DATA: &[&str] = &["cache", "code_cache", "lib"];

/// The line a seeding script prints once its tar has been unpacked.
const SEEDED: &str = "cxg-seeded";

/// An Android app target as the operator wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppTarget {
    /// The adb serial; `None` for `android:///<package>`, the one device adb lists.
    pub serial: Option<String>,
    /// The application id.
    pub package: String,
}

/// Parse `android://<serial>/<package>` or `android:///<package>`.
pub fn parse_target(raw: &str) -> Result<AppTarget, String> {
    let rest = raw
        .strip_prefix("android://")
        .ok_or_else(|| format!("{raw} is not an android:// target"))?;
    let (serial, package) = rest.split_once('/').ok_or_else(|| {
        format!("{raw}: an Android target is android://<serial>/<package> or android:///<package>")
    })?;
    if !valid_package(package) {
        return Err(format!(
            "{raw}: '{package}' is not an Android application id"
        ));
    }
    if !serial.is_empty() && !valid_serial(serial) {
        return Err(format!("{raw}: '{serial}' is not an adb serial"));
    }
    Ok(AppTarget {
        serial: (!serial.is_empty()).then(|| serial.to_string()),
        package: package.to_string(),
    })
}

/// The target's spelling once its device is known.
pub fn target_string(serial: &str, package: &str) -> String {
    format!("android://{serial}/{package}")
}

/// An application id: two or more dot-separated segments, each a letter then letters, digits
/// or underscores. Nothing that a device shell would read as syntax.
fn valid_package(id: &str) -> bool {
    let segments: Vec<&str> = id.split('.').collect();
    segments.len() >= 2
        && segments.iter().all(|s| {
            let mut chars = s.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// An adb serial: an emulator name, a USB serial or `host:port`.
fn valid_serial(serial: &str) -> bool {
    !serial.is_empty()
        && serial
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

/// The adb binary: the one on `PATH`, else the SDK's under `ANDROID_HOME` or `ANDROID_SDK_ROOT`.
pub fn adb_path() -> Option<PathBuf> {
    let name = format!("adb{}", std::env::consts::EXE_SUFFIX);
    if let Some(path) = std::env::var_os("PATH") {
        if let Some(found) = std::env::split_paths(&path)
            .map(|d| d.join(&name))
            .find(|p| p.is_file())
        {
            return Some(found);
        }
    }
    ["ANDROID_HOME", "ANDROID_SDK_ROOT"]
        .iter()
        .filter_map(std::env::var_os)
        .map(|sdk| PathBuf::from(sdk).join("platform-tools").join(&name))
        .find(|p| p.is_file())
}

/// The serials `adb devices` lists as ready (state `device`).
pub fn ready_devices(listing: &str) -> Vec<String> {
    listing
        .lines()
        .skip_while(|l| !l.starts_with("List of devices"))
        .skip(1)
        .filter_map(|l| {
            let mut cols = l.split_whitespace();
            let serial = cols.next()?;
            (cols.next() == Some("device")).then(|| serial.to_string())
        })
        .collect()
}

/// Which device a target names: its own serial, or the only one adb lists.
pub fn choose_device(target: &AppTarget, ready: &[String]) -> Result<String, String> {
    match &target.serial {
        Some(serial) if ready.contains(serial) => Ok(serial.clone()),
        Some(serial) => Err(format!(
            "adb lists no ready device {serial} (ready: {})",
            if ready.is_empty() { "none".into() } else { ready.join(", ") }
        )),
        None => match ready {
            [one] => Ok(one.clone()),
            [] => Err("android:///<package> means the one device adb lists, and adb lists none ready".into()),
            many => Err(format!(
                "android:///<package> means the one device adb lists, and adb lists {}: name one as android://<serial>/<package>",
                many.join(", ")
            )),
        },
    }
}

/// The launcher component `cmd package resolve-activity --brief` printed: its last line that
/// names `<package>/<activity>` for this package.
pub fn launch_component(resolved: &str, package: &str) -> Option<String> {
    resolved
        .lines()
        .map(str::trim)
        .rfind(|l| {
            l.split_once('/').is_some_and(|(p, a)| {
                p == package
                    && !a.is_empty()
                    && a.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '$'))
            })
        })
        .map(str::to_string)
}

/// The WebView devtools socket of process `pid`, from `/proc/net/unix`: the abstract name
/// `webview_devtools_remote_<pid>`, matched whole so another process's socket never counts.
pub fn devtools_socket(proc_net_unix: &str, pid: u32) -> Option<String> {
    let want = format!("webview_devtools_remote_{pid}");
    proc_net_unix
        .lines()
        .filter_map(|l| l.split_whitespace().last())
        .filter_map(|name| name.strip_prefix('@'))
        .find(|name| *name == want)
        .map(str::to_string)
}

/// The first pid `pidof` printed.
fn first_pid(out: &str) -> Option<u32> {
    out.split_whitespace().next()?.parse().ok()
}

/// How cxg writes an app's private data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeededVia {
    /// `run-as <package>`: the app is debuggable, and files are written by its own uid.
    RunAs,
    /// `su 0` on an image with `ro.debuggable=1`, then `chown` to the app's uid and
    /// `restorecon`, for an app that is not debuggable.
    Root,
}

impl SeededVia {
    /// The spelling the audit log and report use.
    pub fn as_str(self) -> &'static str {
        match self {
            SeededVia::RunAs => "run-as",
            SeededVia::Root => "root",
        }
    }
}

/// An app on a device: the run's target once its device is known.
#[derive(Debug, Clone)]
pub struct App {
    /// The device it runs on.
    pub device: Device,
    /// Its application id.
    pub package: String,
}

impl App {
    /// `android://<serial>/<package>`.
    pub fn target(&self) -> String {
        target_string(&self.device.serial, &self.package)
    }
}

/// One device, reached through the operator's adb.
#[derive(Debug, Clone)]
pub struct Device {
    /// The adb binary cxg asks.
    pub adb: PathBuf,
    /// The device's adb serial.
    pub serial: String,
}

/// What one adb call gave back.
struct Ran {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

impl Ran {
    fn ok(&self) -> bool {
        self.code == Some(0)
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    fn why(&self) -> String {
        let out = self.text();
        let both = format!("{} {}", out.trim(), self.stderr.trim());
        both.trim().chars().take(400).collect()
    }
}

impl Device {
    /// Find the device a target names through `adb devices`.
    pub fn resolve(adb: &Path, target: &AppTarget) -> Result<Device, String> {
        let out = std::process::Command::new(adb)
            .arg("devices")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("could not run {}: {e}", adb.display()))?;
        let listing = String::from_utf8_lossy(&out.stdout);
        let serial = choose_device(target, &ready_devices(&listing))?;
        Ok(Device {
            adb: adb.to_path_buf(),
            serial,
        })
    }

    async fn adb(&self, args: &[&str], input: Option<&[u8]>) -> Result<Ran, String> {
        let mut cmd = tokio::process::Command::new(&self.adb);
        cmd.arg("-s")
            .arg(&self.serial)
            .args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let work = async {
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("could not run {}: {e}", self.adb.display()))?;
            if let (Some(data), Some(mut stdin)) = (input, child.stdin.take()) {
                stdin
                    .write_all(data)
                    .await
                    .map_err(|e| format!("adb stdin: {e}"))?;
                drop(stdin);
            }
            let out = child
                .wait_with_output()
                .await
                .map_err(|e| format!("adb: {e}"))?;
            Ok(Ran {
                code: out.status.code(),
                stdout: out.stdout,
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            })
        };
        tokio::time::timeout(ADB_TIMEOUT, work).await.map_err(|_| {
            format!(
                "adb {} did not finish within {}s",
                args.join(" "),
                ADB_TIMEOUT.as_secs()
            )
        })?
    }

    /// `adb shell -T <command>`: no terminal, so stdin and stdout pass as bytes, and the exit
    /// status is the command's own.
    async fn shell(&self, command: &str, input: Option<&[u8]>) -> Result<Ran, String> {
        self.adb(&["shell", "-T", command], input).await
    }

    /// How this app's private data can be written: `run-as` when it is debuggable, root when it
    /// is not and the image allows root, refused otherwise.
    pub async fn access(&self, package: &str) -> Result<SeededVia, String> {
        let installed = self.shell(&format!("pm path {package}"), None).await?;
        if !installed.text().contains("package:") {
            return Err(format!("{package} is not installed on {}", self.serial));
        }
        let run_as = self.shell(&format!("run-as {package} true"), None).await?;
        if run_as.ok() {
            return Ok(SeededVia::RunAs);
        }
        let refusal = run_as.why();
        let debuggable = self.shell("getprop ro.debuggable", None).await?;
        if debuggable.text().trim() == "1" && self.shell("su 0 true", None).await?.ok() {
            return Ok(SeededVia::Root);
        }
        Err(format!(
            "cannot write {package}'s data on {}: run-as refused ({refusal}) and the image allows no root (ro.debuggable is not 1, or su is absent)",
            self.serial
        ))
    }

    /// `script` run in the app's data directory with the authority `via` gives.
    fn in_data(package: &str, via: SeededVia, script: &str) -> String {
        match via {
            SeededVia::RunAs => format!("run-as {package} sh -c '{script}'"),
            SeededVia::Root => {
                format!("su 0 sh -c 'cd /data/user/0/{package} && {script}'")
            }
        }
    }

    /// A tar of the app's private data as it is now (everything but `NOT_DATA`); empty when
    /// it holds none.
    // @comment -- "the operator's own state of the app is read out once per kit and put back when it ends, so a run never leaves an identity's session behind in the device's copy of the app"
    pub async fn backup(&self, package: &str, via: SeededVia) -> Result<Vec<u8>, String> {
        let script = format!(
            "set --; for e in * .[!.]*; do [ -e \"$e\" ] || continue; case \"$e\" in {}) ;; *) set -- \"$@\" \"$e\";; esac; done; [ $# -eq 0 ] || tar cf - \"$@\"",
            NOT_DATA.join("|")
        );
        let ran = self
            .shell(&Self::in_data(package, via, &script), None)
            .await?;
        if !ran.ok() {
            return Err(format!("could not read {package}'s data: {}", ran.why()));
        }
        Ok(ran.stdout)
    }

    /// Replace the app's private data with `tar` (empty: with nothing). The app must be stopped.
    // @comment -- "the data is written by the app's own uid through run-as, so it gets that uid and the app's SELinux label; under root it is chowned to the app's uid and relabelled with restorecon. The device holds no copy outside the app's own directory"
    pub async fn restore(&self, package: &str, via: SeededVia, tar: &[u8]) -> Result<(), String> {
        let keep = NOT_DATA.join("|");
        let wipe = format!(
            "for e in * .[!.]*; do [ -e \"$e\" ] || continue; case \"$e\" in {keep}) ;; *) rm -rf \"$e\";; esac; done; rm -rf cache/* code_cache/*"
        );
        let unpack = if tar.is_empty() { "true" } else { "tar xf -" };
        let own = match via {
            SeededVia::RunAs => String::new(),
            SeededVia::Root => format!(
                " && u=$(stat -c %u .) && for e in * .[!.]*; do [ -e \"$e\" ] || continue; case \"$e\" in {keep}) ;; *) chown -R $u:$u \"$e\";; esac; done && restorecon -R ."
            ),
        };
        let script = format!("{wipe} && {unpack}{own} && echo {SEEDED}");
        let ran = self
            .shell(
                &Self::in_data(package, via, &script),
                (!tar.is_empty()).then_some(tar),
            )
            .await?;
        if !ran.ok() || !ran.text().contains(SEEDED) {
            return Err(format!("could not write {package}'s data: {}", ran.why()));
        }
        Ok(())
    }

    /// Stop every process of the app.
    pub async fn force_stop(&self, package: &str) -> Result<(), String> {
        let ran = self
            .shell(&format!("am force-stop {package}"), None)
            .await?;
        ran.ok()
            .then_some(())
            .ok_or_else(|| format!("could not stop {package}: {}", ran.why()))
    }

    /// The activity the package manager starts the app with.
    pub async fn launcher(&self, package: &str) -> Result<String, String> {
        let ran = self
            .shell(
                &format!("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER {package}"),
                None,
            )
            .await?;
        launch_component(&ran.text(), package).ok_or_else(|| {
            format!(
                "{package} has no launcher activity on {}: {}",
                self.serial,
                ran.why()
            )
        })
    }

    /// Start the app's launcher activity, wait for the WebView devtools socket of the process it
    /// started, and forward it to a port on 127.0.0.1. Returns the pid and the port.
    // @comment -- "the socket is matched to the pid of the process this launch started, so a WebView in some other app on the device is never mistaken for this one; adb forward binds the port to 127.0.0.1 and cxg removes it when the instance stops"
    pub async fn start(&self, package: &str, deadline: Instant) -> Result<(u32, u16), String> {
        let component = self.launcher(package).await?;
        let started = self
            .shell(&format!("am start -W -n {component}"), None)
            .await?;
        if !started.ok() || started.text().contains("Error") {
            return Err(format!("could not start {component}: {}", started.why()));
        }
        let mut pid = None;
        let mut socket = None;
        while Instant::now() < deadline {
            if pid.is_none() {
                pid = first_pid(&self.shell(&format!("pidof {package}"), None).await?.text());
            }
            if let Some(p) = pid {
                let unix = self.shell("cat /proc/net/unix", None).await?;
                if let Some(name) = devtools_socket(&unix.text(), p) {
                    socket = Some(name);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let (Some(pid), Some(socket)) = (pid, socket) else {
            return Err(match pid {
                None => format!("{package} started no process on {}", self.serial),
                Some(p) => format!(
                    "{package} (pid {p}) opened no WebView devtools socket; cxg.app drives an app's WebView, which must be debuggable (a debuggable app, one that enables WebView debugging, or any app on a debuggable image)"
                ),
            });
        };
        let forwarded = self
            .adb(
                &["forward", "tcp:0", &format!("localabstract:{socket}")],
                None,
            )
            .await?;
        let port = forwarded
            .text()
            .trim()
            .parse::<u16>()
            .map_err(|_| format!("adb forward gave no port: {}", forwarded.why()))?;
        Ok((pid, port))
    }

    /// Remove one forward this run made.
    pub async fn unforward(&self, port: u16) {
        let _ = self
            .adb(&["forward", "--remove", &format!("tcp:{port}")], None)
            .await;
    }
}

/// The identity's copy, as a tar to stream into the app: every regular file and directory
/// under `dir` except the top-level `NOT_DATA` entries, owner-only. Symlinks are not followed.
/// Empty when there is nothing to seed.
pub fn pack(dir: &Path) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut entries = Vec::new();
    fn walk(
        root: &Path,
        rel: &Path,
        top: bool,
        entries: &mut Vec<(PathBuf, bool)>,
    ) -> std::io::Result<()> {
        let mut children: Vec<_> = std::fs::read_dir(root.join(rel))?.collect::<Result<_, _>>()?;
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            let name = entry.file_name();
            if top && NOT_DATA.iter().any(|n| name == *n) {
                continue;
            }
            let kind = entry.file_type()?;
            let path = rel.join(&name);
            if kind.is_dir() {
                entries.push((path.clone(), true));
                walk(root, &path, false, entries)?;
            } else if kind.is_file() {
                entries.push((path, false));
            }
        }
        Ok(())
    }
    walk(dir, Path::new(""), true, &mut entries)?;
    if entries.is_empty() {
        return Ok(out);
    }
    for (rel, is_dir) in entries {
        let mut name = rel.to_string_lossy().replace('\\', "/");
        if is_dir {
            name.push('/');
            out.extend_from_slice(&ustar_header(&name, 0, b'5', 0o700)?);
        } else {
            let data = std::fs::read(dir.join(&rel))?;
            out.extend_from_slice(&ustar_header(&name, data.len() as u64, b'0', 0o600)?);
            out.extend_from_slice(&data);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
    }
    out.extend_from_slice(&[0u8; 1024]);
    Ok(out)
}

/// One POSIX ustar header. A name over 100 bytes is split into the 155-byte prefix field at a
/// `/`; one that cannot be split is refused.
fn ustar_header(name: &str, size: u64, kind: u8, mode: u32) -> std::io::Result<[u8; 512]> {
    let mut h = [0u8; 512];
    let (prefix, base) = if name.len() <= 100 {
        ("", name)
    } else {
        let cut = name
            .char_indices()
            .filter(|(i, c)| *c == '/' && *i <= 155 && name.len() - i - 1 <= 100 && *i > 0)
            .map(|(i, _)| i)
            .next()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{name}: path too long for a tar header"),
                )
            })?;
        (&name[..cut], &name[cut + 1..])
    };
    let put =
        |h: &mut [u8; 512], at: usize, bytes: &[u8]| h[at..at + bytes.len()].copy_from_slice(bytes);
    put(&mut h, 0, base.as_bytes());
    put(&mut h, 100, format!("{mode:07o}\0").as_bytes());
    put(&mut h, 108, b"0000000\0");
    put(&mut h, 116, b"0000000\0");
    put(&mut h, 124, format!("{size:011o}\0").as_bytes());
    put(&mut h, 136, b"00000000000\0");
    put(&mut h, 148, b"        ");
    h[156] = kind;
    put(&mut h, 257, b"ustar\0");
    put(&mut h, 263, b"00");
    put(&mut h, 345, prefix.as_bytes());
    let sum: u32 = h.iter().map(|b| *b as u32).sum();
    put(&mut h, 148, format!("{sum:06o}\0 ").as_bytes());
    Ok(h)
}

/// The device's copy of the app as it was before the kit, put back when the kit ends.
#[derive(Debug)]
pub struct Lease {
    /// The device the app is on.
    pub device: Device,
    /// The app's application id.
    pub package: String,
    /// How its data is written.
    pub via: SeededVia,
    original: Vec<u8>,
}

impl Lease {
    /// Read out what the app holds now. The app is stopped first, so nothing is mid-write.
    pub async fn take(device: Device, package: &str) -> Result<Lease, String> {
        let via = device.access(package).await?;
        device.force_stop(package).await?;
        let original = device.backup(package, via).await?;
        Ok(Lease {
            device,
            package: package.to_string(),
            via,
            original,
        })
    }

    /// Stop the app and put back what it held before the kit.
    pub async fn release(self) -> Result<(), String> {
        self.device.force_stop(&self.package).await?;
        self.device
            .restore(&self.package, self.via, &self.original)
            .await
    }
}

/// The probe's application id.
pub const PROBE_PACKAGE: &str = "io.bugb.cxgprobe";
/// The probe's instrumentation, as `am instrument` names it.
const PROBE_RUNNER: &str = "io.bugb.cxgprobe/.Probe";
/// Where the probe APK is: the path `packaging/android/cxg-probe/build.sh` printed.
pub const PROBE_APK_ENV: &str = "CXG_ANDROID_PROBE";
/// The SHA-256 the probe APK must have: the digest that build printed.
pub const PROBE_SHA_ENV: &str = "CXG_ANDROID_PROBE_SHA256";
/// The largest request cxg hands the probe, so it always fits one shell command line.
const PROBE_REQUEST_MAX: usize = 8 * 1024;
/// The uids an answer from the probe can never carry: root and adb's shell.
const NOT_AN_APP: &[u32] = &[0, 2000];

/// The probe request as the one shell-safe argument `am instrument -e req` takes.
pub fn probe_argument(request: &Value) -> Result<String, String> {
    let text = request.to_string();
    if text.len() > PROBE_REQUEST_MAX {
        return Err(format!(
            "the probe request is {} bytes; cxg hands the probe at most {PROBE_REQUEST_MAX}",
            text.len()
        ));
    }
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text))
}

/// The probe's answer out of what `am instrument -w` printed.
pub fn probe_reply(printed: &str) -> Result<Value, String> {
    let encoded = printed
        .lines()
        .find_map(|l| l.trim().strip_prefix("INSTRUMENTATION_RESULT: reply="))
        .ok_or_else(|| {
            let shown: String = printed.trim().chars().take(400).collect();
            format!("the probe gave no answer: {shown}")
        })?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|e| format!("the probe's answer is not base64: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("the probe's answer is not JSON: {e}"))
}

/// The uid `pm list packages -U <package>` gives `package`, matched exactly.
pub fn package_uid(listing: &str, package: &str) -> Option<u32> {
    listing.lines().find_map(|l| {
        let rest = l.trim().strip_prefix("package:")?;
        let (name, uid) = rest.split_once(" uid:")?;
        (name == package).then(|| uid.trim().split(',').next()?.parse().ok())?
    })
}

/// The base APK's path on the device out of `pm path <package>`.
pub fn base_apk(listing: &str) -> Option<String> {
    listing
        .lines()
        .filter_map(|l| l.trim().strip_prefix("package:"))
        .find(|p| p.ends_with("/base.apk") && p.chars().all(|c| !c.is_whitespace() && c != '\''))
        .map(str::to_string)
}

/// Whether `reply` came from the probe's own process: it must name the probe package and the
/// uid the package manager gave it, and that uid is never root's or adb shell's.
pub fn answered_by_probe(reply: &Value, uid: u32) -> Result<(), String> {
    let from = &reply["probe"];
    let named = from["uid"].as_u64();
    if from["package"] != PROBE_PACKAGE
        || named != Some(u64::from(uid))
        || NOT_AN_APP.iter().any(|u| named == Some(u64::from(*u)))
    {
        return Err(format!(
            "the answer names {} uid {}, not {PROBE_PACKAGE} uid {uid}: it did not come from the probe's own process",
            from["package"], from["uid"]
        ));
    }
    Ok(())
}

/// The probe cxg put on (or found on) a device, checked against the operator's pin.
#[derive(Debug)]
pub struct Probe {
    /// The device it is on.
    pub device: Device,
    /// The uid the package manager gave it.
    pub uid: u32,
    /// The pinned SHA-256 its APK has.
    pub sha256: String,
    /// cxg installed it, so cxg removes it.
    pub installed_by_cxg: bool,
}

impl Probe {
    /// Put the pinned probe on `device`: refuse an APK whose digest is not the pin, reuse a copy
    /// already installed only when its digest is the pin, and check the copy installed.
    // @comment -- "The probe is installed only from the APK the operator pinned by SHA-256, the device's copy is checked against the same pin, and an io.bugb.cxgprobe that cxg did not install and does not match is left alone and refused, never replaced"
    pub async fn install(device: Device) -> Result<Probe, String> {
        let apk = std::env::var_os(PROBE_APK_ENV).map(PathBuf::from).ok_or_else(|| {
            format!("no probe APK: build packaging/android/cxg-probe/build.sh and set {PROBE_APK_ENV} to the APK and {PROBE_SHA_ENV} to the SHA-256 it printed")
        })?;
        let pin = std::env::var(PROBE_SHA_ENV)
            .map(|p| p.trim().to_lowercase())
            .ok()
            .filter(|p| p.len() == 64 && p.chars().all(|c| c.is_ascii_hexdigit()))
            .ok_or_else(|| {
                format!("{PROBE_SHA_ENV} must be the probe APK's SHA-256 (64 hex digits)")
            })?;
        let bytes = std::fs::read(&apk)
            .map_err(|e| format!("could not read the probe APK {}: {e}", apk.display()))?;
        let digest = super::program::sha256_hex(&bytes);
        if digest != pin {
            return Err(format!(
                "the probe APK {} has SHA-256 {digest}, not the pinned {pin}; cxg installs only the pinned build",
                apk.display()
            ));
        }
        let installed_by_cxg = match device.installed_sha256(PROBE_PACKAGE).await? {
            Some(found) if found == pin => false,
            Some(found) => {
                return Err(format!(
                    "{PROBE_PACKAGE} is already on {} with SHA-256 {found}, not the pinned {pin}; cxg does not replace an app it did not install: uninstall it first",
                    device.serial
                ))
            }
            None => {
                let path = apk.to_string_lossy().into_owned();
                let ran = device.adb(&["install", &path], None).await?;
                if !ran.ok() || !ran.text().contains("Success") {
                    return Err(format!("could not install the probe: {}", ran.why()));
                }
                match device.installed_sha256(PROBE_PACKAGE).await? {
                    Some(found) if found == pin => true,
                    other => {
                        let _ = device.adb(&["uninstall", PROBE_PACKAGE], None).await;
                        return Err(format!(
                            "the probe on {} has SHA-256 {}, not the pinned {pin}; it was removed",
                            device.serial,
                            other.unwrap_or_else(|| "(none)".into())
                        ));
                    }
                }
            }
        };
        let listing = device
            .shell(&format!("pm list packages -U {PROBE_PACKAGE}"), None)
            .await?;
        let uid = package_uid(&listing.text(), PROBE_PACKAGE)
            .filter(|u| !NOT_AN_APP.contains(u))
            .ok_or_else(|| format!("the package manager gave {PROBE_PACKAGE} no app uid"))?;
        Ok(Probe {
            device,
            uid,
            sha256: pin,
            installed_by_cxg,
        })
    }

    /// One call by the probe, from its own process. An answer that does not name the probe's
    /// own package and uid is refused.
    pub async fn call(&self, request: &Value) -> Result<Value, String> {
        let arg = probe_argument(request)?;
        let ran = self
            .device
            .shell(
                &format!("am instrument -w -e req {arg} {PROBE_RUNNER}"),
                None,
            )
            .await?;
        let reply = probe_reply(&ran.text())?;
        answered_by_probe(&reply, self.uid)?;
        Ok(reply)
    }

    /// Take the probe off the device when cxg put it there.
    pub async fn remove(self) -> Result<bool, String> {
        if !self.installed_by_cxg {
            return Ok(false);
        }
        let ran = self.device.adb(&["uninstall", PROBE_PACKAGE], None).await?;
        if ran.ok() && ran.text().contains("Success") {
            Ok(true)
        } else {
            Err(format!("could not uninstall the probe: {}", ran.why()))
        }
    }
}

impl Device {
    /// The SHA-256 of `package`'s base APK on the device; `None` when it is not installed.
    async fn installed_sha256(&self, package: &str) -> Result<Option<String>, String> {
        let listing = self.shell(&format!("pm path {package}"), None).await?;
        let Some(path) = base_apk(&listing.text()) else {
            return Ok(None);
        };
        let ran = self.shell(&format!("sha256sum '{path}'"), None).await?;
        let digest = ran
            .text()
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_lowercase();
        if !ran.ok() || digest.len() != 64 {
            return Err(format!(
                "could not hash {path} on {}: {}",
                self.serial,
                ran.why()
            ));
        }
        Ok(Some(digest))
    }
}

/// The regular files in a tar `backup` read out: `(path, bytes)`, for ustar, GNU long names
/// and pax `path` records. Stops at the first block that is not a header.
pub fn unpack(tar: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let mut at = 0usize;
    let mut long_name: Option<String> = None;
    let field = |h: &[u8], from: usize, len: usize| -> String {
        let raw = &h[from..from + len];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(len);
        String::from_utf8_lossy(&raw[..end]).into_owned()
    };
    while at + 512 <= tar.len() {
        let h = &tar[at..at + 512];
        if h.iter().all(|&b| b == 0) {
            break;
        }
        let size_text = field(h, 124, 12);
        let Ok(size) = usize::from_str_radix(size_text.trim(), 8) else {
            break;
        };
        let body_at = at + 512;
        let Some(body) = tar.get(body_at..body_at + size) else {
            break;
        };
        let kind = h[156];
        let mut name = field(h, 0, 100);
        let prefix = field(h, 345, 155);
        if &h[257..262] == b"ustar" && !prefix.is_empty() {
            name = format!("{prefix}/{name}");
        }
        match kind {
            b'L' => {
                let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
                long_name = Some(String::from_utf8_lossy(&body[..end]).into_owned());
            }
            b'x' => {
                let text = String::from_utf8_lossy(body);
                long_name = text.lines().find_map(|l| {
                    let (_, rest) = l.split_once(' ')?;
                    rest.strip_prefix("path=").map(str::to_string)
                });
            }
            b'0' | 0 => {
                let path = long_name.take().unwrap_or(name);
                let path = path.trim_start_matches("./").to_string();
                files.push((path, body.to_vec()));
            }
            _ => long_name = None,
        }
        at = body_at + size.div_ceil(512) * 512;
    }
    files
}

/// Where an app's WebView keeps what its pages store (local storage, IndexedDB, cookies): a
/// page's own script writes there, so a value found there may have been put there by the kit.
pub const WEBVIEW_STORE: &str = "app_webview/";

/// What `cxg.app.storage` found of one marker in one file.
pub fn stored_marker_record(path: &str, bytes: &[u8], label: &str) -> Value {
    json!({"path": path, "label": label, "bytes": bytes.len(),
        "sha256": super::program::sha256_hex(bytes),
        "webview_store": path.starts_with(WEBVIEW_STORE)})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_names_a_device_and_an_application_id() {
        assert_eq!(
            parse_target("android://emulator-5554/io.bugb.notesandroid").unwrap(),
            AppTarget {
                serial: Some("emulator-5554".into()),
                package: "io.bugb.notesandroid".into()
            }
        );
        assert_eq!(
            parse_target("android:///io.bugb.notesandroid").unwrap(),
            AppTarget {
                serial: None,
                package: "io.bugb.notesandroid".into()
            }
        );
        assert_eq!(
            parse_target("android://192.168.1.5:5555/com.example.app")
                .unwrap()
                .serial
                .as_deref(),
            Some("192.168.1.5:5555")
        );
        // Nothing a device shell would read as syntax gets through.
        for bad in [
            "android://emulator-5554/io.bugb;reboot",
            "android://emulator-5554/io.bugb.notes'x",
            "android://emulator-5554/notes",
            "android://emulator-5554/1io.bugb",
            "android://emu$(x)/io.bugb.notes",
            "android://emulator-5554",
            "cli:///bin/sh",
        ] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_empty_serial_means_the_one_ready_device() {
        let listing = "* daemon started successfully\nList of devices attached\nemulator-5554\tdevice product:sdk model:x\nR58M123\tunauthorized usb:1\nemulator-5556\toffline\n\n";
        assert_eq!(ready_devices(listing), ["emulator-5554"]);
        let any = AppTarget {
            serial: None,
            package: "io.x.y".into(),
        };
        assert_eq!(
            choose_device(&any, &ready_devices(listing)).unwrap(),
            "emulator-5554"
        );
        assert!(choose_device(&any, &[]).unwrap_err().contains("none ready"));
        let two = ["emulator-5554".to_string(), "emulator-5556".to_string()];
        assert!(choose_device(&any, &two)
            .unwrap_err()
            .contains("emulator-5554, emulator-5556"));
        let named = AppTarget {
            serial: Some("emulator-5556".into()),
            package: "io.x.y".into(),
        };
        assert_eq!(choose_device(&named, &two).unwrap(), "emulator-5556");
        assert!(choose_device(&named, &two[..1]).is_err());
    }

    #[test]
    fn the_launch_activity_is_the_one_the_package_manager_resolved() {
        let out = "priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=false\nio.bugb.notesandroid/.MainActivity\n";
        assert_eq!(
            launch_component(out, "io.bugb.notesandroid").as_deref(),
            Some("io.bugb.notesandroid/.MainActivity")
        );
        let full = "x\ncom.example.app/com.example.app.ui.Launch$Alias\n";
        assert_eq!(
            launch_component(full, "com.example.app").as_deref(),
            Some("com.example.app/com.example.app.ui.Launch$Alias")
        );
        assert_eq!(launch_component("No activity found\n", "io.x.y"), None);
        // Another package's activity, or anything a shell would parse, is not taken.
        assert_eq!(launch_component("io.other.app/.Main\n", "io.x.y"), None);
        assert_eq!(launch_component("io.x.y/.Main;reboot\n", "io.x.y"), None);
    }

    #[test]
    fn the_devtools_socket_is_the_one_of_this_pid() {
        let unix = "Num       RefCount Protocol Flags    Type St Inode Path\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 22949 @webview_devtools_remote_1601\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 14231 @webview_devtools_remote_31660\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 41224 @chrome_devtools_remote\n\
            0000000000000000: 00000003 00000000 00000000 0001 03 11111 /dev/socket/zygote\n";
        assert_eq!(
            devtools_socket(unix, 1601).as_deref(),
            Some("webview_devtools_remote_1601")
        );
        // A pid that is a prefix of another's never matches the other's socket.
        assert_eq!(devtools_socket(unix, 3166), None);
        assert_eq!(
            devtools_socket(unix, 31660).as_deref(),
            Some("webview_devtools_remote_31660")
        );
        assert_eq!(first_pid("3166 3170\n"), Some(3166));
        assert_eq!(first_pid(""), None);
    }

    #[test]
    fn an_identity_is_packed_without_caches_or_links_and_owner_only() {
        let dir = tempfile::TempDir::new().unwrap();
        let d = dir.path();
        std::fs::create_dir_all(d.join("shared_prefs")).unwrap();
        std::fs::write(d.join("shared_prefs/session.xml"), "<map/>").unwrap();
        std::fs::create_dir_all(d.join("cache")).unwrap();
        std::fs::write(d.join("cache/x"), "c").unwrap();
        let deep = format!("files/{}/{}", "a".repeat(80), "b".repeat(60));
        std::fs::create_dir_all(d.join(&deep)).unwrap();
        std::fs::write(d.join(&deep).join("f"), "x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", d.join("files/link")).unwrap();
        let tar = pack(d).unwrap();
        assert_eq!(tar.len() % 512, 0);
        let mut names = Vec::new();
        let mut at = 0;
        while at + 512 <= tar.len() && tar[at] != 0 {
            let h = &tar[at..at + 512];
            let field = |a: usize, n: usize| {
                String::from_utf8_lossy(&h[a..a + n])
                    .trim_end_matches('\0')
                    .to_string()
            };
            let prefix = field(345, 155);
            let base = field(0, 100);
            names.push(if prefix.is_empty() {
                base
            } else {
                format!("{prefix}/{base}")
            });
            assert!(field(100, 8).starts_with("00007") || field(100, 8).starts_with("00006"));
            let size = u64::from_str_radix(field(124, 12).trim(), 8).unwrap();
            let sum = u32::from_str_radix(field(148, 6).trim(), 8).unwrap();
            let mut blank = h.to_vec();
            blank[148..156].copy_from_slice(b"        ");
            assert_eq!(sum, blank.iter().map(|b| *b as u32).sum::<u32>());
            at += 512 + (size as usize).div_ceil(512) * 512;
        }
        assert!(
            names.contains(&"shared_prefs/session.xml".to_string()),
            "{names:?}"
        );
        assert!(names.contains(&format!("{deep}/f")), "{names:?}");
        assert!(!names.iter().any(|n| n.starts_with("cache")), "{names:?}");
        assert!(!names.iter().any(|n| n.contains("link")), "{names:?}");
        // A directory with nothing to seed packs to nothing.
        let empty = tempfile::TempDir::new().unwrap();
        assert!(pack(empty.path()).unwrap().is_empty());
        // The system tar reads it, where there is one.
        #[cfg(unix)]
        if let Ok(mut child) = std::process::Command::new("tar")
            .args(["-tf", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
        {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(&tar).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            assert!(String::from_utf8_lossy(&out.stdout).contains("shared_prefs/session.xml"));
        }
    }

    #[test]
    fn a_probe_request_and_answer_pass_as_shell_safe_base64() {
        let req = json!({"scope": "io.example.app", "op": "query", "uri": "content://a.b/x?y='z'"});
        let arg = probe_argument(&req).unwrap();
        assert!(arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        let big = json!({"pad": "x".repeat(PROBE_REQUEST_MAX)});
        assert!(probe_argument(&big).is_err());
        let reply = json!({"ok": true, "probe": {"package": PROBE_PACKAGE, "uid": 10209}});
        let encoded = base64::engine::general_purpose::STANDARD.encode(reply.to_string());
        let printed =
            format!("INSTRUMENTATION_RESULT: reply={encoded}\r\nINSTRUMENTATION_CODE: -1\r\n");
        assert_eq!(probe_reply(&printed).unwrap(), reply);
        assert!(probe_reply("INSTRUMENTATION_FAILED: io.bugb.cxgprobe/.Probe").is_err());
    }

    #[test]
    fn only_the_probe_s_own_uid_counts_and_never_shell_or_root() {
        let from = |package: &str, uid: u64| json!({"probe": {"package": package, "uid": uid}});
        assert!(answered_by_probe(&from(PROBE_PACKAGE, 10209), 10209).is_ok());
        assert!(answered_by_probe(&from(PROBE_PACKAGE, 10210), 10209).is_err());
        assert!(answered_by_probe(&from("com.android.shell", 10209), 10209).is_err());
        assert!(answered_by_probe(&from(PROBE_PACKAGE, 2000), 2000).is_err());
        assert!(answered_by_probe(&from(PROBE_PACKAGE, 0), 0).is_err());
        assert!(answered_by_probe(&json!({"ok": true}), 10209).is_err());
    }

    #[test]
    fn the_package_manager_s_answers_are_read_exactly() {
        let listing =
            "package:io.bugb.cxgprobe.other uid:10300\npackage:io.bugb.cxgprobe uid:10209\n";
        assert_eq!(package_uid(listing, PROBE_PACKAGE), Some(10209));
        assert_eq!(
            package_uid("package:io.bugb.cxgprobe uid:10209,1000", PROBE_PACKAGE),
            Some(10209)
        );
        assert_eq!(package_uid("", PROBE_PACKAGE), None);
        let paths = "package:/data/app/~~x==/io.bugb.cxgprobe-y==/split_a.apk\npackage:/data/app/~~x==/io.bugb.cxgprobe-y==/base.apk\n";
        assert_eq!(
            base_apk(paths).as_deref(),
            Some("/data/app/~~x==/io.bugb.cxgprobe-y==/base.apk")
        );
        assert_eq!(base_apk("package:/data/app/x/it's/base.apk"), None);
        assert_eq!(base_apk(""), None);
    }

    #[test]
    fn what_pack_writes_unpack_reads_back_with_long_names() {
        let dir = tempfile::TempDir::new().unwrap();
        let deep = format!("files/{}/{}", "d".repeat(90), "n".repeat(60));
        std::fs::create_dir_all(dir.path().join(&deep).parent().unwrap()).unwrap();
        std::fs::write(dir.path().join(&deep), b"deep").unwrap();
        std::fs::create_dir_all(dir.path().join("shared_prefs")).unwrap();
        std::fs::write(dir.path().join("shared_prefs/session.xml"), b"<map/>").unwrap();
        let mut files = unpack(&pack(dir.path()).unwrap());
        files.sort();
        assert_eq!(
            files,
            vec![
                (deep, b"deep".to_vec()),
                ("shared_prefs/session.xml".into(), b"<map/>".to_vec())
            ]
        );
        // A GNU long name, as toybox writes one.
        let long = "app_webview/".to_string() + &"x".repeat(120);
        let mut tar = Vec::new();
        let mut name_block = long.clone().into_bytes();
        name_block.push(0);
        tar.extend_from_slice(
            &ustar_header("././@LongLink", name_block.len() as u64, b'L', 0o644).unwrap(),
        );
        name_block.resize(512, 0);
        tar.extend_from_slice(&name_block);
        tar.extend_from_slice(&ustar_header("truncated", 2, b'0', 0o600).unwrap());
        let mut body = b"hi".to_vec();
        body.resize(512, 0);
        tar.extend_from_slice(&body);
        tar.extend_from_slice(&[0u8; 1024]);
        assert_eq!(unpack(&tar), vec![(long.clone(), b"hi".to_vec())]);
        assert_eq!(
            stored_marker_record(&long, b"hi", "pw")["webview_store"],
            true
        );
        assert_eq!(unpack(b"not a tar"), Vec::<(String, Vec<u8>)>::new());
    }
}
