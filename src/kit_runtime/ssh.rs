//! `cxg.ssh`: a command run on an SSH server as an identity.
//!
//! The machine's own OpenSSH client speaks the protocol, and cxg holds the connection: it
//! opens the TCP stream to the declared server itself (through the scope route when one runs)
//! and hands it to the client through a one-connection relay on this machine, so every byte
//! goes where the run said it could. The identity is the private key its profile holds; a call
//! made without one belongs to no identity.

use super::program::{self, Program, RunRequest};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

/// How long a command may run when the kit names no timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// What OpenSSH exits with when it, rather than the remote command, failed.
const CLIENT_FAILED: i32 = 255;

/// One call, as the kit gave it.
#[derive(Debug, Default)]
pub struct Spec {
    /// The remote command.
    pub command: String,
    /// The server, when not the target's host.
    pub host: Option<String>,
    /// The port, when not the target's (or 22).
    pub port: Option<u16>,
    /// Bytes written to the command's stdin.
    pub stdin: Vec<u8>,
    /// The login name, for an identity that holds no SSH login.
    pub user: Option<String>,
    /// `timeoutMs`.
    pub timeout_ms: Option<f64>,
}

/// Read the kit's arguments.
pub fn spec(args: &Value) -> Result<Spec, String> {
    let command = args["command"]
        .as_str()
        .filter(|c| !c.trim().is_empty())
        .ok_or("command must be a non-empty string")?
        .to_string();
    let host = match &args["host"] {
        Value::Null => None,
        Value::String(h) if !h.trim().is_empty() => {
            Some(h.trim().trim_matches(['[', ']']).to_string())
        }
        _ => return Err("host must be a non-empty string".into()),
    };
    let port = match &args["port"] {
        Value::Null => None,
        v => Some(
            v.as_u64()
                .filter(|p| (1..=65535).contains(p))
                .ok_or_else(|| format!("invalid port {v}"))? as u16,
        ),
    };
    let stdin = match &args["stdin"] {
        Value::Null => Vec::new(),
        Value::String(s) => s.as_bytes().to_vec(),
        _ => return Err("stdin must be a string".into()),
    };
    let user = match &args["user"] {
        Value::Null => None,
        Value::String(u) if valid_user(u) => Some(u.clone()),
        _ => return Err("user must be a login name".into()),
    };
    let timeout_ms = match &args["timeoutMs"] {
        Value::Null => None,
        v => Some(
            v.as_f64()
                .filter(|t| t.is_finite() && *t > 0.0)
                .ok_or("timeoutMs must be a positive number")?,
        ),
    };
    Ok(Spec {
        command,
        host,
        port,
        stdin,
        user,
        timeout_ms,
    })
}

/// A login name OpenSSH will not read as an option or a host.
pub fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The OpenSSH client: `CXG_SSH`, else `ssh` on the search path.
pub fn client() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("CXG_SSH").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let name = if cfg!(windows) { "ssh.exe" } else { "ssh" };
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

/// Write the identity's key where only this user can read it, as OpenSSH insists.
pub fn write_key(path: &Path, key: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let _ = std::fs::remove_file(path);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(key)
}

/// The answer to a call cxg did not make.
pub fn not_run(reason: &str) -> Value {
    json!({"ok": false, "reached": false, "dispatch_failed": true, "error": reason,
        "exit_code": null, "stdout": "", "stderr": "", "via": "ssh"})
}

/// The client's arguments. `known_hosts` pins the server's host key under its own name for
/// the whole run, so the second identity is talking to the same server as the first.
#[allow(clippy::too_many_arguments)]
pub fn argv(
    key: Option<&Path>,
    known_hosts: &Path,
    user: &str,
    alias: &str,
    relay_port: u16,
    connect_timeout: u64,
    command: &str,
) -> Vec<String> {
    let none = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut a: Vec<String> = vec!["-F".into(), none.into()];
    let mut opt = |kv: String| {
        a.push("-o".into());
        a.push(kv);
    };
    opt("BatchMode=yes".into());
    opt("IdentitiesOnly=yes".into());
    opt("IdentityAgent=none".into());
    opt("PasswordAuthentication=no".into());
    opt("KbdInteractiveAuthentication=no".into());
    opt(format!(
        "PubkeyAuthentication={}",
        if key.is_some() { "yes" } else { "no" }
    ));
    opt("StrictHostKeyChecking=accept-new".into());
    opt(format!("UserKnownHostsFile={}", known_hosts.display()));
    opt(format!("GlobalKnownHostsFile={none}"));
    opt(format!("HostKeyAlias={alias}"));
    opt(format!("ConnectTimeout={connect_timeout}"));
    opt("ForwardAgent=no".into());
    opt("ClearAllForwardings=yes".into());
    opt("LogLevel=ERROR".into());
    if let Some(key) = key {
        a.push("-i".into());
        a.push(key.display().to_string());
    }
    a.extend([
        "-p".into(),
        relay_port.to_string(),
        "-l".into(),
        user.into(),
        "127.0.0.1".into(),
        "--".into(),
        command.into(),
    ]);
    a
}

/// What one call did.
#[derive(Debug, Default)]
pub struct Outcome {
    /// The remote command's exit code, when it ran.
    pub exit_code: Option<i32>,
    /// Whether the client itself failed (exit 255): no command ran.
    pub client_failed: bool,
    /// Whether the server refused the login.
    pub denied: bool,
    /// Whether the server's host key differed from the one pinned earlier in the run.
    pub host_key_changed: bool,
    /// Whether cxg stopped it at the deadline.
    pub timed_out: bool,
    /// Start to end.
    pub duration_ms: u64,
    /// The command's stdout.
    pub stdout: String,
    /// The command's stderr, or the client's when it failed.
    pub stderr: String,
    /// Why nothing could be run.
    pub error: Option<String>,
}

// @comment -- "cxg opens the TCP stream to the declared server itself, through the scope route when one runs, and relays it to the OpenSSH client over a listener on 127.0.0.1 that accepts one connection: the client never resolves or dials the server, so no byte leaves except where the scope allows"
// @comment -- "the client runs with -F none, no agent, no password or keyboard prompt, and only the identity's own key; its home is a fresh directory, so nothing of the operator's ~/.ssh is read or offered"
/// Run `spec.command` on the server behind `upstream`.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    client: &Path,
    work: &Path,
    key: Option<&Path>,
    user: &str,
    alias: &str,
    upstream: TcpStream,
    spec: &Spec,
    timeout: Duration,
) -> Outcome {
    let listener = match TcpListener::bind(("127.0.0.1", 0)).await {
        Ok(l) => l,
        Err(e) => {
            return Outcome {
                error: Some(format!("could not open the local relay: {e}")),
                ..Outcome::default()
            }
        }
    };
    let relay_port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let relay = tokio::spawn(async move {
        let mut upstream = upstream;
        if let Ok((mut local, _)) = listener.accept().await {
            drop(listener);
            let _ = tokio::io::copy_bidirectional(&mut local, &mut upstream).await;
        }
    });
    let connect_timeout = timeout.as_secs().clamp(1, 30);
    let program = Program {
        path: client.to_path_buf(),
        ..Program::default()
    };
    let req = RunRequest {
        argv: argv(
            key,
            &work.join("known_hosts"),
            user,
            alias,
            relay_port,
            connect_timeout,
            &spec.command,
        ),
        stdin: spec.stdin.clone(),
        env: Vec::new(),
        timeout,
    };
    let ran = program::run(&program, work, req).await;
    relay.abort();
    let stderr = String::from_utf8_lossy(&ran.stderr).into_owned();
    if let Some(e) = ran.spawn_error {
        return Outcome {
            error: Some(e),
            ..Outcome::default()
        };
    }
    let client_failed = ran.exit_code == Some(CLIENT_FAILED);
    Outcome {
        exit_code: ran.exit_code.filter(|_| !client_failed),
        client_failed,
        denied: client_failed && stderr.contains("Permission denied"),
        host_key_changed: client_failed
            && (stderr.contains("HOST IDENTIFICATION HAS CHANGED")
                || stderr.contains("Host key verification failed")),
        timed_out: ran.timed_out,
        duration_ms: ran.duration_ms,
        stdout: String::from_utf8_lossy(&ran.stdout).into_owned(),
        stderr,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_is_read_strictly() {
        let ok = spec(&json!({"command": "id", "port": 2222, "user": "guest"})).unwrap();
        assert_eq!((ok.port, ok.user.as_deref()), (Some(2222), Some("guest")));
        for bad in [
            json!({"command": ""}),
            json!({"command": "id", "port": 0}),
            json!({"command": "id", "user": "-oProxyCommand=x"}),
            json!({"command": "id", "user": "a b"}),
            json!({"command": "id", "stdin": 3}),
            json!({"command": "id", "timeoutMs": -1}),
        ] {
            assert!(spec(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_client_reads_no_config_and_offers_only_the_identity_key() {
        let a = argv(
            Some(Path::new("/w/key")),
            Path::new("/w/known_hosts"),
            "alice",
            "ssh.example.com",
            4022,
            5,
            "cat notes",
        );
        let joined = a.join(" ");
        assert!(joined.starts_with("-F /dev/null") || joined.starts_with("-F NUL"));
        for want in [
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "PasswordAuthentication=no",
            "PubkeyAuthentication=yes",
            "HostKeyAlias=ssh.example.com",
            "-i /w/key",
            "-p 4022 -l alice 127.0.0.1 -- cat notes",
        ] {
            assert!(joined.contains(want), "{want} in {joined}");
        }
        let keyless = argv(None, Path::new("/w/k"), "guest", "h", 1, 1, "id").join(" ");
        assert!(keyless.contains("PubkeyAuthentication=no"));
        assert!(!keyless.contains(" -i "));
    }
}
