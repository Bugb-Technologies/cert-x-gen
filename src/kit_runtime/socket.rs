//! `cxg.socket` in the native kit runtime: raw bytes on a TCP, TLS or UDP socket cxg holds.
//!
//! The TCP/TLS semantics are the Python bridge's socket router (`pentest/js_engine.py`), so a
//! kit written for that bridge runs here unchanged:
//!
//! * `send(data, opts)` writes the bytes once and returns the first read, or nothing when
//!   `readTimeoutMs` runs out (a silence is an observation, never an error);
//! * `exchange(ops, opts)` keeps one connection for an ordered script of `{send}`,
//!   `{readUntil}` and `{readMs}` steps; every read stops at its delimiter, its deadline, EOF
//!   or 64 KiB, and bytes after a delimiter are kept for the next read;
//! * host and port default to the target's own; `alpn` needs `tls`.
//!
//! What it adds is any protocol that is not a byte stream over TCP. `udp: true` sends each
//! `send` as one datagram and reads datagrams back, so DNS, SNMP, syslog, game and IoT
//! protocols are a script, not a new primitive. And a kit may write `__CXG_TOKEN__` where an
//! identity's bearer token goes in the protocol; cxg puts it in on the wire only.
//!
//! @comment -- "Every failure is an outcome, never an Err: a refused connection, a reset and a read that timed out are results a probe reasons about, and an Err would read as a probe that found nothing."
//! @comment -- "Certificates are not verified on the TLS form, as on every other kit request here: test targets routinely present self-signed certificates, and the host was already held to the run's declared scope before anything opened."

use super::race;
use base64::Engine as _;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::Instant;
use tokio_rustls::rustls;

/// Ceiling on bytes one read step keeps: the result goes into evidence and report.json.
pub const MAX_READ_BYTES: usize = 64 * 1024;
/// The read timeout when a kit names none.
pub const DEFAULT_READ_MS: f64 = 5000.0;
/// Ceiling on one read step, whatever a kit asks for.
pub const MAX_READ_MS: f64 = 60_000.0;
/// How long a connection (and its TLS handshake) may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Steps one exchange may hold.
pub const MAX_STEPS: usize = 256;

/// One step of a script.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Write these bytes (one datagram on UDP).
    Send(Vec<u8>),
    /// Read through the first occurrence of these bytes.
    ReadUntil(Vec<u8>),
    /// Collect for this many milliseconds.
    ReadMs(f64),
    /// `send`'s read: the first chunk (or datagram) that arrives.
    ReadOnce,
}

/// What a kit asked for.
#[derive(Debug, Clone)]
pub struct Spec {
    /// The host, when not the target's.
    pub host: Option<String>,
    /// The port, when given.
    pub port: Option<u16>,
    /// TLS over the TCP connection.
    pub tls: bool,
    /// ALPN protocols to offer (TLS only).
    pub alpn: Vec<String>,
    /// Datagrams instead of a stream.
    pub udp: bool,
    /// Bound on each read step.
    pub read_ms: f64,
    /// The script.
    pub steps: Vec<Step>,
    /// `exchange` rather than `send`: the result carries `steps`.
    pub exchange: bool,
}

/// Bytes from a kit value: a Latin-1 string, an array of byte values, `{base64}` or `{hex}`.
pub fn bytes_of(v: &Value, what: &str) -> Result<Vec<u8>, String> {
    match v {
        Value::String(s) => s
            .chars()
            .map(|c| u8::try_from(u32::from(c)).ok())
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(|| {
                format!("{what} is not Latin-1: pass a byte array, {{base64}} or {{hex}} instead")
            }),
        Value::Array(items) => items
            .iter()
            .map(|i| i.as_u64().filter(|&n| n <= 255).map(|n| n as u8))
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(|| format!("{what} must hold byte values 0-255")),
        Value::Object(o) if o.len() == 1 && o.contains_key("base64") => o["base64"]
            .as_str()
            .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
            .ok_or_else(|| format!("{what}.base64 is not base64")),
        Value::Object(o) if o.len() == 1 && o.contains_key("hex") => o["hex"]
            .as_str()
            .and_then(|h| hex::decode(h.replace([' ', ':'], "")).ok())
            .ok_or_else(|| format!("{what}.hex is not hex")),
        _ => Err(format!(
            "{what} must be a string, a byte array, {{base64}} or {{hex}}"
        )),
    }
}

fn read_ms(v: Option<&Value>, what: &str) -> Result<f64, String> {
    match v {
        None | Some(Value::Null) => Ok(DEFAULT_READ_MS),
        Some(Value::Number(n)) => match n.as_f64() {
            Some(ms) if ms.is_finite() && ms > 0.0 => Ok(ms.min(MAX_READ_MS)),
            _ => Err(format!("{what} must be finite and positive")),
        },
        _ => Err(format!("{what} must be a number of milliseconds")),
    }
}

/// Read a kit's options for `send` or `exchange`. Every argument error is returned before
/// anything is opened.
pub fn spec(op: &str, args: &Value) -> Result<Spec, String> {
    let tls = args.get("tls").is_some_and(super::triage::truthy);
    let udp = args.get("udp").is_some_and(super::triage::truthy);
    if tls && udp {
        return Err(
            "tls and udp cannot be combined: TLS runs over a stream; send DTLS records yourself"
                .into(),
        );
    }
    let alpn = match args.get("alpn") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) if a.iter().all(Value::is_string) => a
            .iter()
            .filter_map(|p| p.as_str().map(str::to_string))
            .collect(),
        Some(other) => {
            return Err(format!(
                "alpn must be a list of protocol strings, e.g. ['h2', 'http/1.1'] — got {other}"
            ))
        }
    };
    if !alpn.is_empty() && !tls {
        return Err("alpn requires tls: ALPN is a TLS extension, so a plaintext connection cannot negotiate h2. Pass tls: true, or drop alpn.".into());
    }
    let host = args
        .get("host")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_string);
    let port = match args.get("port") {
        None | Some(Value::Null) => None,
        Some(p) => match p
            .as_u64()
            .or_else(|| p.as_str().and_then(|s| s.parse().ok()))
        {
            Some(n) if (1..=65535).contains(&n) => Some(n as u16),
            _ => return Err(format!("invalid port {p}")),
        },
    };
    let read_ms = read_ms(args.get("readTimeoutMs"), "readTimeoutMs")?;
    let steps = match op {
        "send" => {
            let data = args
                .get("data")
                .cloned()
                .unwrap_or(Value::String(String::new()));
            vec![Step::Send(bytes_of(&data, "data")?), Step::ReadOnce]
        }
        "exchange" => {
            let ops = match args.get("ops") {
                Some(Value::Array(ops)) if !ops.is_empty() => ops,
                _ => return Err("ops must be a non-empty list".into()),
            };
            if ops.len() > MAX_STEPS {
                return Err(format!("ops holds more than {MAX_STEPS} steps"));
            }
            let mut steps = Vec::with_capacity(ops.len());
            for (i, step) in ops.iter().enumerate() {
                let Some((kind, value)) = step
                    .as_object()
                    .filter(|o| o.len() == 1)
                    .and_then(|o| o.iter().next())
                else {
                    return Err(format!("ops[{i}] must contain exactly one operation"));
                };
                let what = format!("ops[{i}].{kind}");
                steps.push(match kind.as_str() {
                    "send" => Step::Send(bytes_of(value, &what)?),
                    "readUntil" => {
                        let delim = bytes_of(value, &what)?;
                        if delim.is_empty() {
                            return Err(format!("{what} must not be empty"));
                        }
                        Step::ReadUntil(delim)
                    }
                    "readMs" => match value.as_f64() {
                        Some(ms) if ms.is_finite() && ms >= 0.0 && !value.is_boolean() => {
                            Step::ReadMs(ms.min(MAX_READ_MS))
                        }
                        _ => return Err(format!("{what} must be finite and non-negative")),
                    },
                    other => return Err(format!("unknown socket script operation {other:?}")),
                });
            }
            steps
        }
        other => {
            return Err(format!(
                "unknown socket operation {other:?} (expected send or exchange)"
            ))
        }
    };
    Ok(Spec {
        host,
        port,
        tls,
        alpn,
        udp,
        read_ms,
        steps,
        exchange: op == "exchange",
    })
}

/// Replace every occurrence of `from` in `bytes` with `to`.
pub fn replace_bytes(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// Latin-1: one char per byte, so a kit sees exactly the bytes that arrived.
pub fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// What happened.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    /// One result per step that ran.
    pub steps: Vec<Value>,
    /// The bytes of each read step, in order, for the exchange record.
    pub reads: Vec<Vec<u8>>,
    /// Bytes written.
    pub bytes_sent: usize,
    /// Whether the connection opened (always, for UDP once the socket is bound).
    pub opened: bool,
    /// The protocol the server selected, when ALPN was offered.
    pub alpn_negotiated: Option<String>,
    /// Why the exchange stopped early.
    pub error: Option<String>,
}

impl Outcome {
    /// Every byte the read steps returned.
    pub fn received(&self) -> Vec<u8> {
        self.reads.concat()
    }

    /// The kit's view, in the Python bridge's shape.
    pub fn to_value(&self, spec: &Spec, host: &str, port: u16) -> Value {
        let received = self.received();
        let mut out = json!({
            "bytes_sent": self.bytes_sent,
            "received": latin1(&received),
            "bytes_received": received.len(),
            "host": host,
            "port": port,
            "tls": spec.tls,
            "udp": spec.udp,
            "alpn_negotiated": self.alpn_negotiated,
        });
        if spec.exchange {
            out["steps"] = Value::Array(self.steps.clone());
        }
        if let Some(e) = &self.error {
            out["error"] = json!(e);
        }
        out
    }
}

/// An argument error, in the shape a kit expects back.
pub fn not_opened(reason: &str, exchange: bool) -> Value {
    let mut out = json!({"error": reason, "bytes_sent": 0, "received": "", "bytes_received": 0});
    if exchange {
        out["steps"] = json!([]);
    }
    out
}

enum Conn {
    Stream(race::Stream),
    Datagram(UdpSocket),
}

impl Conn {
    async fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Conn::Stream(s) => {
                s.write_all(bytes).await?;
                s.flush().await
            }
            Conn::Datagram(u) => u.send(bytes).await.map(|_| ()),
        }
    }

    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Stream(s) => s.read(buf).await,
            Conn::Datagram(u) => u.recv(buf).await,
        }
    }

    fn is_datagram(&self) -> bool {
        matches!(self, Conn::Datagram(_))
    }
}

/// One read step: to a delimiter, a deadline, EOF or the cap, keeping any bytes that follow
/// a delimiter for the next read.
async fn read_step(
    conn: &mut Conn,
    pending: &mut Vec<u8>,
    step: &Step,
    read_ms: f64,
) -> (Value, Vec<u8>, Option<String>) {
    let mut data = std::mem::take(pending);
    let window = match step {
        Step::ReadMs(ms) => *ms,
        _ => read_ms,
    };
    let deadline = Instant::now() + Duration::from_secs_f64(window / 1000.0);
    let (mut timed_out, mut eof, mut found, mut error) = (false, false, false, None);
    let mut buf = vec![0u8; MAX_READ_BYTES];
    loop {
        if let Step::ReadUntil(delim) = step {
            if let Some(pos) = data
                .windows(delim.len())
                .position(|w| w == delim.as_slice())
            {
                let end = pos + delim.len();
                *pending = data.split_off(end);
                found = true;
                break;
            }
        }
        if *step == Step::ReadOnce && !data.is_empty() {
            break;
        }
        if data.len() >= MAX_READ_BYTES {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            timed_out = true;
            break;
        }
        let room = if conn.is_datagram() {
            MAX_READ_BYTES
        } else {
            MAX_READ_BYTES - data.len()
        };
        match tokio::time::timeout(deadline - now, conn.read(&mut buf[..room])).await {
            Err(_) => {
                timed_out = true;
                break;
            }
            Ok(Ok(0)) if !conn.is_datagram() => {
                eof = true;
                break;
            }
            Ok(Ok(n)) => {
                let keep = n.min(MAX_READ_BYTES - data.len());
                data.extend_from_slice(&buf[..keep]);
            }
            Ok(Err(e)) => {
                error = Some(e.to_string());
                break;
            }
        }
    }
    let kind = match step {
        Step::ReadUntil(_) => "readUntil",
        Step::ReadMs(_) => "readMs",
        _ => "read",
    };
    let mut result = json!({
        "op": kind,
        "received": latin1(&data),
        "bytes_received": data.len(),
        "timed_out": timed_out,
        "eof": eof,
        "limit_reached": data.len() >= MAX_READ_BYTES && !found,
    });
    if kind == "readUntil" {
        result["delimiter_found"] = json!(found);
    }
    (result, data, error)
}

/// Open the connection: UDP to the pinned address, TCP through the scope route when one runs,
/// TLS over it when asked.
async fn open(
    host: &str,
    port: u16,
    spec: &Spec,
    proxy: Option<&str>,
    udp_addr: Option<SocketAddr>,
) -> Result<(Conn, Option<String>), String> {
    if spec.udp {
        let addr = udp_addr.ok_or_else(|| format!("{host} did not resolve"))?;
        let local: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().expect("literal")
        } else {
            "0.0.0.0:0".parse().expect("literal")
        };
        let sock = UdpSocket::bind(local).await.map_err(|e| e.to_string())?;
        sock.connect(addr).await.map_err(|e| e.to_string())?;
        return Ok((Conn::Datagram(sock), None));
    }
    let opened = tokio::time::timeout(CONNECT_TIMEOUT, async {
        let tcp = race::open_tcp(host, port, proxy).await?;
        let _ = tcp.set_nodelay(true);
        if !spec.tls {
            return Ok::<_, std::io::Error>((Conn::Stream(Box::new(tcp)), None));
        }
        let config =
            race::tls_config_offering(spec.alpn.iter().map(|p| p.as_bytes().to_vec()).collect())?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(std::io::Error::other)?;
        let tls = connector.connect(name, tcp).await?;
        let alpn = tls
            .get_ref()
            .1
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned());
        Ok((Conn::Stream(Box::new(tls)), alpn))
    })
    .await;
    match opened {
        Err(_) => Err(format!(
            "connecting to {host}:{port} took longer than {}s",
            CONNECT_TIMEOUT.as_secs()
        )),
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok(conn)) => Ok(conn),
    }
}

/// Run a script on one connection. `expand` puts the identity's token in place of the
/// placeholder in what is written; the steps the kit sees keep its own bytes.
pub async fn run(
    host: &str,
    port: u16,
    spec: &Spec,
    proxy: Option<&str>,
    udp_addr: Option<SocketAddr>,
    expand: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Outcome {
    let mut out = Outcome::default();
    let (mut conn, alpn) = match open(host, port, spec, proxy, udp_addr).await {
        Ok(c) => c,
        Err(e) => {
            out.error = Some(e);
            return out;
        }
    };
    out.opened = true;
    out.alpn_negotiated = alpn;
    let mut pending = Vec::new();
    for step in &spec.steps {
        match step {
            Step::Send(bytes) => {
                let wire = expand(bytes);
                if let Err(e) = conn.write(&wire).await {
                    out.error = Some(e.to_string());
                    break;
                }
                out.bytes_sent += wire.len();
                out.steps
                    .push(json!({"op": "send", "bytes_sent": wire.len()}));
            }
            read => {
                let (result, data, error) =
                    read_step(&mut conn, &mut pending, read, spec.read_ms).await;
                out.steps.push(result);
                out.reads.push(data);
                if error.is_some() {
                    out.error = error;
                    break;
                }
            }
        }
    }
    if let Conn::Stream(mut s) = conn {
        let _ = tokio::time::timeout(Duration::from_millis(200), s.shutdown()).await;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kit_names_bytes_as_text_numbers_base64_or_hex() {
        assert_eq!(bytes_of(&json!("ab\u{ff}"), "d").unwrap(), b"ab\xff");
        assert!(bytes_of(&json!("é€"), "d").unwrap_err().contains("Latin-1"));
        assert_eq!(bytes_of(&json!([0, 255]), "d").unwrap(), [0, 255]);
        assert!(bytes_of(&json!([256]), "d").is_err());
        assert_eq!(bytes_of(&json!({"base64": "AAE="}), "d").unwrap(), [0, 1]);
        assert_eq!(
            bytes_of(&json!({"hex": "de ad"}), "d").unwrap(),
            [0xde, 0xad]
        );
    }

    #[test]
    fn arguments_are_refused_before_anything_opens() {
        let bad = |op: &str, args: Value| spec(op, &args).unwrap_err();
        assert!(bad("send", json!({"tls": true, "udp": true})).contains("cannot be combined"));
        assert!(bad("send", json!({"alpn": ["h2"]})).contains("requires tls"));
        assert!(bad("exchange", json!({"ops": []})).contains("non-empty"));
        assert!(bad("exchange", json!({"ops": [{"readUntil": ""}]})).contains("must not be empty"));
        assert!(
            bad("exchange", json!({"ops": [{"send": "a", "readMs": 1}]})).contains("exactly one")
        );
        assert!(bad("exchange", json!({"ops": [{"poke": 1}]})).contains("unknown"));
        assert!(bad("send", json!({"port": 70000})).contains("invalid port"));
        let s = spec(
            "exchange",
            &json!({"ops": [{"send": "x"}, {"readMs": 10}], "udp": true}),
        )
        .unwrap();
        assert!(s.udp && s.exchange);
        assert_eq!(s.steps, [Step::Send(b"x".to_vec()), Step::ReadMs(10.0)]);
    }

    #[test]
    fn the_token_placeholder_is_replaced_wherever_it_appears() {
        assert_eq!(
            replace_bytes(b"AUTH __T__ x __T__", b"__T__", b"tok"),
            b"AUTH tok x tok"
        );
    }

    #[tokio::test]
    async fn a_stream_keeps_bytes_after_a_delimiter_for_the_next_read() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut b = [0u8; 16];
            let _ = s.read(&mut b).await;
            s.write_all(b"HEAD\r\n\r\nBODY").await.unwrap();
        });
        let spec = spec(
            "exchange",
            &json!({"ops": [{"send": "hi"}, {"readUntil": "\r\n\r\n"}, {"readMs": 300}]}),
        )
        .unwrap();
        let out = run("127.0.0.1", port, &spec, None, None, &|b| b.to_vec()).await;
        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(out.reads, [b"HEAD\r\n\r\n".to_vec(), b"BODY".to_vec()]);
        assert_eq!(out.steps[1]["delimiter_found"], json!(true));
    }

    #[tokio::test]
    async fn a_datagram_is_one_send_and_one_read() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            let (n, from) = server.recv_from(&mut b).await.unwrap();
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&b[..n]);
            server.send_to(&reply, from).await.unwrap();
        });
        let spec = spec(
            "send",
            &json!({"data": {"hex": "0102"}, "udp": true, "readTimeoutMs": 2000}),
        )
        .unwrap();
        let out = run("127.0.0.1", addr.port(), &spec, None, Some(addr), &|b| {
            b.to_vec()
        })
        .await;
        assert_eq!(out.received(), b"echo:\x01\x02");
        assert_eq!(out.bytes_sent, 2);
    }
}
