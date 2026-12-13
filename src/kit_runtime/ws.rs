//! `cxg.ws` in the native kit runtime: one WebSocket exchange, opened by cxg as an identity.
//!
//! The semantics are the Python bridge's `_WS_EXCHANGE_JS` (`pentest/js_engine.py`), so a kit
//! written for that bridge runs here unchanged:
//!
//! * without a `script`, every `messages` entry is sent on open and frames are collected until
//!   the server closes or `timeoutMs` runs out;
//! * with a `script`, `send` and `expect` steps run in order; an `expect` waits for a frame it
//!   matches (a string matches a whole text frame, an object a recursive subset of a JSON frame
//!   or of `{base64}` for a binary one), each matched frame is used once, and the exchange
//!   closes as soon as the last step is done;
//! * `timeoutMs` bounds the whole exchange, handshake included; text frames keep 4096
//!   characters and binary frames come back whole as `{base64}`.
//!
//! What differs is who holds the socket. Here it is cxg's own, opened through the scope route's
//! `CONNECT` when one runs (the race transport's `connect`), so the frames a kit receives are
//! frames cxg received, and the proof rules can read them.
//!
//! @comment -- "Every failure is an outcome, never an Err: a handshake the server refuses, a socket that drops and a script that never matched are all results a probe reasons about, and an Err would read as a probe that found nothing."

use super::race;
use base64::Engine as _;
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

/// Characters kept from one text frame, as in the Python bridge.
pub const FRAME_TEXT_MAX: usize = 4096;
/// Frames kept from one exchange: they go into evidence, and a chatty socket must not
/// dominate a report.
pub const FRAMES_MAX: usize = 500;
/// Stands for the bearer token of the identity an exchange runs as, in the URL or in a sent
/// message. WebSocket servers often take the token in the query, since a browser cannot set
/// `Authorization` on a socket; a kit names the role and cxg puts the token in on the wire.
pub const TOKEN_PLACEHOLDER: &str = "__CXG_TOKEN__";
/// The exchange timeout when a kit names none.
pub const DEFAULT_TIMEOUT_MS: f64 = 5000.0;
/// Ceiling on one exchange, whatever a kit asks for.
pub const MAX_TIMEOUT_MS: f64 = 60_000.0;

/// One step of a script.
#[derive(Debug, Clone)]
pub enum Step {
    /// Send this value: a string as it is, anything else as JSON.
    Send(Value),
    /// Wait for a frame matching this, within an optional per-step bound.
    Expect(Value, Option<Duration>),
}

/// What a kit asked for.
#[derive(Debug, Clone)]
pub struct Spec {
    /// Sent on open when there is no script.
    pub messages: Vec<Value>,
    /// The subprotocols offered in the handshake.
    pub protocols: Vec<String>,
    /// The ordered exchange, when given.
    pub script: Option<Vec<Step>>,
    /// The bound on the whole exchange.
    pub timeout: Duration,
}

/// Read a kit's options. An invalid script is the bridge's own error string, returned as the
/// exchange's outcome before anything is opened.
pub fn spec(args: &Value) -> Result<Spec, String> {
    let messages = match args.get("messages") {
        Some(Value::Array(a)) => a.clone(),
        _ => Vec::new(),
    };
    let protocols = match args.get("protocols") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|p| p.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(p)) => vec![p.clone()],
        _ => Vec::new(),
    };
    let ms = args
        .get("timeoutMs")
        .and_then(Value::as_f64)
        .filter(|ms| ms.is_finite() && *ms > 0.0)
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .min(MAX_TIMEOUT_MS);
    let invalid =
        || "script must contain send or expect operations with positive timeouts".to_string();
    let script = match args.get("script") {
        None | Some(Value::Null) => None,
        Some(Value::Array(ops)) => {
            let mut steps = Vec::new();
            for op in ops {
                let Some(op) = op.as_object() else {
                    return Err(invalid());
                };
                let step_ms = match op.get("timeoutMs") {
                    None => None,
                    Some(v) => match v.as_f64() {
                        Some(ms) if ms.is_finite() && ms > 0.0 => Some(ms.min(MAX_TIMEOUT_MS)),
                        _ => return Err(invalid()),
                    },
                };
                match (op.get("send"), op.get("expect")) {
                    (Some(v), None) => steps.push(Step::Send(v.clone())),
                    (None, Some(v)) => steps.push(Step::Expect(
                        v.clone(),
                        step_ms.map(|ms| Duration::from_millis(ms as u64)),
                    )),
                    _ => return Err(invalid()),
                }
            }
            Some(steps)
        }
        Some(_) => return Err(invalid()),
    };
    Ok(Spec {
        messages,
        protocols,
        script,
        timeout: Duration::from_millis(ms as u64),
    })
}

/// The WebSocket URL a kit's argument names: a path joins the target's origin, an `http(s)`
/// URL takes the matching `ws(s)` scheme, and a `ws(s)` URL is used as written.
pub fn ws_url(target: &str, url: &str) -> String {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("ws://") || lower.starts_with("wss://") {
        return url.to_string();
    }
    let http = super::resolve_http_url(target, url);
    if let Some(rest) = http.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = http.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        http
    }
}

/// The `http(s)` form of a WebSocket URL: the one scope and origin check reads the host out of
/// it, so a WebSocket is held to the same bounds as every other request.
pub fn http_form(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = url.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        url.to_string()
    }
}

/// The text a value is sent as: a string as written, anything else as JSON.
pub fn wire_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// One frame as a kit receives it: text (capped), or `{base64}` for binary.
fn frame_value(message: &Message) -> Option<(Value, Vec<u8>)> {
    match message {
        Message::Text(t) => {
            let text: String = t.as_str().chars().take(FRAME_TEXT_MAX).collect();
            Some((Value::String(text), t.as_bytes().to_vec()))
        }
        Message::Binary(b) => Some((
            json!({"base64": base64::engine::general_purpose::STANDARD.encode(b)}),
            b.to_vec(),
        )),
        _ => None,
    }
}

/// The bridge's `subset`: objects and arrays match recursively by key, scalars by equality.
fn subset(actual: &Value, expected: &Value) -> bool {
    match expected {
        Value::Object(e) => match actual {
            Value::Object(a) => e
                .iter()
                .all(|(k, v)| a.get(k).is_some_and(|av| subset(av, v))),
            _ => false,
        },
        Value::Array(e) => match actual {
            Value::Array(a) => e
                .iter()
                .enumerate()
                .all(|(i, v)| a.get(i).is_some_and(|av| subset(av, v))),
            _ => false,
        },
        scalar => json_eq(actual, scalar),
    }
}

/// JavaScript `===` over JSON scalars: numbers compare by value.
fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        _ => a == b,
    }
}

/// The bridge's `matches`: a string expects a whole text frame; anything else is matched
/// against the frame parsed as JSON (a binary frame is its `{base64}` object).
pub fn matches(frame: &Value, expected: &Value) -> bool {
    if let Value::String(e) = expected {
        return frame.as_str() == Some(e.as_str());
    }
    let value = match frame {
        Value::String(s) => match serde_json::from_str::<Value>(s) {
            Ok(v) => v,
            Err(_) => return false,
        },
        other => other.clone(),
    };
    subset(&value, expected)
}

/// A frame cxg received, with the bytes it arrived as.
#[derive(Debug, Clone)]
pub struct Frame {
    /// What the kit sees.
    pub value: Value,
    /// The frame's payload as received (text frames uncapped).
    pub bytes: Vec<u8>,
}

/// What one exchange came to.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    /// Whether the handshake completed.
    pub opened: bool,
    /// Every frame received, in order.
    pub frames: Vec<Frame>,
    /// The script's step results.
    pub exchange: Vec<Value>,
    /// The negotiated subprotocol.
    pub protocol: String,
    /// The server's close code, 0 when cxg closed first or no close arrived.
    pub close_code: u16,
    /// Why the exchange ended early, if it did.
    pub error: String,
    /// Whether every script step ran (None without a script).
    pub script_completed: Option<bool>,
    /// Whether a timeout ended it.
    pub timed_out: bool,
    /// The HTTP status of a refused handshake.
    pub handshake_status: Option<u16>,
    /// What was sent, in order, as the kit wrote it.
    pub sent: Vec<String>,
}

impl Outcome {
    /// The result a kit receives, the bridge's shape.
    pub fn to_value(&self) -> Value {
        let mut out = json!({
            "opened": self.opened,
            "received": self.frames.iter().map(|f| f.value.clone()).collect::<Vec<_>>(),
            "exchange": self.exchange,
            "protocol": self.protocol,
            "close_code": self.close_code,
            "error": self.error,
            "script_completed": self.script_completed,
            "timed_out": self.timed_out,
        });
        if let Some(status) = self.handshake_status {
            out["handshake_status"] = json!(status);
        }
        out
    }
}

/// An outcome that never opened a socket.
pub fn not_opened(error: impl Into<String>, scripted: bool) -> Outcome {
    Outcome {
        error: error.into(),
        script_completed: scripted.then_some(false),
        ..Outcome::default()
    }
}

/// Run one exchange. `expand` turns the text a kit wrote into what goes on the wire (it puts
/// in what only the engine may hold); `Outcome::sent` keeps the kit's own text.
pub async fn exchange(
    url: &str,
    headers: &[(String, String)],
    spec: &Spec,
    proxy: Option<&str>,
    expand: &dyn Fn(&str) -> String,
) -> Outcome {
    let scripted = spec.script.is_some();
    let deadline = Instant::now() + spec.timeout;
    let wire_url = expand(url);
    let Some(target) = race::split(&http_form(&wire_url)) else {
        return not_opened(format!("not a WebSocket URL: {url}"), scripted);
    };
    let mut request = match wire_url.as_str().into_client_request() {
        Ok(r) => r,
        Err(e) => return not_opened(format!("not a WebSocket URL: {e}"), scripted),
    };
    for (name, value) in headers {
        let (Ok(name), Ok(value)) = (
            name.parse::<tokio_tungstenite::tungstenite::http::HeaderName>(),
            HeaderValue::from_str(value),
        ) else {
            continue;
        };
        request.headers_mut().insert(name, value);
    }
    if !spec.protocols.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&spec.protocols.join(", ")) {
            request.headers_mut().insert("Sec-WebSocket-Protocol", v);
        }
    }
    let handshake = async {
        let (stream, _) = race::connect(&target, proxy, false).await?;
        tokio_tungstenite::client_async(request, stream)
            .await
            .map_err(|e| match e {
                WsError::Http(response) => std::io::Error::other(HandshakeRefused(
                    response.status().as_u16(),
                    response
                        .body()
                        .as_deref()
                        .map(|b| String::from_utf8_lossy(&b[..b.len().min(300)]).into_owned())
                        .unwrap_or_default(),
                )),
                other => std::io::Error::other(other.to_string()),
            })
    };
    let opened = match tokio::time::timeout_at(deadline.into(), handshake).await {
        Err(_) => {
            let mut out = not_opened("", scripted);
            out.timed_out = true;
            return out;
        }
        Ok(Err(e)) => {
            let refused = e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<HandshakeRefused>())
                .cloned();
            return match refused {
                Some(HandshakeRefused(status, body)) => {
                    let mut out = not_opened(
                        format!(
                            "the server refused the handshake with HTTP {status}{}",
                            if body.trim().is_empty() {
                                String::new()
                            } else {
                                format!(": {}", body.trim())
                            }
                        ),
                        scripted,
                    );
                    out.handshake_status = Some(status);
                    out
                }
                None => not_opened(e.to_string(), scripted),
            };
        }
        Ok(Ok(pair)) => pair,
    };
    let (mut socket, response) = opened;
    let mut out = Outcome {
        opened: true,
        protocol: response
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string(),
        ..Outcome::default()
    };
    let steps = spec.script.clone().unwrap_or_default();
    if !scripted {
        for m in &spec.messages {
            if let Err(e) = send(&mut socket, m, &mut out.sent, expand).await {
                out.error = e.to_string();
                let _ = socket.close(None).await;
                return out;
            }
        }
    }
    let mut step = 0usize;
    let mut cursor = 0usize;
    let mut step_deadline: Option<Instant> = None;
    loop {
        // Run the script as far as the frames received so far allow.
        if scripted {
            while step < steps.len() {
                match &steps[step] {
                    Step::Send(v) => {
                        if let Err(e) = send(&mut socket, v, &mut out.sent, expand).await {
                            out.error = e.to_string();
                            out.script_completed = Some(false);
                            let _ = socket.close(None).await;
                            return out;
                        }
                        out.exchange.push(json!({"op": "send", "sent": true}));
                        step += 1;
                    }
                    Step::Expect(expected, bound) => {
                        let mut hit = None;
                        while cursor < out.frames.len() {
                            let candidate = cursor;
                            cursor += 1;
                            if matches(&out.frames[candidate].value, expected) {
                                hit = Some(candidate);
                                break;
                            }
                        }
                        match hit {
                            Some(index) => {
                                step_deadline = None;
                                out.exchange.push(json!({"op": "expect", "matched": true,
                                    "received_index": index}));
                                step += 1;
                            }
                            None => {
                                if step_deadline.is_none() {
                                    step_deadline =
                                        Some(Instant::now() + bound.unwrap_or(spec.timeout));
                                }
                                break;
                            }
                        }
                    }
                }
            }
            if step == steps.len() {
                out.script_completed = Some(true);
                let _ = socket.close(None).await;
                return out;
            }
        }
        let wait_until = match step_deadline {
            Some(s) if s < deadline => s,
            _ => deadline,
        };
        let next = tokio::time::timeout_at(wait_until.into(), socket.next()).await;
        let expect_unmatched = |out: &mut Outcome, timed_out: bool| {
            if scripted && step < steps.len() && matches!(steps[step], Step::Expect(..)) {
                out.exchange
                    .push(json!({"op": "expect", "matched": false, "timed_out": timed_out}));
            }
            if scripted {
                out.script_completed = Some(false);
            }
        };
        match next {
            Err(_) => {
                let step_expired = step_deadline.is_some_and(|s| s < deadline);
                expect_unmatched(&mut out, true);
                out.timed_out = true;
                if step_expired {
                    out.error = "expect timed out".into();
                }
                let _ = socket.close(None).await;
                return out;
            }
            Ok(None) => {
                expect_unmatched(&mut out, false);
                out.close_code = 1006;
                return out;
            }
            Ok(Some(Err(e))) => {
                expect_unmatched(&mut out, false);
                out.close_code = 1006;
                out.error = e.to_string();
                return out;
            }
            Ok(Some(Ok(Message::Close(frame)))) => {
                expect_unmatched(&mut out, false);
                match frame {
                    Some(f) => {
                        out.close_code = u16::from(f.code);
                        out.error = f.reason.to_string();
                    }
                    None => out.close_code = 1005,
                }
                return out;
            }
            Ok(Some(Ok(message))) => {
                if let Some((value, bytes)) = frame_value(&message) {
                    if out.frames.len() < FRAMES_MAX {
                        out.frames.push(Frame { value, bytes });
                    }
                }
            }
        }
    }
}

/// Send one value, keeping the kit's own text in `sent` and putting `expand`'s on the wire.
async fn send(
    socket: &mut tokio_tungstenite::WebSocketStream<race::Stream>,
    value: &Value,
    sent: &mut Vec<String>,
    expand: &dyn Fn(&str) -> String,
) -> Result<(), WsError> {
    let text = wire_text(value);
    let wire = expand(&text);
    sent.push(text);
    socket.send(Message::text(wire)).await
}

#[derive(Debug, Clone)]
struct HandshakeRefused(u16, String);

impl std::fmt::Display for HandshakeRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the server refused the handshake with HTTP {}", self.0)
    }
}

impl std::error::Error for HandshakeRefused {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_joins_the_target_with_the_websocket_scheme() {
        assert_eq!(
            ws_url("http://127.0.0.1:8811", "/ws/reports?token=x"),
            "ws://127.0.0.1:8811/ws/reports?token=x"
        );
        assert_eq!(
            ws_url("https://app.example", "https://app.example/socket"),
            "wss://app.example/socket"
        );
        assert_eq!(ws_url("http://a", "wss://b/x"), "wss://b/x");
        assert_eq!(http_form("wss://b/x"), "https://b/x");
    }

    #[test]
    fn an_expectation_matches_the_way_the_bridge_matches() {
        let frame = json!("{\"report\":{\"id\":1,\"title\":\"net\"}}");
        assert!(matches(&frame, &json!({"report": {"id": 1}})));
        assert!(matches(&frame, &json!({"report": {"id": 1.0}})));
        assert!(!matches(&frame, &json!({"report": {"id": 2}})));
        assert!(!matches(&frame, &json!("{\"report\"")));
        assert!(matches(&json!("pong"), &json!("pong")));
        assert!(!matches(&json!("not json"), &json!({"a": 1})));
        assert!(matches(
            &json!({"base64": "AAE="}),
            &json!({"base64": "AAE="})
        ));
    }

    #[test]
    fn a_script_without_send_or_expect_is_refused_before_anything_opens() {
        assert!(spec(&json!({"script": [{"send": "a", "expect": "b"}]})).is_err());
        assert!(spec(&json!({"script": [{"expect": "b", "timeoutMs": 0}]})).is_err());
        assert!(spec(&json!({"script": "x"})).is_err());
        let ok = spec(&json!({"script": [{"send": {"a": 1}}, {"expect": "b", "timeoutMs": 10}]}))
            .unwrap();
        assert_eq!(ok.script.unwrap().len(), 2);
        assert_eq!(
            spec(&json!({})).unwrap().timeout,
            Duration::from_millis(5000)
        );
    }
}
