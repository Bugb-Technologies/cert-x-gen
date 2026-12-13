//! `cxg.sse`: a Server-Sent Events stream cxg holds as the identity.
//!
//! The Python engine opens an `EventSource` in the identity's page, which hears an unnamed
//! event and only the named ones a kit lists. Here cxg makes the GET itself with the
//! identity's headers and parses the stream, so every event reaches the kit whatever it is
//! called. Collection settles the way the Python one does: on a quiet window, on the
//! deadline, at the event cap, or when the server ends the stream.
//!
// @comment -- "A stream never ends by design, so every bound is cxg's: the deadline is capped under the stall watchdog, the event count and each event's data are capped before anything reaches evidence, and the connection is dropped on every exit path."
// @comment -- "opened follows EventSource: a 200 with Content-Type text/event-stream. Anything else is opened:false with the status, so a refused subscription and a page that is not a feed are not read as an empty feed."

use serde_json::{json, Value};
use std::time::Duration;

/// Hard ceiling on one stream, under the stall watchdog's 90 s.
pub const MAX_STREAM_MS: f64 = 20_000.0;
/// Events kept from one stream.
pub const MAX_EVENTS: usize = 50;
/// Characters kept from one event's data.
pub const MAX_DATA_CHARS: usize = 4096;
/// Bytes read from one stream at most.
pub const MAX_READ_BYTES: usize = 1024 * 1024;

/// One dispatched event, as `EventSource` would hand it on: `event` is empty for an unnamed
/// event and for one named `message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The event's name, or empty.
    pub event: String,
    /// The last event id in force when it was dispatched.
    pub id: String,
    /// The data lines, joined by newlines.
    pub data: String,
}

/// The event-stream parser the HTML standard defines, fed bytes as they arrive.
#[derive(Debug, Default)]
pub struct Parser {
    line: Vec<u8>,
    after_cr: bool,
    event: String,
    data: String,
    has_data: bool,
    last_id: String,
    started: bool,
}

impl Parser {
    /// Feed `bytes`; answers every event they completed.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Event> {
        let mut out = Vec::new();
        for &b in bytes {
            if self.after_cr {
                self.after_cr = false;
                if b == b'\n' {
                    continue;
                }
            }
            match b {
                b'\r' => {
                    self.after_cr = true;
                    self.end_line(&mut out);
                }
                b'\n' => self.end_line(&mut out),
                _ => self.line.push(b),
            }
        }
        out
    }

    fn end_line(&mut self, out: &mut Vec<Event>) {
        let mut line = std::mem::take(&mut self.line);
        if !self.started {
            self.started = true;
            if line.starts_with(b"\xEF\xBB\xBF") {
                line.drain(..3);
            }
        }
        if line.is_empty() {
            if self.has_data {
                out.push(Event {
                    event: if self.event == "message" {
                        String::new()
                    } else {
                        std::mem::take(&mut self.event)
                    },
                    id: self.last_id.clone(),
                    data: std::mem::take(&mut self.data),
                });
            }
            self.event.clear();
            self.data.clear();
            self.has_data = false;
            return;
        }
        if line[0] == b':' {
            return;
        }
        let text = String::from_utf8_lossy(&line);
        let (field, value) = match text.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (text.as_ref(), ""),
        };
        match field {
            "event" => self.event = value.to_string(),
            "data" => {
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(value);
                self.has_data = true;
            }
            "id" if !value.contains('\0') => self.last_id = value.to_string(),
            _ => {}
        }
    }
}

/// The bounds a kit asked for, clamped.
#[derive(Debug, Clone)]
pub struct Bounds {
    /// The whole stream.
    pub timeout: Duration,
    /// Silence after which the stream is settled.
    pub quiet: Duration,
    /// Events kept.
    pub max_events: usize,
    /// The named events the kit listens for, when it names any. An unnamed event is always
    /// kept, as `EventSource.onmessage` keeps it; `None` keeps every named event too.
    pub names: Option<Vec<String>>,
}

impl Bounds {
    /// Whether the kit listens for this event.
    pub fn keeps(&self, event: &Event) -> bool {
        event.event.is_empty()
            || self
                .names
                .as_ref()
                .is_none_or(|names| names.contains(&event.event))
    }

    /// `_clamp` on `timeoutMs`, `quietMs` and `maxEvents`.
    pub fn from_args(args: &Value) -> Self {
        let clamp = |key: &str, default: f64, ceiling: f64| {
            args.get(key)
                .and_then(Value::as_f64)
                .filter(|v| *v > 0.0)
                .unwrap_or(default)
                .clamp(1.0, ceiling)
        };
        Bounds {
            timeout: Duration::from_millis(clamp("timeoutMs", 8000.0, MAX_STREAM_MS) as u64),
            quiet: Duration::from_millis(clamp("quietMs", 2500.0, MAX_STREAM_MS) as u64),
            max_events: clamp("maxEvents", 50.0, MAX_EVENTS as f64) as usize,
            names: args.get("events").and_then(Value::as_array).map(|names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|n| !n.is_empty() && *n != "message")
                    .map(|n| n.chars().take(64).collect())
                    .take(32)
                    .collect()
            }),
        }
    }
}

/// What one stream gave.
#[derive(Debug, Default)]
pub struct Collected {
    /// The events, capped.
    pub events: Vec<Event>,
    /// `quiet`, `deadline`, `max_events`, `closed` or `error`.
    pub reason: String,
    /// Why the stream failed, when it did.
    pub error: String,
}

/// Read `response` until it goes quiet, the deadline passes, the cap is reached or it ends.
/// The caller has already decided the stream opened.
pub async fn collect(mut response: reqwest::Response, bounds: Bounds) -> Collected {
    let mut parser = Parser::default();
    let mut out = Collected::default();
    let deadline = tokio::time::Instant::now() + bounds.timeout;
    // Quiet is measured from the last event kept, not the last byte read: a feed that
    // sends only keep-alive comments has said nothing to this identity.
    let mut quiet_until = tokio::time::Instant::now() + bounds.quiet;
    let mut read = 0usize;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            out.reason = "deadline".into();
            break;
        }
        if now >= quiet_until {
            out.reason = "quiet".into();
            break;
        }
        let wait = quiet_until.min(deadline) - now;
        match tokio::time::timeout(wait, response.chunk()).await {
            Err(_) => {
                out.reason = if tokio::time::Instant::now() >= deadline {
                    "deadline"
                } else {
                    "quiet"
                }
                .into();
                break;
            }
            Ok(Ok(None)) => {
                out.reason = "closed".into();
                break;
            }
            Ok(Err(e)) => {
                out.reason = "closed".into();
                out.error = e.to_string();
                break;
            }
            Ok(Ok(Some(chunk))) => {
                read += chunk.len();
                for mut event in parser.feed(&chunk) {
                    if !bounds.keeps(&event) {
                        continue;
                    }
                    quiet_until = tokio::time::Instant::now() + bounds.quiet;
                    if event.data.chars().count() > MAX_DATA_CHARS {
                        event.data = event.data.chars().take(MAX_DATA_CHARS).collect();
                    }
                    out.events.push(event);
                    if out.events.len() >= bounds.max_events {
                        out.reason = "max_events".into();
                        return out;
                    }
                }
                if read >= MAX_READ_BYTES {
                    out.reason = "max_bytes".into();
                    break;
                }
            }
        }
    }
    out
}

/// The result as a kit reads it.
pub fn to_value(opened: bool, status: u16, collected: &Collected) -> Value {
    json!({
        "opened": opened,
        "status": status,
        "received": collected.events.iter()
            .map(|e| json!({"event": e.event, "id": e.id, "data": e.data}))
            .collect::<Vec<_>>(),
        "reason": collected.reason,
        "error": collected.error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_parsed_across_chunks_and_line_endings() {
        let mut p = Parser::default();
        let mut got = p.feed(b"\xEF\xBB\xBF: hello\r\nid: 7\r\nevent: note\r\ndata: a");
        assert!(got.is_empty());
        got.extend(p.feed(b"lice\r\ndata:two\r\n\r\ndata: plain\n\nevent: message\ndata: m\r\r"));
        assert_eq!(
            got,
            vec![
                Event {
                    event: "note".into(),
                    id: "7".into(),
                    data: "alice\ntwo".into()
                },
                Event {
                    event: String::new(),
                    id: "7".into(),
                    data: "plain".into()
                },
                Event {
                    event: String::new(),
                    id: "7".into(),
                    data: "m".into()
                },
            ]
        );
    }

    #[test]
    fn an_event_with_no_data_is_not_dispatched_and_its_name_does_not_leak() {
        let mut p = Parser::default();
        assert!(p.feed(b"event: ping\n\n").is_empty());
        assert_eq!(p.feed(b"data: x\n\n")[0].event, "");
    }

    #[test]
    fn bounds_are_clamped() {
        let b = Bounds::from_args(&json!({"timeoutMs": 600000, "quietMs": -5, "maxEvents": 900}));
        assert_eq!(b.timeout, Duration::from_millis(20_000));
        assert_eq!(b.quiet, Duration::from_millis(2500));
        assert_eq!(b.max_events, MAX_EVENTS);
    }
}
