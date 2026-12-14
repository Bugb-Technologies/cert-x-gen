//! What cxg received, whatever the channel it arrived on.
//!
//! Every primitive that talks to the target records what came back as one `Received` per part
//! (an HTTP response body, a WebSocket frame, and later a socket read, a process's output or a
//! file cxg read back), under the identity it ran as. The proof rules read these records and
//! nothing a kit wrote, so a rule written once (cross-identity overlap today) holds on every
//! channel without learning about any of them.
//!
//! @comment -- "A record is written only by the engine, from bytes its own socket or client received, and only for a request it routed as a named identity; a kit has no path to append one, which is what lets a proof rule treat a match in these records as something cxg observed rather than something the template claimed."

/// An HTTP request cxg made (`cxg.fetch`, `cxg.raw` and their `As` forms).
pub const HTTP: &str = "http";
/// A WebSocket exchange cxg held (`cxg.ws`).
pub const WEBSOCKET: &str = "websocket";
/// A TCP or TLS socket cxg held (`cxg.socket`).
pub const SOCKET: &str = "socket";
/// UDP datagrams cxg sent and received (`cxg.socket` with `udp: true`).
pub const DATAGRAM: &str = "udp";
/// A gRPC call cxg made over HTTP/2 (`cxg.grpc`).
pub const GRPC: &str = "grpc";
/// Events read off a Server-Sent Events stream.
pub const SSE: &str = "sse";
/// Records a DNS server answered with.
pub const DNS: &str = "dns";
/// What a desktop app's own code returned in its window (`cxg.app`).
pub const APP: &str = "app";
/// What another app's exported component handed cxg's probe app on an Android device
/// (`cxg.app.probe`).
pub const APP_PROBE: &str = "app_probe";
/// `cxg.ssh`: what a command run over SSH printed.
pub const SSH: &str = "ssh";
/// `cxg.chain`: a transaction receipt, or what a node answered a JSON-RPC call with.
pub const CHAIN: &str = "chain";
/// A run of a program target (`cxg.cli.run`): its stdout and stderr.
pub const CLI: &str = "cli";
/// A file cxg read back from a program target's home (`cxg.file.read`).
pub const FILE: &str = "file";

/// Who received a part that no credential was sent for. An exchange that carried none of its
/// identity's credentials (a socket the kit wrote no `__CXG_TOKEN__` into, a DNS question with
/// no transaction key) is not that identity's: the server could not tell who asked. The name
/// is no roster name and never one cxg routed as, so the cross-identity rule can never count
/// it as a side, while the rules that need no identity (a marker coming back) still read it.
// @comment -- "The credential-carried rule: a part counts for an identity only when that identity's credential went out on the exchange (or it is the run's anonymous identity, whose lack of one is the point). Without it a kit could ask the same public question as two profiles and offer the identical answer as a cross-identity leak."
pub const NO_IDENTITY: &str = "(no credential)";

/// One part of what one identity received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// The roster name of the identity the exchange ran as.
    pub identity: String,
    /// Which kind of exchange it came back on.
    pub channel: &'static str,
    /// The part as text (lossy for binary), capped for the proof rules.
    pub text: String,
    /// The SHA-256 of the part's bytes, when the primitive keeps them whole. A claimed 64-hex
    /// digest matches only this, never text.
    pub sha256: Option<String>,
}

/// What a stream of JSON events spells out, field by field. A model streams its answer as
/// many small events (chat-completion chunks, NDJSON lines, WebSocket frames), each carrying a
/// few characters of one field, so a value it wrote is in no single part: a leaked record or
/// a marker comes back split. The events are read from `parts`, the parts one exchange
/// received as one identity on one channel: an SSE body's `data:` lines, NDJSON lines, or each
/// part whole. Every string a field held across the events is joined in order, under the
/// field's path (`choices.0.delta.content`), and a field seen in at least two events gives one
/// line. `None` when fewer than two events parse as JSON or no field repeats, which is every
/// ordinary single reply.
// @comment -- "The joined text is built only from parts the engine's own clients received for one identity on one channel during one exchange, so it is as much the engine's observation as the parts are; a kit cannot add to it. Joining puts adjacent values of one field together, so a value a stream split is seen whole; it cannot make a fresh marker cxg minted out of parts that did not carry it in order."
pub fn joined_stream(parts: &[&str]) -> Option<String> {
    let mut events: Vec<serde_json::Value> = Vec::new();
    for part in parts {
        let data: Vec<&str> = part
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .collect();
        let lines: Vec<&str> = part
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let pieces: Vec<&str> = if !data.is_empty() {
            data
        } else if lines.len() > 1 && lines.iter().all(|l| l.starts_with('{')) {
            lines
        } else {
            vec![part.trim()]
        };
        events.extend(
            pieces
                .iter()
                .filter_map(|p| serde_json::from_str::<serde_json::Value>(p).ok())
                .filter(|v| v.is_object() || v.is_array()),
        );
    }
    if events.len() < 2 {
        return None;
    }
    // path -> (joined text, events it was seen in), in the order paths first appear.
    let mut fields: Vec<(String, String, usize)> = Vec::new();
    for event in &events {
        let mut stack = vec![(String::new(), event)];
        let mut leaves: Vec<(String, &str)> = Vec::new();
        while let Some((path, node)) = stack.pop() {
            let at = |k: &str| {
                if path.is_empty() {
                    k.to_string()
                } else {
                    format!("{path}.{k}")
                }
            };
            match node {
                serde_json::Value::Object(o) => {
                    stack.extend(o.iter().rev().map(|(k, v)| (at(k), v)));
                }
                serde_json::Value::Array(a) => {
                    stack.extend(
                        a.iter()
                            .enumerate()
                            .rev()
                            .map(|(i, v)| (at(&i.to_string()), v)),
                    );
                }
                serde_json::Value::String(s) => leaves.push((path, s)),
                _ => {}
            }
        }
        for (path, text) in leaves {
            match fields.iter_mut().find(|(p, _, _)| *p == path) {
                Some(field) => {
                    field.1.push_str(text);
                    field.2 += 1;
                }
                None => fields.push((path, text.to_string(), 1)),
            }
        }
    }
    let lines: Vec<String> = fields
        .into_iter()
        .filter(|(_, _, seen)| *seen >= 2)
        .map(|(path, text, _)| format!("{path}: {text}"))
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_streamed_answer_is_read_as_the_text_it_spells_out() {
        let body = concat!(
            "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"ref ali\"}}]}\n\n",
            "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"ce-ledger\"}}]}\n\n",
            "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"-4471.\"}}]}\n\n",
            "data: [DONE]\n\n"
        );
        let joined = joined_stream(&[body]).unwrap();
        assert!(
            joined.contains("choices.0.delta.content: ref alice-ledger-4471."),
            "{joined}"
        );
        // A field one event held alone adds nothing.
        assert!(!joined.contains("role"), "{joined}");
        // NDJSON lines (Ollama) and events that arrived as separate parts (SSE events,
        // WebSocket frames) join the same way.
        let ndjson =
            "{\"message\":{\"content\":\"cxgm12\"}}\n{\"message\":{\"content\":\"34ab\"}}\n";
        assert!(joined_stream(&[ndjson]).unwrap().contains("cxgm1234ab"));
        let frames = [
            "{\"delta\":{\"text\":\"cxgm12\"}}",
            "{\"delta\":{\"text\":\"34ab\"}}",
        ];
        assert!(joined_stream(&frames).unwrap().contains("cxgm1234ab"));
    }

    #[test]
    fn an_ordinary_reply_is_no_stream() {
        assert_eq!(joined_stream(&["{\"a\":\"b\"}"]), None);
        assert_eq!(joined_stream(&["plain text\nmore text"]), None);
        assert_eq!(joined_stream(&[""]), None);
        // Two events with no field in common give nothing new.
        assert_eq!(joined_stream(&["{\"a\":\"x\"}", "{\"b\":\"y\"}"]), None);
    }
}
