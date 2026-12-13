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
/// A run of a program target (`cxg.cli.run`): its stdout and stderr.
pub const CLI: &str = "cli";
/// A file cxg read back from a program target's home (`cxg.file.read`).
pub const FILE: &str = "file";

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
