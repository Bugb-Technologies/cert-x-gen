//! `cxg.grpc`: a bare gRPC service over HTTP/2, called by cxg itself.
//!
//! The Python engine needs `grpcio` and `--allow-grpc`. Here cxg holds the connection: TCP
//! through the scope route's `CONNECT` (or straight to the host when no route runs), TLS
//! offering only `h2`, then one HTTP/2 stream per call. The verdict is `grpc-status`, which
//! rides in a trailer, and every status is returned as data: a `PERMISSION_DENIED` is the
//! most useful answer an authorization probe can get and must never become an exception.
//!
//! Typed messages come from the operator's own protoc output (`--grpc-descriptor-set`) or
//! from the service describing itself over server reflection. cxg never parses `.proto`
//! source for types.
//!
// @comment -- "Transport only: the engine checks scope, applies the identity's metadata, writes the audit row and records what came back before and after calling into this module. Nothing here decides which host may be dialled."
// @comment -- "A connection failure is UNAVAILABLE with transport_error set, the same answer grpcio gives, so a template can tell 'the service said no' from 'cxg never reached the service' and report the second as unevaluated."
// @comment -- "TLS accepts any certificate, as cxg.socket and cxg.race do: the operator declared the host, and a staging service behind a self-signed certificate is the ordinary case, not an attack on cxg."

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use prost::bytes::{Buf, BufMut, Bytes, BytesMut};
use prost::Message;
use prost_reflect::{DescriptorPool, DynamicMessage, MessageDescriptor};
use serde_json::{json, Value};

use super::race;

/// Hard ceiling on one call (reflection included), under the stall watchdog's 90 s.
pub const MAX_CALL_MS: u64 = 20_000;
/// The deadline a call gets when the kit names none.
pub const DEFAULT_CALL_MS: u64 = 8_000;
/// Response bytes carried back into evidence; `body_len` keeps the untruncated length.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Response bytes read off the wire at most, so a stream that never ends cannot fill memory.
const MAX_READ_BYTES: usize = 4 * 1024 * 1024;
/// Metadata pairs a kit may attach.
pub const MAX_METADATA: usize = 32;
/// Files reflection follows through a dependency graph.
const REFLECTION_MAX_FILES: usize = 64;

/// Server reflection, newest first. grpcio serves only `v1alpha`; Go and Java serve `v1`.
pub const REFLECTION_PATHS: [&str; 2] = [
    "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
    "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
];

/// The gRPC status names, by code.
pub fn status_name(code: i64) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "",
    }
}

/// Header names the transport writes itself. A credential header with one of these names
/// would replace the protocol's own and is dropped, by name, instead.
const RESERVED: &[&str] = &[
    "content-type",
    "te",
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "keep-alive",
    "proxy-connection",
    "upgrade",
    "user-agent",
];

/// `_grpc_metadata`: gRPC-legal metadata from header pairs, and the names it dropped.
/// A key must be lowercase ASCII letters, digits, `-`, `_` or `.`; a `-bin` key needs a
/// bytes value and a `grpc-` key is the protocol's own, so both are dropped too.
pub fn metadata<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for (key, value) in pairs {
        let name = key.trim().to_lowercase();
        let legal = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b));
        let value_ok = value
            .bytes()
            .all(|b| b == b'\t' || (0x20..0x7f).contains(&b));
        if !legal
            || !value_ok
            || name.ends_with("-bin")
            || name.starts_with("grpc-")
            || RESERVED.contains(&name.as_str())
        {
            dropped.push(key.to_string());
            continue;
        }
        if kept.len() >= MAX_METADATA {
            dropped.push(key.to_string());
            continue;
        }
        kept.push((name, value.to_string()));
    }
    (kept, dropped)
}

/// `blank_result`: the shape every answer has, with nothing in it. `grpc_status` is null
/// on every failure path, because 0 is OK and a failure that read 0 would be a permitted call.
pub fn blank(host: &str, port: u16, tls: bool, metadata_keys: &[String]) -> Value {
    json!({
        "grpc_status": null, "grpc_status_name": "", "grpc_message": "",
        "headers": {}, "trailers": {}, "body_b64": "", "body_json": null,
        "body_len": 0, "response_count": 0, "status": 0,
        "host": host, "port": port, "tls": tls,
        "metadata_keys": metadata_keys,
    })
}

/// Where a call goes.
#[derive(Debug, Clone)]
pub struct Dial {
    /// Host, without brackets.
    pub host: String,
    /// Port.
    pub port: u16,
    /// TLS with ALPN `h2`, or cleartext HTTP/2 (prior knowledge).
    pub tls: bool,
    /// Metadata sent on every call over this dial.
    pub metadata: Vec<(String, String)>,
    /// The whole budget for the dial and every call on it.
    pub timeout: Duration,
}

/// One unary answer, every status as data.
#[derive(Debug, Default)]
pub struct Answer {
    /// `grpc-status`, when the service (or the HTTP mapping) gave one.
    pub status: Option<i64>,
    /// `grpc-message`, percent-decoded.
    pub message: String,
    /// The HTTP status of the stream; 0 when none arrived.
    pub http_status: u16,
    /// Response headers, lowercase names.
    pub headers: BTreeMap<String, String>,
    /// Trailers, lowercase names.
    pub trailers: BTreeMap<String, String>,
    /// Every length-prefixed message in the response body.
    pub messages: Vec<Vec<u8>>,
    /// The status was derived from the HTTP status, as the gRPC spec maps it.
    pub http_mapped: bool,
    /// cxg never completed the call (refused, reset, timed out before an answer).
    pub transport_error: bool,
    /// What went wrong when something did.
    pub error: Option<String>,
}

impl Answer {
    fn transport(error: String, deadline: bool) -> Self {
        Answer {
            status: Some(if deadline { 4 } else { 14 }),
            message: error.clone(),
            transport_error: !deadline,
            error: Some(error),
            ..Default::default()
        }
    }
}

/// The gRPC spec's mapping of an HTTP status that came without a `grpc-status`.
fn http_to_grpc(status: u16) -> i64 {
    match status {
        400 => 13,
        401 => 16,
        403 => 7,
        404 => 12,
        429 | 502 | 503 | 504 => 14,
        _ => 2,
    }
}

/// A `grpc-message` value is percent-encoded UTF-8.
fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn header_map(map: &hyper::HeaderMap) -> BTreeMap<String, String> {
    map.iter()
        .filter(|(k, _)| !k.as_str().ends_with("-bin"))
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

/// Split a gRPC body into its length-prefixed messages.
fn split_messages(mut body: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    while !body.is_empty() {
        if body.len() < 5 {
            return Err("the response ended inside a message header".into());
        }
        if body[0] != 0 {
            return Err("the service sent a compressed message, which cxg did not offer".into());
        }
        let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        if body.len() < 5 + len {
            return Err("the response ended inside a message".into());
        }
        out.push(body[5..5 + len].to_vec());
        body = &body[5 + len..];
    }
    Ok(out)
}

/// One HTTP/2 connection to a gRPC service.
pub(crate) struct Conn {
    client: h2::client::SendRequest<Bytes>,
    authority: String,
    scheme: &'static str,
    metadata: Vec<(String, String)>,
    deadline: Instant,
}

/// Open the connection: TCP (through the route when there is one), TLS offering `h2`, then
/// the HTTP/2 handshake.
pub(crate) async fn connect(dial: &Dial, proxy: Option<&str>) -> Result<Conn, String> {
    let deadline = Instant::now() + dial.timeout;
    let opened = tokio::time::timeout(dial.timeout, async {
        let sock = race::open_tcp(&dial.host, dial.port, proxy)
            .await
            .map_err(|e| e.to_string())?;
        let _ = sock.set_nodelay(true);
        let stream: race::Stream = if dial.tls {
            let config =
                race::tls_config_offering(vec![b"h2".to_vec()]).map_err(|e| e.to_string())?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let name = tokio_rustls::rustls::pki_types::ServerName::try_from(dial.host.clone())
                .map_err(|e| e.to_string())?;
            let tls = connector
                .connect(name, sock)
                .await
                .map_err(|e| format!("TLS: {e}"))?;
            if tls.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
                return Err(
                    "the service did not negotiate HTTP/2 (ALPN h2); it is not a bare gRPC endpoint"
                        .to_string(),
                );
            }
            Box::new(tls)
        } else {
            Box::new(sock)
        };
        let (client, connection) = h2::client::Builder::new()
            .initial_window_size(1 << 20)
            .handshake::<_, Bytes>(stream)
            .await
            .map_err(|e| format!("HTTP/2 handshake: {e}"))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok::<_, String>(client)
    })
    .await;
    let client = match opened {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err("connect timed out".into()),
    };
    let host = if dial.host.contains(':') {
        format!("[{}]", dial.host)
    } else {
        dial.host.clone()
    };
    Ok(Conn {
        client,
        authority: format!("{host}:{}", dial.port),
        scheme: if dial.tls { "https" } else { "http" },
        metadata: dial.metadata.clone(),
        deadline,
    })
}

impl Conn {
    /// One unary call: `request` framed as a single message, END_STREAM, then every message
    /// and the trailers the service sends back.
    pub(crate) async fn unary(&mut self, path: &str, request: &[u8]) -> Answer {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Answer::transport("the call's deadline passed before it was sent".into(), true);
        }
        match tokio::time::timeout(left, self.unary_inner(path, request, left)).await {
            Ok(answer) => answer,
            Err(_) => Answer::transport(format!("no answer within {} ms", left.as_millis()), true),
        }
    }

    async fn unary_inner(&mut self, path: &str, request: &[u8], left: Duration) -> Answer {
        let mut builder = hyper::Request::builder()
            .method("POST")
            .uri(format!("{}://{}{}", self.scheme, self.authority, path))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("grpc-timeout", format!("{}m", left.as_millis().max(1)))
            .header(
                "user-agent",
                concat!("bravos-cxg/", env!("CARGO_PKG_VERSION")),
            );
        for (k, v) in &self.metadata {
            builder = builder.header(k.as_str(), v.as_str());
        }
        let req = match builder.body(()) {
            Ok(r) => r,
            Err(e) => return Answer::transport(format!("cannot build the request: {e}"), false),
        };
        let client = match self.client.clone().ready().await {
            Ok(c) => c,
            Err(e) => return Answer::transport(format!("HTTP/2: {e}"), false),
        };
        self.client = client;
        let (response, mut send) = match self.client.send_request(req, false) {
            Ok(v) => v,
            Err(e) => return Answer::transport(format!("HTTP/2: {e}"), false),
        };
        let mut framed = BytesMut::with_capacity(5 + request.len());
        framed.put_u8(0);
        framed.put_u32(request.len() as u32);
        framed.put_slice(request);
        if let Err(e) = send.send_data(framed.freeze(), true) {
            return Answer::transport(format!("HTTP/2: {e}"), false);
        }
        let response = match response.await {
            Ok(r) => r,
            Err(e) => return Answer::transport(format!("HTTP/2: {e}"), false),
        };
        let mut answer = Answer {
            http_status: response.status().as_u16(),
            headers: header_map(response.headers()),
            ..Default::default()
        };
        let mut body = response.into_body();
        let mut collected = BytesMut::new();
        let mut truncated = false;
        while let Some(chunk) = body.data().await {
            match chunk {
                Ok(chunk) => {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    if collected.len() + chunk.len() > MAX_READ_BYTES {
                        truncated = true;
                        break;
                    }
                    collected.extend_from_slice(chunk.chunk());
                }
                Err(e) => {
                    answer.error = Some(format!("HTTP/2 stream: {e}"));
                    break;
                }
            }
        }
        if !truncated && answer.error.is_none() {
            match body.trailers().await {
                Ok(Some(t)) => answer.trailers = header_map(&t),
                Ok(None) => {}
                Err(e) => answer.error = Some(format!("HTTP/2 trailers: {e}")),
            }
        }
        // A trailers-only answer carries its status in the headers.
        let status = answer
            .trailers
            .get("grpc-status")
            .or_else(|| answer.headers.get("grpc-status"))
            .and_then(|s| s.trim().parse::<i64>().ok());
        let message = answer
            .trailers
            .get("grpc-message")
            .or_else(|| answer.headers.get("grpc-message"))
            .map(|m| percent_decode(m));
        match status {
            Some(code) => {
                answer.status = Some(code);
                answer.message = message.unwrap_or_default();
            }
            None if answer.http_status != 200 => {
                answer.status = Some(http_to_grpc(answer.http_status));
                answer.http_mapped = true;
                answer.message = format!(
                    "HTTP {} with no grpc-status (mapped as the gRPC spec maps it)",
                    answer.http_status
                );
            }
            None => {
                answer.error.get_or_insert_with(|| {
                    if truncated {
                        format!("the response passed {MAX_READ_BYTES} bytes and was not read to its end")
                    } else {
                        "the stream ended with no grpc-status".into()
                    }
                });
            }
        }
        match split_messages(&collected) {
            Ok(messages) => answer.messages = messages,
            Err(e) if !truncated => {
                answer.error.get_or_insert(e);
            }
            Err(_) => {}
        }
        answer
    }
}

/// `call`: open, one unary call, the result in the shape a kit reads.
pub async fn call(dial: &Dial, proxy: Option<&str>, path: &str, request: &[u8]) -> Answer {
    match connect(dial, proxy).await {
        Ok(mut conn) => conn.unary(path, request).await,
        Err(e) => Answer::transport(e, false),
    }
}

/// The answer as a kit reads it (`grpc_client.call`'s dict).
pub fn to_value(answer: &Answer, dial: &Dial, path: &str, metadata_keys: &[String]) -> Value {
    let mut out = blank(&dial.host, dial.port, dial.tls, metadata_keys);
    out["method_path"] = json!(path);
    let first = answer.messages.first().cloned().unwrap_or_default();
    out["body_len"] = json!(first.len());
    out["body_b64"] =
        json!(base64::engine::general_purpose::STANDARD
            .encode(&first[..first.len().min(MAX_BODY_BYTES)]));
    out["response_count"] = json!(answer.messages.len());
    out["headers"] = json!(answer.headers);
    out["trailers"] = json!(answer.trailers);
    if let Some(code) = answer.status {
        out["grpc_status"] = json!(code);
        out["grpc_status_name"] = json!(status_name(code));
        out["grpc_message"] = json!(answer.message);
    }
    out["status"] = json!(if answer.transport_error || answer.status.is_none() {
        0
    } else {
        answer.http_status
    });
    if answer.transport_error {
        out["transport_error"] = json!(true);
    }
    if answer.http_mapped {
        out["http_status"] = json!(answer.http_status);
        out["status_from_http"] = json!(true);
    }
    if let Some(e) = &answer.error {
        out["error"] = json!(e);
    }
    out
}

/// `method_path` must be `/package.Service/Method`; answers `(service, method)`.
pub fn split_method(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix('/')?;
    let (service, method) = rest.split_once('/')?;
    if service.is_empty() || method.is_empty() || method.contains('/') {
        return None;
    }
    Some((service, method))
}

/// The request and response types of a method in `pool`.
pub fn method_types(
    pool: &DescriptorPool,
    path: &str,
) -> Option<(MessageDescriptor, MessageDescriptor)> {
    let (service, method) = split_method(path)?;
    let svc = pool.get_service_by_name(service)?;
    let m = svc.methods().find(|m| m.name() == method)?;
    Some((m.input(), m.output()))
}

/// `encode_message`: a JSON object to protobuf bytes with the service's own types. An
/// unknown or mistyped field is an error, never a dropped one.
pub fn encode(desc: &MessageDescriptor, value: &Value) -> Result<Vec<u8>, String> {
    DynamicMessage::deserialize(desc.clone(), value.clone())
        .map(|m| m.encode_to_vec())
        .map_err(|e| format!("cannot build the request message: {e}"))
}

/// `decode_message`: protobuf bytes to the protobuf JSON mapping.
pub fn decode(desc: &MessageDescriptor, raw: &[u8]) -> Result<Value, String> {
    let message = DynamicMessage::decode(desc.clone(), raw)
        .map_err(|e| format!("cannot decode the response message: {e}"))?;
    serde_json::to_value(&message).map_err(|e| format!("cannot decode the response message: {e}"))
}

/// The pool a descriptor set or reflection adds to: the well-known types, already present.
pub fn base_pool() -> DescriptorPool {
    DescriptorPool::global()
}

/// `load_descriptor_set`: the operator's protoc output (`--include_imports`).
pub fn load_descriptor_set(bytes: &[u8]) -> Result<DescriptorPool, String> {
    let set = prost_types::FileDescriptorSet::decode(bytes)
        .map_err(|e| format!("not a FileDescriptorSet: {e}"))?;
    let mut pool = base_pool();
    pool.add_file_descriptor_protos(set.file)
        .map_err(|e| format!("the descriptor set does not resolve: {e}"))?;
    Ok(pool)
}

/// The services a pool describes (reflection's own excluded).
pub fn known_services(pool: &DescriptorPool) -> Vec<String> {
    pool.services()
        .map(|s| s.full_name().to_string())
        .filter(|s| !s.starts_with("grpc.reflection."))
        .collect()
}

// Server reflection, as the protocol defines it. Field numbers are the protocol's own;
// v1 and v1alpha share them.

#[derive(Clone, PartialEq, Message)]
struct ReflectionRequest {
    #[prost(string, tag = "1")]
    host: String,
    #[prost(oneof = "ReflectionAsk", tags = "3, 4, 7")]
    ask: Option<ReflectionAsk>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum ReflectionAsk {
    #[prost(string, tag = "3")]
    FileByFilename(String),
    #[prost(string, tag = "4")]
    FileContainingSymbol(String),
    #[prost(string, tag = "7")]
    ListServices(String),
}

#[derive(Clone, PartialEq, Message)]
struct ReflectionResponse {
    #[prost(oneof = "ReflectionReply", tags = "4, 6, 7")]
    reply: Option<ReflectionReply>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum ReflectionReply {
    #[prost(message, tag = "4")]
    Files(FileDescriptorResponse),
    #[prost(message, tag = "6")]
    Services(ListServiceResponse),
    #[prost(message, tag = "7")]
    Error(ErrorResponse),
}

#[derive(Clone, PartialEq, Message)]
struct FileDescriptorResponse {
    #[prost(bytes = "vec", repeated, tag = "1")]
    file_descriptor_proto: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
struct ListServiceResponse {
    #[prost(message, repeated, tag = "1")]
    service: Vec<ServiceResponse>,
}

#[derive(Clone, PartialEq, Message)]
struct ServiceResponse {
    #[prost(string, tag = "1")]
    name: String,
}

#[derive(Clone, PartialEq, Message)]
struct ErrorResponse {
    #[prost(int32, tag = "1")]
    error_code: i32,
    #[prost(string, tag = "2")]
    error_message: String,
}

/// What reflection answered.
#[derive(Debug, Default)]
pub struct Reflected {
    /// Serialized `FileDescriptorProto`s.
    pub files: Vec<prost_types::FileDescriptorProto>,
    /// Services, for `list_services`.
    pub services: Vec<String>,
    /// Which reflection path answered.
    pub path_used: String,
    /// Why nothing usable came back.
    pub error: String,
    /// Reflection calls made, for the audit.
    pub calls: usize,
}

/// One reflection exchange on `conn`, tried on `path`.
async fn ask(conn: &mut Conn, path: &str, ask: ReflectionAsk) -> Result<ReflectionReply, String> {
    let req = ReflectionRequest {
        host: String::new(),
        ask: Some(ask),
    }
    .encode_to_vec();
    let answer = conn.unary(path, &req).await;
    if answer.status != Some(0) {
        return Err(format!(
            "{} {}{}",
            answer
                .status
                .map(|c| status_name(c).to_string())
                .unwrap_or_else(|| "no status".into()),
            answer.message,
            answer
                .error
                .filter(|e| *e != answer.message)
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        )
        .trim()
        .to_string());
    }
    let first = answer
        .messages
        .first()
        .ok_or_else(|| "reflection answered OK with no message".to_string())?;
    let response = ReflectionResponse::decode(first.as_slice()).map_err(|e| {
        format!("reflection answered something that is not a reflection response: {e}")
    })?;
    match response.reply {
        Some(ReflectionReply::Error(e)) => Err(format!(
            "{} {}",
            status_name(e.error_code as i64),
            e.error_message
        )),
        Some(reply) => Ok(reply),
        None => Err("reflection answered with an empty response".into()),
    }
}

/// `reflect_symbol`: the files describing `service`, following their dependencies. Files
/// `known` already holds are not fetched. Tries both reflection paths.
pub async fn reflect(
    dial: &Dial,
    proxy: Option<&str>,
    service: &str,
    known: &DescriptorPool,
) -> Reflected {
    let mut out = Reflected::default();
    let mut conn = match connect(dial, proxy).await {
        Ok(c) => c,
        Err(e) => {
            out.error = e;
            return out;
        }
    };
    let mut last = String::new();
    for path in REFLECTION_PATHS {
        out.calls += 1;
        let first = match ask(
            &mut conn,
            path,
            ReflectionAsk::FileContainingSymbol(service.to_string()),
        )
        .await
        {
            Ok(ReflectionReply::Files(f)) => f.file_descriptor_proto,
            Ok(_) => {
                last = format!("{path}: an answer of the wrong kind");
                continue;
            }
            Err(e) => {
                last = format!("{path}: {e}");
                continue;
            }
        };
        out.path_used = path.to_string();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<Vec<u8>> = first.into();
        let mut wanted: VecDeque<String> = VecDeque::new();
        loop {
            while let Some(raw) = queue.pop_front() {
                let Ok(file) = prost_types::FileDescriptorProto::decode(raw.as_slice()) else {
                    out.error = "reflection sent a file that is not a FileDescriptorProto".into();
                    continue;
                };
                let name = file.name().to_string();
                if !seen.insert(name) {
                    continue;
                }
                for dep in &file.dependency {
                    if !seen.contains(dep) && known.get_file_by_name(dep).is_none() {
                        wanted.push_back(dep.clone());
                    }
                }
                out.files.push(file);
            }
            let Some(dep) = wanted.pop_front() else { break };
            if seen.contains(&dep) {
                continue;
            }
            if seen.len() >= REFLECTION_MAX_FILES {
                out.error = format!(
                    "the dependency graph passed {REFLECTION_MAX_FILES} files; the rest were not fetched"
                );
                break;
            }
            out.calls += 1;
            match ask(&mut conn, path, ReflectionAsk::FileByFilename(dep.clone())).await {
                Ok(ReflectionReply::Files(f)) => queue.extend(f.file_descriptor_proto),
                Ok(_) => {}
                Err(e) => {
                    out.error = format!("{dep}: {e}");
                    break;
                }
            }
        }
        return out;
    }
    out.error = last;
    out
}

/// `list_services`: what the service says it serves, over either reflection path.
pub async fn list_services(dial: &Dial, proxy: Option<&str>) -> Reflected {
    let mut out = Reflected::default();
    let mut conn = match connect(dial, proxy).await {
        Ok(c) => c,
        Err(e) => {
            out.error = e;
            return out;
        }
    };
    let mut last = String::new();
    for path in REFLECTION_PATHS {
        out.calls += 1;
        match ask(&mut conn, path, ReflectionAsk::ListServices(String::new())).await {
            Ok(ReflectionReply::Services(list)) => {
                out.path_used = path.to_string();
                out.services = list
                    .service
                    .into_iter()
                    .map(|s| s.name)
                    .filter(|s| !s.starts_with("grpc.reflection."))
                    .collect();
                return out;
            }
            Ok(_) => last = format!("{path}: an answer of the wrong kind"),
            Err(e) => last = format!("{path}: {e}"),
        }
    }
    out.error = last;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_keeps_legal_names_and_drops_the_rest_by_name() {
        let (kept, dropped) = metadata([
            ("Authorization", "Bearer t"),
            ("x-tenant", "a"),
            ("trace-bin", "x"),
            ("grpc-timeout", "1S"),
            ("Content-Type", "text/plain"),
            ("bad key", "v"),
        ]);
        assert_eq!(
            kept,
            vec![
                ("authorization".to_string(), "Bearer t".to_string()),
                ("x-tenant".to_string(), "a".to_string())
            ]
        );
        assert_eq!(
            dropped,
            vec!["trace-bin", "grpc-timeout", "Content-Type", "bad key"]
        );
    }

    #[test]
    fn a_body_splits_into_its_messages_and_refuses_a_cut_one() {
        let body = [0, 0, 0, 0, 2, b'h', b'i', 0, 0, 0, 0, 0];
        assert_eq!(
            split_messages(&body).unwrap(),
            vec![b"hi".to_vec(), Vec::new()]
        );
        assert!(split_messages(&[0, 0, 0, 0, 3, b'h']).is_err());
        assert!(split_messages(&[1, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn grpc_message_is_percent_decoded_and_a_stray_percent_is_kept() {
        assert_eq!(percent_decode("not%20yours%"), "not yours%");
        assert_eq!(percent_decode("%E2%9C%93"), "\u{2713}");
    }

    #[test]
    fn a_method_path_has_exactly_one_service_and_one_method() {
        assert_eq!(split_method("/a.B/C"), Some(("a.B", "C")));
        for bad in ["a.B/C", "/a.B/", "//C", "/a.B/C/D"] {
            assert_eq!(split_method(bad), None, "{bad}");
        }
    }
}
