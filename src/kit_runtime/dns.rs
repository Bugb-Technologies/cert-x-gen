//! `cxg.dns`: DNS questions cxg asks a server itself.
//!
//! A kit names a question (`query`) or a zone (`axfr`); cxg builds the message, sends it over
//! UDP or TCP, checks the answer belongs to the question it asked, and hands back every record
//! decoded. Every record that came back is recorded as something received, so a claim over
//! DNS is judged by the same rules as an HTTP body.
//!
//! DNS's own credential is a transaction key (TSIG, RFC 8945). An identity whose profile holds
//! one asks with every message signed by it, and what comes back is what that identity
//! received. A question asked without a key carried no credential, so its answer belongs to
//! no identity and can never stand for one side of a cross-identity claim.
//!
// @comment -- "Transport only: the engine checks scope, pins the address, writes the audit row and records what came back before and after calling into this module. Nothing here decides which host may be asked."
// @comment -- "An answer whose id or question does not match what cxg sent is dropped and never recorded: over UDP anyone on the path can send a datagram, and counting it would let a spoofed packet prove a claim."
// @comment -- "A zone transfer is bounded by message, record and byte caps and by its deadline, and reports complete only when the closing SOA arrived, so a cut-short transfer is never read as the whole zone."

use serde_json::{json, Value};
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use trust_dns_proto::op::{Message, MessageType, OpCode, Query};
use trust_dns_proto::rr::dnssec::rdata::tsig::{make_tsig_record, message_tbs, TsigAlgorithm};
use trust_dns_proto::rr::dnssec::rdata::TSIG;
use trust_dns_proto::rr::{Name, Record, RecordType};

use crate::auth::DnsKey;

/// Seconds of clock difference a signed message allows (RFC 8945 recommends 300).
pub const TSIG_FUDGE: u16 = 300;

/// Default wait for one answer.
pub const DEFAULT_TIMEOUT_MS: f64 = 5000.0;
/// Hard ceiling on one question or one transfer.
pub const MAX_TIMEOUT_MS: f64 = 20_000.0;
/// Records kept from one answer or one transfer.
pub const MAX_RECORDS: usize = 2000;
/// Messages read from one transfer.
pub const MAX_MESSAGES: usize = 256;
/// Bytes read from one transfer.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
/// Characters kept of one record's data.
pub const MAX_DATA_CHARS: usize = 4096;

/// What a kit asked.
#[derive(Debug, Clone)]
pub struct Spec {
    /// The name asked about, or the zone transferred.
    pub name: Name,
    /// The record type, `AXFR` for a transfer.
    pub rtype: RecordType,
    /// The server, when the kit names one; else the target's host.
    pub host: Option<String>,
    /// The port, when the kit names one; else the target's, else 53.
    pub port: Option<u16>,
    /// TCP instead of UDP (a transfer is always TCP).
    pub tcp: bool,
    /// The RD flag.
    pub recurse: bool,
    /// The deadline.
    pub timeout: Duration,
}

impl Spec {
    /// Whether this is a zone transfer.
    pub fn is_transfer(&self) -> bool {
        self.rtype == RecordType::AXFR
    }
}

/// Read a kit's arguments. `op` is `query` or `axfr`.
pub fn spec(op: &str, args: &Value) -> Result<Spec, String> {
    let raw = args
        .get("name")
        .and_then(Value::as_str)
        .ok_or("name must be a string such as \"www.example.com\"")?;
    if raw.trim().is_empty() {
        return Err("name must not be empty".into());
    }
    let name = Name::from_utf8(raw.trim()).map_err(|e| format!("name {raw:?}: {e}"))?;
    let rtype = if op == "axfr" {
        RecordType::AXFR
    } else {
        match args.get("type") {
            None | Some(Value::Null) => RecordType::A,
            Some(Value::String(s)) => RecordType::from_str(&s.trim().to_uppercase())
                .map_err(|_| format!("type {s:?} is not a DNS record type"))?,
            Some(Value::Number(n)) => n
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .map(RecordType::from)
                .ok_or("type must be a record type name or a number from 0 to 65535")?,
            Some(_) => return Err("type must be a record type name or a number".into()),
        }
    };
    if op != "axfr" && matches!(rtype, RecordType::AXFR | RecordType::IXFR) {
        return Err("a zone transfer is cxg.dns.axfr(zone), not a query type".into());
    }
    let host = match args.get("host").or_else(|| args.get("server")) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => {
            Some(s.trim().trim_matches(['[', ']']).to_string())
        }
        Some(_) => return Err("host must be a non-empty string".into()),
    };
    let port = match args.get("port") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p > 0)
                .ok_or("port must be a number from 1 to 65535")?,
        ),
    };
    let flag = |key: &str, default: bool| match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("{key} must be true or false")),
    };
    let timeout = args
        .get("timeoutMs")
        .and_then(Value::as_f64)
        .filter(|v| *v > 0.0)
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(1.0, MAX_TIMEOUT_MS);
    Ok(Spec {
        name,
        rtype,
        host,
        port,
        tcp: op == "axfr" || flag("tcp", false)?,
        recurse: flag("recurse", true)?,
        timeout: Duration::from_millis(timeout as u64),
    })
}

/// Sign `msg` with `key` at `now` (seconds since the epoch): the TSIG record goes last.
pub fn sign(msg: &mut Message, key: &DnsKey, now: u64) -> Result<(), String> {
    let (algorithm, hmac) = match key.algorithm.as_str() {
        "hmac-sha256" => (TsigAlgorithm::HmacSha256, ring::hmac::HMAC_SHA256),
        "hmac-sha384" => (TsigAlgorithm::HmacSha384, ring::hmac::HMAC_SHA384),
        "hmac-sha512" => (TsigAlgorithm::HmacSha512, ring::hmac::HMAC_SHA512),
        other => return Err(format!("DNS key algorithm {other:?} is not supported")),
    };
    let mut key_name =
        Name::from_utf8(&key.name).map_err(|e| format!("DNS key name {:?}: {e}", key.name))?;
    key_name.set_fqdn(true);
    let pre = TSIG::new(
        algorithm,
        now,
        TSIG_FUDGE,
        Vec::new(),
        msg.id(),
        0,
        Vec::new(),
    );
    let tbs = message_tbs(None, msg, &pre, &key_name).map_err(|e| e.to_string())?;
    let mac = ring::hmac::sign(&ring::hmac::Key::new(hmac, &key.secret), &tbs);
    msg.add_tsig(make_tsig_record(
        key_name,
        pre.set_mac(mac.as_ref().to_vec()),
    ));
    Ok(())
}

/// The message cxg sends, signed with `key` when the identity holds one.
pub fn question(spec: &Spec, id: u16, key: Option<&DnsKey>) -> Result<Vec<u8>, String> {
    let mut msg = Message::new();
    msg.set_id(id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(spec.recurse && !spec.is_transfer())
        .add_query(Query::query(spec.name.clone(), spec.rtype));
    if let Some(key) = key {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        sign(&mut msg, key, now)?;
    }
    msg.to_vec().map_err(|e| e.to_string())
}

/// Whether `msg` answers the question cxg asked with `id`.
pub fn answers(msg: &Message, spec: &Spec, id: u16) -> bool {
    msg.id() == id
        && msg.message_type() == MessageType::Response
        && msg.queries().iter().any(|q| {
            q.name().to_lowercase() == spec.name.to_lowercase() && q.query_type() == spec.rtype
        })
}

/// The IANA mnemonic for a response code (`NOERROR`, `NXDOMAIN`, `REFUSED`, ...).
pub fn rcode_name(code: u16) -> String {
    const NAMES: &[&str] = &[
        "NOERROR",
        "FORMERR",
        "SERVFAIL",
        "NXDOMAIN",
        "NOTIMP",
        "REFUSED",
        "YXDOMAIN",
        "YXRRSET",
        "NXRRSET",
        "NOTAUTH",
        "NOTZONE",
        "DSOTYPENI",
    ];
    match code {
        c if (c as usize) < NAMES.len() => NAMES[c as usize].to_string(),
        16 => "BADSIG".into(),
        17 => "BADKEY".into(),
        18 => "BADTIME".into(),
        c => format!("RCODE{c}"),
    }
}

/// One record as a kit reads it.
pub fn record_value(r: &Record) -> Value {
    let data: String = r
        .data()
        .map(|d| d.to_string())
        .unwrap_or_default()
        .chars()
        .take(MAX_DATA_CHARS)
        .collect();
    json!({
        "name": r.name().to_ascii(),
        "type": r.record_type().to_string(),
        "ttl": r.ttl(),
        "data": data,
    })
}

/// One record as the proof rules read it: its name, type and data.
pub fn record_text(r: &Value) -> String {
    format!(
        "{} {} {}",
        r["name"].as_str().unwrap_or_default(),
        r["type"].as_str().unwrap_or_default(),
        r["data"].as_str().unwrap_or_default()
    )
}

/// What one question gave.
#[derive(Debug, Default)]
pub struct Outcome {
    /// The decoded answers, in order; a transfer has one per message.
    pub messages: Vec<Message>,
    /// The transport the last message came over.
    pub transport: &'static str,
    /// Whether a truncated UDP answer was asked again over TCP.
    pub retried_over_tcp: bool,
    /// Bytes read.
    pub bytes: usize,
    /// Why there is no answer, or why a transfer stopped short.
    pub error: Option<String>,
    /// For a transfer: whether the closing SOA arrived.
    pub complete: bool,
}

impl Outcome {
    /// Every record that came back, capped.
    pub fn records(&self) -> Vec<Value> {
        let mut out = Vec::new();
        for m in &self.messages {
            for r in m
                .answers()
                .iter()
                .chain(m.name_servers())
                .chain(m.additionals())
            {
                if out.len() >= MAX_RECORDS {
                    return out;
                }
                out.push(record_value(r));
            }
        }
        out
    }

    /// The result as a kit reads it.
    pub fn to_value(&self, spec: &Spec, host: &str, port: u16) -> Value {
        let last = self.messages.last();
        let section = |pick: fn(&Message) -> &[Record]| -> Vec<Value> {
            last.map(|m| pick(m).iter().take(MAX_RECORDS).map(record_value).collect())
                .unwrap_or_default()
        };
        let mut out = json!({
            "server": host,
            "port": port,
            "name": spec.name.to_ascii(),
            "type": spec.rtype.to_string(),
            "transport": self.transport,
            "answered": last.is_some(),
            "rcode": last.map(|m| u16::from(m.response_code())),
            "rcode_name": last.map(|m| rcode_name(u16::from(m.response_code()))),
            "flags": last.map(|m| json!({
                "aa": m.authoritative(), "tc": m.truncated(), "rd": m.recursion_desired(),
                "ra": m.recursion_available(), "ad": m.authentic_data(), "cd": m.checking_disabled(),
            })),
            "bytes": self.bytes,
            "error": self.error,
        });
        if spec.is_transfer() {
            out["records"] = json!(self.records());
            out["messages"] = json!(self.messages.len());
            out["complete"] = json!(self.complete);
        } else {
            out["answers"] = json!(section(Message::answers));
            out["authority"] = json!(section(Message::name_servers));
            out["additional"] = json!(section(Message::additionals));
            out["retried_over_tcp"] = json!(self.retried_over_tcp);
        }
        out
    }
}

async fn udp(
    addr: SocketAddr,
    spec: &Spec,
    id: u16,
    key: Option<&DnsKey>,
    out: &mut Outcome,
) -> Result<Message, String> {
    let local: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().expect("literal")
    } else {
        "0.0.0.0:0".parse().expect("literal")
    };
    let sock = tokio::net::UdpSocket::bind(local)
        .await
        .map_err(|e| e.to_string())?;
    sock.connect(addr).await.map_err(|e| e.to_string())?;
    sock.send(&question(spec, id, key)?)
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 65_535];
    loop {
        let n = sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
        out.bytes += n;
        if let Ok(msg) = Message::from_vec(&buf[..n]) {
            if answers(&msg, spec, id) {
                return Ok(msg);
            }
        }
    }
}

async fn read_framed(
    stream: &mut (impl AsyncReadExt + Unpin),
    out: &mut Outcome,
) -> Result<Option<Vec<u8>>, String> {
    let mut len = [0u8; 2];
    match stream.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.to_string()),
    }
    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| e.to_string())?;
    out.bytes += body.len() + 2;
    Ok(Some(body))
}

async fn tcp(
    host: &str,
    port: u16,
    proxy: Option<&str>,
    spec: &Spec,
    id: u16,
    key: Option<&DnsKey>,
    out: &mut Outcome,
) -> Result<(), String> {
    let mut stream = super::race::open_tcp(host, port, proxy)
        .await
        .map_err(|e| e.to_string())?;
    let q = question(spec, id, key)?;
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend(q);
    stream.write_all(&framed).await.map_err(|e| e.to_string())?;
    let mut soa_seen = 0usize;
    loop {
        if out.messages.len() >= MAX_MESSAGES || out.bytes >= MAX_BYTES {
            return Err("the transfer reached cxg's cap before it ended".into());
        }
        let Some(body) = read_framed(&mut stream, out).await? else {
            return if out.messages.is_empty() {
                Err("the server closed the connection without answering".into())
            } else if spec.is_transfer() {
                Err("the server closed the connection before the closing SOA".into())
            } else {
                Ok(())
            };
        };
        let Ok(msg) = Message::from_vec(&body) else {
            continue;
        };
        // A transfer's later messages may repeat the question or leave it out; only the
        // first must carry it, and every one must carry cxg's id.
        let ours = if out.messages.is_empty() {
            answers(&msg, spec, id)
        } else {
            msg.id() == id && msg.message_type() == MessageType::Response
        };
        if !ours {
            continue;
        }
        let refused = msg.response_code() != trust_dns_proto::op::ResponseCode::NoError;
        soa_seen += msg
            .answers()
            .iter()
            .filter(|r| r.record_type() == RecordType::SOA)
            .count();
        out.messages.push(msg);
        if !spec.is_transfer() || refused {
            return Ok(());
        }
        if soa_seen >= 2 {
            out.complete = true;
            return Ok(());
        }
    }
}

/// Ask one question, or transfer one zone, signed with `key` when there is one. `addr` is the
/// pinned UDP address.
pub async fn run(
    host: &str,
    port: u16,
    spec: &Spec,
    key: Option<&DnsKey>,
    proxy: Option<&str>,
    addr: Option<SocketAddr>,
) -> Outcome {
    let mut out = Outcome::default();
    let id = fastrand::u16(..);
    let work = async {
        if !spec.tcp {
            out.transport = "udp";
            let addr = addr.ok_or_else(|| format!("{host} did not resolve"))?;
            let msg = udp(addr, spec, id, key, &mut out).await?;
            let truncated = msg.truncated();
            out.messages.push(msg);
            if !truncated {
                return Ok(());
            }
            out.retried_over_tcp = true;
            out.messages.clear();
        }
        out.transport = "tcp";
        tcp(host, port, proxy, spec, id, key, &mut out).await
    };
    let result = match tokio::time::timeout(spec.timeout, work).await {
        Ok(r) => r,
        Err(_) => Err(format!("no answer within {} ms", spec.timeout.as_millis())),
    };
    if let Err(e) = result {
        out.error = Some(e);
    }
    out
}

/// A result for a question that was never asked.
pub fn not_asked(reason: &str) -> Value {
    json!({"answered": false, "error": reason})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_is_refused_before_anything_is_sent() {
        assert!(spec("query", &json!({})).is_err());
        assert!(spec("query", &json!({"name": ""})).is_err());
        assert!(spec("query", &json!({"name": "a.test", "type": "NOPE"})).is_err());
        assert!(spec("query", &json!({"name": "a.test", "type": "AXFR"})).is_err());
        assert!(spec("query", &json!({"name": "a.test", "port": 0})).is_err());
        assert!(spec("query", &json!({"name": "a.test", "tcp": "yes"})).is_err());
        let s = spec("query", &json!({"name": "a.test", "type": "txt"})).unwrap();
        assert_eq!(s.rtype, RecordType::TXT);
        assert!(!s.tcp && s.recurse);
        let s = spec("query", &json!({"name": "a.test", "type": 16})).unwrap();
        assert_eq!(s.rtype, RecordType::TXT);
        let s = spec("axfr", &json!({"name": "zone.test", "timeoutMs": 999_999})).unwrap();
        assert!(s.is_transfer() && s.tcp);
        assert_eq!(s.timeout, Duration::from_millis(MAX_TIMEOUT_MS as u64));
    }

    #[test]
    fn a_signed_question_carries_a_mac_only_the_key_makes() {
        let s = spec("axfr", &json!({"name": "zone.test"})).unwrap();
        let key = DnsKey::new("alice-key", "hmac-sha256", "c2VjcmV0LWtleS1hbGljZQ==").unwrap();
        let mut msg = Message::from_vec(&question(&s, 9, None).unwrap()).unwrap();
        assert!(msg.signature().is_empty(), "no key, no signature");
        sign(&mut msg, &key, 1_700_000_000).unwrap();
        let wire = msg.to_vec().unwrap();
        let (tbv, record) =
            trust_dns_proto::rr::dnssec::rdata::tsig::signed_bitmessage_to_buf(None, &wire, true)
                .unwrap();
        assert_eq!(record.name().to_ascii(), "alice-key.");
        let Some(trust_dns_proto::rr::RData::DNSSEC(
            trust_dns_proto::rr::dnssec::rdata::DNSSECRData::TSIG(tsig),
        )) = record.data()
        else {
            panic!("no TSIG record");
        };
        let verify = |secret: &[u8]| {
            ring::hmac::verify(
                &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret),
                &tbv,
                tsig.mac(),
            )
        };
        assert!(verify(&key.secret).is_ok());
        assert!(verify(b"another secret").is_err());
    }

    #[test]
    fn an_answer_counts_only_for_the_question_cxg_asked() {
        let s = spec("query", &json!({"name": "a.test", "type": "A"})).unwrap();
        let bytes = question(&s, 7, None).unwrap();
        let mut msg = Message::from_vec(&bytes).unwrap();
        assert!(!answers(&msg, &s, 7), "a query is not an answer");
        msg.set_message_type(MessageType::Response);
        assert!(answers(&msg, &s, 7));
        assert!(!answers(&msg, &s, 8), "another id");
        let other = spec("query", &json!({"name": "b.test", "type": "A"})).unwrap();
        assert!(!answers(&msg, &other, 7), "another question");
    }
}
