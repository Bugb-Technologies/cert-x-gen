//! The scope route: a local HTTP proxy that holds a scan's traffic to the
//! targets the person declared for that run, and says what it touched.
//!
//! `bravos-cxg scan` starts one per run on `127.0.0.1` and hands its address to
//! every template as `HTTP_PROXY`/`HTTPS_PROXY` (and the lower-case and
//! `ALL_PROXY` spellings), so templates in any language that use their
//! platform's HTTP client go through it without code of their own.
//!
//! * A request to a host the run did not declare is refused with HTTP 403 and
//!   logged. That covers a redirect to somewhere else: the client's next
//!   request names the new host, and the route refuses it.
//! * Each declared host name is resolved once, when the route starts, and the
//!   route connects only to those addresses. A name that later resolves
//!   somewhere else (DNS rebinding) still reaches the address it had.
//! * Every port on a declared host is allowed: the person declared the host.
//! * The route does not decide where people may test. Whatever host they
//!   declare, local, UAT or production, is allowed.
//!
//! It is a route, not a sandbox: a template that opens its own socket, or a
//! client that ignores proxy variables, goes around it. The report's `egress`
//! block says which hosts went through the route.

use crate::error::{Error, Result};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_HEAD: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UNDECLARED: &str = "undeclared-host";
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// One request the route saw.
#[derive(Debug, Clone, Serialize)]
pub struct EgressEvent {
    /// `CONNECT` for a tunnelled (usually HTTPS) request, else the HTTP method
    pub method: String,
    /// Host the client asked for
    pub host: String,
    /// Port the client asked for
    pub port: u16,
    /// Whether the route let it through
    pub allowed: bool,
    /// Why it was refused, or which address it reached
    pub detail: String,
}

struct State {
    /// Declared host (lower case) to the addresses it resolved to at start
    pinned: HashMap<String, Vec<IpAddr>>,
    log: Mutex<Vec<EgressEvent>>,
}

/// A running scope route.
pub struct ScopeRoute {
    addr: SocketAddr,
    state: Arc<State>,
    task: tokio::task::JoinHandle<()>,
}

impl ScopeRoute {
    /// Resolve the declared hosts and start listening on a free loopback port.
    // @comment -- "opens a loopback-only listener; resolves each operator-declared host once so later connections go only to those addresses"
    pub async fn start(declared: &[String]) -> Result<Self> {
        let mut hosts: Vec<String> = declared
            .iter()
            .map(|h| normalise_host(h))
            .filter(|h| !h.is_empty())
            .collect();
        hosts.sort();
        hosts.dedup();
        let lookups = hosts.into_iter().map(|host| async move {
            let addrs: Vec<IpAddr> = match host.parse::<IpAddr>() {
                Ok(ip) => vec![ip],
                Err(_) => {
                    match tokio::time::timeout(
                        LOOKUP_TIMEOUT,
                        tokio::net::lookup_host((host.as_str(), 0)),
                    )
                    .await
                    {
                        Ok(Ok(it)) => {
                            let mut ips: Vec<IpAddr> = it.map(|a| a.ip()).collect();
                            ips.sort();
                            ips.dedup();
                            ips
                        }
                        _ => Vec::new(),
                    }
                }
            };
            (host, addrs)
        });
        let pinned: HashMap<String, Vec<IpAddr>> = futures::future::join_all(lookups)
            .await
            .into_iter()
            .collect();
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| Error::config(format!("scope route could not listen: {e}")))?;
        let addr = listener.local_addr()?;
        let state = Arc::new(State {
            pinned,
            log: Mutex::new(Vec::new()),
        });
        let accept_state = state.clone();
        let task = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let state = accept_state.clone();
                tokio::spawn(async move {
                    let _ = handle(client, state).await;
                });
            }
        });
        Ok(Self { addr, state, task })
    }

    /// `http://127.0.0.1:<port>`
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Everything the route saw so far.
    pub fn events(&self) -> Vec<EgressEvent> {
        self.state.log.lock().map(|l| l.clone()).unwrap_or_default()
    }

    /// The report's `egress` block: what was declared, and per host what went
    /// through and what was refused.
    pub fn report(&self) -> serde_json::Value {
        let mut touched: BTreeMap<(String, u16), u64> = BTreeMap::new();
        let mut refused: BTreeMap<(String, u16, String), u64> = BTreeMap::new();
        for e in self.events() {
            if e.allowed {
                *touched.entry((e.host, e.port)).or_default() += 1;
            } else {
                *refused.entry((e.host, e.port, e.detail)).or_default() += 1;
            }
        }
        serde_json::json!({
            "route": self.url(),
            "declared": self.state.pinned.iter().collect::<BTreeMap<_, _>>().into_iter().map(|(h, ips)| serde_json::json!({
                "host": h, "addresses": ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>()
            })).collect::<Vec<_>>(),
            "touched": touched.into_iter().map(|((host, port), requests)| serde_json::json!({
                "host": host, "port": port, "requests": requests
            })).collect::<Vec<_>>(),
            "refused": refused.into_iter().map(|((host, port, reason), requests)| serde_json::json!({
                "host": host, "port": port, "reason": reason, "requests": requests
            })).collect::<Vec<_>>(),
            "note": "Covers clients that honour proxy variables. A template's own sockets do not pass through the route.",
        })
    }

    /// Stop listening. Connections already open finish on their own.
    pub fn stop(&self) {
        self.task.abort();
    }
}

impl std::fmt::Debug for ScopeRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopeRoute")
            .field("addr", &self.addr)
            .finish()
    }
}

impl Drop for ScopeRoute {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Lower-case, without brackets or a trailing dot.
fn normalise_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn record(state: &State, method: &str, host: &str, port: u16, allowed: bool, detail: String) {
    if let Ok(mut log) = state.log.lock() {
        log.push(EgressEvent {
            method: method.to_string(),
            host: host.to_string(),
            port,
            allowed,
            detail,
        });
    }
}

async fn refuse(client: &mut TcpStream, status: &str, reason: &str) {
    let body = format!("cxg scope route refused this request: {reason}\n");
    let _ = client
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\nX-Cxg-Scope: refused\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await;
}

/// An undeclared host gets a 403 the client can recognise by its
/// `X-Cxg-Scope: refused` header. A declared host that cannot be reached gets
/// no answer at all, exactly as without the route, so a template sees the same
/// transport failure and never mistakes a route reply for the target's.
async fn answer_refusal(client: &mut TcpStream, reason: &str) {
    if reason == UNDECLARED {
        refuse(client, "403 Forbidden", reason).await;
    } else {
        let _ = client.shutdown().await;
    }
}

/// Connect to a declared host's pinned addresses, or say why not.
// @comment -- "the egress decision: only hosts the operator declared for this run, and only at the addresses they resolved to when the route started"
async fn connect(
    state: &State,
    host: &str,
    port: u16,
) -> std::result::Result<(TcpStream, SocketAddr), String> {
    let host = normalise_host(host);
    let Some(addrs) = state.pinned.get(&host) else {
        return Err(UNDECLARED.to_string());
    };
    if addrs.is_empty() {
        return Err("declared host did not resolve when the scan started".to_string());
    }
    let mut last = String::new();
    for ip in addrs {
        let addr = SocketAddr::new(*ip, port);
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok((stream, addr)),
            Ok(Err(e)) => last = format!("{addr}: {e}"),
            Err(_) => last = format!("{addr}: connect timed out"),
        }
    }
    Err(format!("unreachable ({last})"))
}

fn split_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None => default_port,
        };
        return Some((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Some((host.to_string(), port.parse().ok()?)),
        None => Some((authority.to_string(), default_port)),
    }
}

async fn handle(mut client: TcpStream, state: Arc<State>) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HEAD {
            refuse(
                &mut client,
                "431 Request Header Fields Too Large",
                "header too large",
            )
            .await;
            return Ok(());
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let rest = buf[head_end..].to_vec();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        refuse(&mut client, "400 Bad Request", "malformed request line").await;
        return Ok(());
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_authority(target, 443) else {
            refuse(
                &mut client,
                "400 Bad Request",
                "malformed CONNECT authority",
            )
            .await;
            return Ok(());
        };
        match connect(&state, &host, port).await {
            Ok((mut upstream, addr)) => {
                record(&state, "CONNECT", &host, port, true, addr.to_string());
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                if !rest.is_empty() {
                    upstream.write_all(&rest).await?;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            Err(reason) => {
                record(&state, "CONNECT", &host, port, false, reason.clone());
                answer_refusal(&mut client, &reason).await;
            }
        }
        return Ok(());
    }

    let Ok(url) = url::Url::parse(target) else {
        refuse(
            &mut client,
            "400 Bad Request",
            "a proxy request needs an absolute URL",
        )
        .await;
        return Ok(());
    };
    if url.scheme() != "http" {
        refuse(
            &mut client,
            "400 Bad Request",
            "only http:// is forwarded; https goes through CONNECT",
        )
        .await;
        return Ok(());
    }
    let host = url.host_str().unwrap_or_default().to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    match connect(&state, &host, port).await {
        Ok((mut upstream, addr)) => {
            record(&state, method, &host, port, true, addr.to_string());
            let mut path = url.path().to_string();
            if let Some(q) = url.query() {
                path.push('?');
                path.push_str(q);
            }
            let mut forwarded = format!("{method} {path} {version}\r\n");
            for line in lines.filter(|l| !l.is_empty()) {
                let name = line
                    .split(':')
                    .next()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if matches!(
                    name.as_str(),
                    "proxy-connection" | "proxy-authorization" | "connection" | "keep-alive"
                ) {
                    continue;
                }
                forwarded.push_str(line);
                forwarded.push_str("\r\n");
            }
            // One request per connection, so a reused connection can never
            // carry a request for another host past the check above.
            forwarded.push_str("Connection: close\r\n\r\n");
            upstream.write_all(forwarded.as_bytes()).await?;
            if !rest.is_empty() {
                upstream.write_all(&rest).await?;
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        Err(reason) => {
            record(&state, method, &host, port, false, reason.clone());
            answer_refusal(&mut client, &reason).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorities_split_with_and_without_ports() {
        assert_eq!(
            split_authority("example.com:8443", 443),
            Some(("example.com".into(), 8443))
        );
        assert_eq!(
            split_authority("example.com", 443),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            split_authority("[::1]:8080", 443),
            Some(("::1".into(), 8080))
        );
        assert_eq!(normalise_host("Example.COM."), "example.com");
    }

    #[tokio::test]
    async fn a_declared_name_reaches_only_the_address_it_was_pinned_to() {
        // `pinned.invalid` resolves nowhere; the route still reaches it,
        // because it connects to the address recorded at start and never
        // asks DNS again. A rebinding name gets the same treatment.
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = State {
            pinned: HashMap::from([(
                "pinned.invalid".to_string(),
                vec!["127.0.0.1".parse().unwrap()],
            )]),
            log: Mutex::new(Vec::new()),
        };
        let (_, addr) = connect(&state, "Pinned.Invalid.", port).await.unwrap();
        assert_eq!(addr.to_string(), format!("127.0.0.1:{port}"));
        assert_eq!(
            connect(&state, "other.invalid", port).await.unwrap_err(),
            "undeclared-host"
        );
    }
}
