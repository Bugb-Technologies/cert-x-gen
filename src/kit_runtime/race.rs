//! The race transport behind `cxg.race` (`pentest/race_transport.py`): fire a batch so its
//! requests complete with no gap a lock could close in.
//!
//! * HTTP/2 when TLS negotiates it: one connection, every request primed up to its final
//!   frame, then every terminating frame written to the socket in one write.
//! * HTTP/1.1 last-byte sync otherwise (and always for plain `http://`, as in Python): one
//!   socket per request, each sent but for its last byte, then the last bytes together.
//!
//! The sockets are cxg's own. With a scope route running they are opened through it by
//! `CONNECT`, so the route decides the host exactly as it does for every other request; with
//! none, the caller has already held every request to the target origin.
//!
//! @comment -- "Every failure degrades to a per-request error rather than an Err, because the race op records a batch that raised as a probe that found nothing and would drop the rest of the kit's observations."
//! @comment -- "Certificates are not verified, as reqwest is configured for every other kit request here: a test target is routinely a staging host with a self-signed or internal-CA certificate, and the host itself was already held by the scope route or the origin check."

use hyper::body::Bytes;
use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::rustls;

/// Bytes read back from one race response (`MAX_READ_BYTES`).
pub const MAX_READ_BYTES: usize = 64 * 1024;

/// Headers the client owns (`_CLIENT_OWNED`): framed from the request actually sent.
const CLIENT_OWNED: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "upgrade",
];

/// One request of a batch.
#[derive(Debug, Clone)]
pub struct RaceRequest {
    /// HTTP method
    pub method: String,
    /// Absolute URL
    pub url: String,
    /// Headers, the identity's credentials included
    pub headers: BTreeMap<String, String>,
    /// Body bytes, if any
    pub body: Option<Vec<u8>>,
}

/// One response of a batch.
#[derive(Debug, Clone, Default)]
pub struct RaceResponse {
    /// HTTP status, 0 when no response came back
    pub status: u16,
    /// Response headers, lower-cased names
    pub headers: BTreeMap<String, String>,
    /// Body, at most `MAX_READ_BYTES` of it
    pub body_text: String,
    /// Why no response came back
    pub error: String,
}

/// A fired batch: the negotiated protocol and one response per request, in order.
#[derive(Debug, Clone, Default)]
pub struct Fired {
    /// `h2` or `http/1.1`, empty when no connection opened
    pub protocol: String,
    /// Why the whole batch failed, if it did
    pub error: String,
    /// One response per request, in order
    pub results: Vec<RaceResponse>,
}

pub(crate) struct Target {
    pub(crate) scheme: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
    pub(crate) authority: String,
}

pub(crate) fn split(url: &str) -> Option<Target> {
    let u = url::Url::parse(url).ok()?;
    let scheme = u.scheme().to_lowercase();
    let host = u.host_str()?.trim_matches(['[', ']']).to_string();
    let port = u.port().unwrap_or(if scheme == "https" { 443 } else { 80 });
    let mut path = u.path().to_string();
    if path.is_empty() {
        path = "/".into();
    }
    if let Some(q) = u.query() {
        path.push('?');
        path.push_str(q);
    }
    let shown = u.host_str().unwrap_or_default().to_string();
    let authority = if port == 80 || port == 443 {
        shown
    } else {
        format!("{shown}:{port}")
    };
    Some(Target {
        scheme,
        host,
        port,
        path,
        authority,
    })
}

/// `_clean_headers`: lower-cased names, client-owned and pseudo headers dropped.
fn clean_headers(headers: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in headers {
        let lk = k.to_lowercase();
        if CLIENT_OWNED.contains(&lk.as_str()) || lk.starts_with(':') {
            continue;
        }
        out.retain(|(existing, _)| existing != &lk);
        out.push((lk, v.clone()));
    }
    out
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub(crate) type Stream = Box<dyn Io>;

#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_config(want_h2: bool) -> io::Result<rustls::ClientConfig> {
    tls_config_offering(if want_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    })
}

/// A client config that accepts any certificate and offers exactly `alpn` (none when empty).
pub(crate) fn tls_config_offering(alpn: Vec<Vec<u8>>) -> io::Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    config.alpn_protocols = alpn;
    Ok(config)
}

/// Open a TCP connection to the target, through the scope route's `CONNECT` when one runs.
async fn tcp(target: &Target, proxy: Option<&str>) -> io::Result<TcpStream> {
    open_tcp(&target.host, target.port, proxy).await
}

/// Open a TCP connection to `host:port`, through the scope route's `CONNECT` when one runs.
pub(crate) async fn open_tcp(host: &str, port: u16, proxy: Option<&str>) -> io::Result<TcpStream> {
    let Some(proxy) = proxy else {
        return TcpStream::connect((host, port)).await;
    };
    let p = url::Url::parse(proxy).map_err(io::Error::other)?;
    if p.scheme() != "http" {
        return Err(io::Error::other(format!(
            "cxg opens its own sockets through an HTTP proxy's CONNECT, and {} is not one",
            p.scheme()
        )));
    }
    let phost = p.host_str().unwrap_or("127.0.0.1").trim_matches(['[', ']']);
    let pport = p.port_or_known_default().unwrap_or(80);
    let mut sock = TcpStream::connect((phost, pport)).await?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    sock.write_all(request.as_bytes()).await?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 || sock.read(&mut byte).await? == 0 {
            return Err(io::Error::other("the scope route closed the CONNECT"));
        }
        head.push(byte[0]);
    }
    let line = String::from_utf8_lossy(&head);
    let status = line.split_whitespace().nth(1).unwrap_or_default();
    if status != "200" {
        // The route explains a refusal in its body, which ends with the connection.
        let mut body = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut body)).await;
        let reason = String::from_utf8_lossy(&body[..body.len().min(300)])
            .trim()
            .to_string();
        return Err(io::Error::other(format!(
            "scope: {}",
            if reason.is_empty() {
                format!("the scope route refused the connection ({status})")
            } else {
                reason
            }
        )));
    }
    Ok(sock)
}

/// `_connect`: TCP (through the route when there is one), then TLS for `https`.
pub(crate) async fn connect(
    target: &Target,
    proxy: Option<&str>,
    want_h2: bool,
) -> io::Result<(Stream, bool)> {
    let sock = tcp(target, proxy).await?;
    let _ = sock.set_nodelay(true);
    if target.scheme != "https" {
        return Ok((Box::new(sock), false));
    }
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config(want_h2)?));
    let name =
        rustls::pki_types::ServerName::try_from(target.host.clone()).map_err(io::Error::other)?;
    let tls = connector.connect(name, sock).await?;
    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
    Ok((Box::new(tls), h2))
}

/// `fire`: as near-simultaneously as the negotiated protocol allows. Never fails as a whole:
/// a connect or TLS failure is an error on every request.
pub async fn fire(requests: &[RaceRequest], proxy: Option<&str>, timeout: Duration) -> Fired {
    if requests.is_empty() {
        return Fired::default();
    }
    let all_failed = |protocol: &str, error: String| Fired {
        protocol: protocol.into(),
        error: error.clone(),
        results: requests
            .iter()
            .map(|_| RaceResponse {
                error: error.clone(),
                ..Default::default()
            })
            .collect(),
    };
    let Some(target) = split(&requests[0].url) else {
        return all_failed("", format!("not an http(s) URL: {}", requests[0].url));
    };
    let deadline = Instant::now() + timeout;
    let opened = tokio::time::timeout(timeout, connect(&target, proxy, true)).await;
    let (stream, is_h2) = match opened {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return all_failed("", e.to_string()),
        Err(_) => return all_failed("", "connect timed out".into()),
    };
    if is_h2 {
        return match h2_fire(stream, requests, deadline).await {
            Ok(results) => Fired {
                protocol: "h2".into(),
                error: String::new(),
                results,
            },
            Err(e) => all_failed("h2", e.to_string()),
        };
    }
    drop(stream);
    let mut conns = Vec::new();
    for _ in requests {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, connect(&target, proxy, false)).await {
            Ok(Ok((s, _))) => conns.push(s),
            Ok(Err(e)) => return all_failed("http/1.1", e.to_string()),
            Err(_) => return all_failed("http/1.1", "connect timed out".into()),
        }
    }
    Fired {
        protocol: "http/1.1".into(),
        error: String::new(),
        results: http1_last_byte(conns, requests, deadline).await,
    }
}

/// `_build_http1`: the whole request, `Connection: close`, one response per socket.
pub fn build_http1(req: &RaceRequest) -> Vec<u8> {
    let Some(t) = split(&req.url) else {
        return Vec::new();
    };
    let body = req.body.clone().unwrap_or_default();
    let mut lines = vec![
        format!("{} {} HTTP/1.1", req.method.to_uppercase(), t.path),
        format!("Host: {}", t.authority),
    ];
    for (k, v) in clean_headers(&req.headers) {
        lines.push(format!("{k}: {v}"));
    }
    if !body.is_empty() {
        lines.push(format!("Content-Length: {}", body.len()));
    }
    lines.push("Connection: close".into());
    let mut out: Vec<u8> = (lines.join("\r\n") + "\r\n\r\n")
        .chars()
        .map(|c| if (c as u32) < 256 { c as u8 } else { b'?' })
        .collect();
    out.extend_from_slice(&body);
    out
}

/// `_parse_http1`.
fn parse_http1(raw: &[u8]) -> (u16, BTreeMap<String, String>, String) {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, body) = match sep {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => (raw, &raw[raw.len()..]),
    };
    let mut lines = head
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status = lines
        .next()
        .and_then(|l| l.split(|b| *b == b' ').nth(1))
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some(i) = line.iter().position(|b| *b == b':') {
            let latin = |b: &[u8]| b.iter().map(|c| *c as char).collect::<String>();
            headers.insert(
                latin(&line[..i]).trim().to_lowercase(),
                latin(&line[i + 1..]).trim().to_string(),
            );
        }
    }
    (status, headers, String::from_utf8_lossy(body).into_owned())
}

/// `_http1_last_byte`: every socket primed with all but its last byte, then the last bytes.
async fn http1_last_byte(
    mut conns: Vec<Stream>,
    requests: &[RaceRequest],
    deadline: Instant,
) -> Vec<RaceResponse> {
    let mut held: Vec<Option<u8>> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for (sock, req) in conns.iter_mut().zip(requests) {
        let payload = build_http1(req);
        let (head, last) = payload.split_at(payload.len().saturating_sub(1));
        let sent = async {
            sock.write_all(head).await?;
            sock.flush().await
        };
        match sent.await {
            Ok(()) => {
                held.push(last.first().copied());
                errors.push(String::new());
            }
            Err(e) => {
                held.push(None);
                errors.push(e.to_string());
            }
        }
    }
    for (sock, last) in conns.iter_mut().zip(&held) {
        if let Some(b) = last {
            let _ = sock.write_all(&[*b]).await;
            let _ = sock.flush().await;
        }
    }
    let reads = conns
        .into_iter()
        .zip(errors)
        .map(|(mut sock, err)| async move {
            if !err.is_empty() {
                return RaceResponse {
                    error: err,
                    ..Default::default()
                };
            }
            let mut raw = Vec::new();
            let mut chunk = vec![0u8; 65536];
            while raw.len() < MAX_READ_BYTES {
                let left = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(left, sock.read(&mut chunk)).await {
                    Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let (status, headers, body_text) = parse_http1(&raw);
            RaceResponse {
                status,
                headers,
                body_text,
                error: String::new(),
            }
        });
    futures::future::join_all(reads).await
}

/// Writes pass through until the gate holds them; a release writes everything held in one
/// write. This is how the h2 client's terminating frames reach the socket together.
struct Gate<S> {
    inner: S,
    shared: Arc<Mutex<GateState>>,
}

#[derive(Default)]
struct GateState {
    holding: bool,
    held: Vec<u8>,
    written: u64,
    waker: Option<Waker>,
}

impl<S: AsyncWrite + Unpin> Gate<S> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let pending = {
                let state = self.shared.lock().unwrap();
                if state.holding || state.held.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                state.held.clone()
            };
            let n = std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, &pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.shared.lock().unwrap().held.drain(..n);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Gate<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Gate<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        {
            let mut state = self.shared.lock().unwrap();
            state.written += buf.len() as u64;
            if state.holding {
                state.held.extend_from_slice(buf);
                state.waker = Some(cx.waker().clone());
                return Poll::Ready(Ok(buf.len()));
            }
        }
        std::task::ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut state = self.shared.lock().unwrap();
            if state.holding {
                state.waker = Some(cx.waker().clone());
                return Poll::Ready(Ok(()));
            }
        }
        std::task::ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Waits until the h2 connection task has written nothing new for a short beat, so every
/// queued frame has reached the gate.
async fn settle(shared: &Arc<Mutex<GateState>>, deadline: Instant) {
    let mut last = shared.lock().unwrap().written;
    let mut quiet = 0;
    while quiet < 3 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let now = shared.lock().unwrap().written;
        if now == last {
            quiet += 1;
        } else {
            quiet = 0;
            last = now;
        }
    }
}

/// `_h2_fire`: prime every stream to its final frame, then release every terminating frame
/// in one write.
pub(crate) async fn h2_fire<S>(
    stream: S,
    requests: &[RaceRequest],
    deadline: Instant,
) -> Result<Vec<RaceResponse>, Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let shared = Arc::new(Mutex::new(GateState::default()));
    let gate = Gate {
        inner: stream,
        shared: shared.clone(),
    };
    let (mut client, connection) = h2::client::Builder::new()
        .initial_window_size(1 << 20)
        .handshake::<_, Bytes>(gate)
        .await?;
    let driver = tokio::spawn(connection);

    let mut pending = Vec::new();
    for req in requests {
        let Some(t) = split(&req.url) else {
            pending.push(Err(format!("not an http(s) URL: {}", req.url)));
            continue;
        };
        let uri = format!("{}://{}{}", t.scheme, t.authority, t.path);
        let mut builder = hyper::Request::builder()
            .method(req.method.to_uppercase().as_str())
            .uri(uri);
        let body = req.body.clone().unwrap_or_default();
        for (k, v) in clean_headers(&req.headers) {
            builder = builder.header(k, v);
        }
        if !body.is_empty() {
            builder = builder.header("content-length", body.len().to_string());
        }
        let request = match builder.body(()) {
            Ok(r) => r,
            Err(e) => {
                pending.push(Err(e.to_string()));
                continue;
            }
        };
        client = client.ready().await?;
        // END_STREAM is withheld on every request: the stream is completed later, by the
        // frame released with all the others.
        match client.send_request(request, false) {
            Ok((response, mut send)) => {
                if body.len() > 1 {
                    send.send_data(Bytes::copy_from_slice(&body[..body.len() - 1]), false)?;
                }
                let tail = Bytes::copy_from_slice(&body[body.len().saturating_sub(1)..]);
                pending.push(Ok((response, send, tail)));
            }
            Err(e) => pending.push(Err(e.to_string())),
        }
    }
    settle(&shared, deadline).await;
    shared.lock().unwrap().holding = true;
    let mut responses = Vec::new();
    for item in pending {
        match item {
            Ok((response, mut send, tail)) => {
                let fired = send.send_data(tail, true).map_err(|e| e.to_string());
                responses.push(fired.map(|()| response));
            }
            Err(e) => responses.push(Err(e)),
        }
    }
    settle(&shared, deadline).await;
    let waker = {
        let mut state = shared.lock().unwrap();
        state.holding = false;
        state.waker.take()
    };
    if let Some(w) = waker {
        w.wake();
    }

    let reads = responses.into_iter().map(|r| async move {
        let response = match r {
            Ok(r) => r,
            Err(error) => {
                return RaceResponse {
                    error,
                    ..Default::default()
                }
            }
        };
        let read = async {
            let response = response.await?;
            let mut out = RaceResponse {
                status: response.status().as_u16(),
                ..Default::default()
            };
            for (k, v) in response.headers() {
                out.headers.insert(
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                );
            }
            let mut body = response.into_body();
            let mut bytes: Vec<u8> = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk?;
                let _ = body.flow_control().release_capacity(chunk.len());
                if bytes.len() < MAX_READ_BYTES {
                    bytes.extend_from_slice(&chunk);
                }
            }
            out.body_text = String::from_utf8_lossy(&bytes).into_owned();
            Ok::<_, h2::Error>(out)
        };
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, read).await {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => RaceResponse {
                error: e.to_string(),
                ..Default::default()
            },
            Err(_) => RaceResponse {
                error: "timed out".into(),
                ..Default::default()
            },
        }
    });
    let results = futures::future::join_all(reads).await;
    drop(client);
    driver.abort();
    Ok(results)
}

/// A boxed future, for the test servers below.
#[cfg(test)]
type BoxFuture = Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn req(method: &str, url: &str, body: Option<&str>) -> RaceRequest {
        RaceRequest {
            method: method.into(),
            url: url.into(),
            headers: BTreeMap::from([
                ("Authorization".into(), "Bearer t".into()),
                ("Content-Length".into(), "999".into()),
            ]),
            body: body.map(|b| b.as_bytes().to_vec()),
        }
    }

    #[test]
    fn an_http1_request_owns_its_framing() {
        let raw = build_http1(&req("post", "http://t:8080/redeem?x=1", Some("{\"a\":1}")));
        let text = String::from_utf8(raw).unwrap();
        assert_eq!(
            text,
            "POST /redeem?x=1 HTTP/1.1\r\nHost: t:8080\r\nauthorization: Bearer t\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"a\":1}"
        );
        let (status, headers, body) = parse_http1(b"HTTP/1.1 201 Created\r\nX-A: b\r\n\r\nok");
        assert_eq!(
            (status, headers["x-a"].as_str(), body.as_str()),
            (201, "b", "ok")
        );
    }

    /// A counter that only notices concurrent requests: each request reads it, waits, and
    /// writes it back, so two that overlap both succeed against one unit of stock.
    async fn toctou(stock: Arc<AtomicUsize>, wins: Arc<AtomicUsize>) -> u16 {
        let seen = stock.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(30)).await;
        if seen == 0 {
            return 409;
        }
        stock.store(seen - 1, Ordering::SeqCst);
        wins.fetch_add(1, Ordering::SeqCst);
        200
    }

    #[tokio::test]
    async fn h2_completes_every_stream_in_one_release() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stock = Arc::new(AtomicUsize::new(1));
        let wins = Arc::new(AtomicUsize::new(0));
        let (s, w) = (stock.clone(), wins.clone());
        let server: BoxFuture = Box::pin(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(sock).await.unwrap();
            while let Some(Ok((request, mut respond))) = conn.accept().await {
                let (s, w) = (s.clone(), w.clone());
                tokio::spawn(async move {
                    let mut body = request.into_body();
                    let mut got = Vec::new();
                    while let Some(Ok(c)) = body.data().await {
                        got.extend_from_slice(&c);
                    }
                    let status = toctou(s, w).await;
                    let response = hyper::Response::builder().status(status).body(()).unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    send.send_data(Bytes::from(got), true).unwrap();
                });
            }
        });
        tokio::spawn(server);
        let url = format!("http://{addr}/redeem");
        let batch: Vec<RaceRequest> = (0..4).map(|_| req("POST", &url, Some("ab"))).collect();
        let sock = TcpStream::connect(addr).await.unwrap();
        let results = h2_fire(sock, &batch, Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(results.len(), 4);
        assert!(results.iter().all(|r| r.body_text == "ab"), "{results:?}");
        let ok = results.iter().filter(|r| r.status == 200).count();
        assert_eq!(ok, wins.load(Ordering::SeqCst));
        assert!(ok > 1, "the batch did not land together: {results:?}");
    }

    #[tokio::test]
    async fn http1_last_byte_sync_lands_together() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stock = Arc::new(AtomicUsize::new(1));
        let wins = Arc::new(AtomicUsize::new(0));
        let (s, w) = (stock.clone(), wins.clone());
        let server: BoxFuture = Box::pin(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (s, w) = (s.clone(), w.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.ends_with(b"ab") {
                            break;
                        }
                    }
                    let status = toctou(s, w).await;
                    let answer = format!("HTTP/1.1 {status} X\r\nContent-Length: 2\r\n\r\nok");
                    let _ = sock.write_all(answer.as_bytes()).await;
                });
            }
        });
        tokio::spawn(server);
        let url = format!("http://{addr}/redeem");
        let batch: Vec<RaceRequest> = (0..4).map(|_| req("POST", &url, Some("ab"))).collect();
        let fired = fire(&batch, None, Duration::from_secs(5)).await;
        assert_eq!(fired.protocol, "http/1.1");
        let ok = fired.results.iter().filter(|r| r.status == 200).count();
        assert_eq!(ok, wins.load(Ordering::SeqCst));
        assert!(ok > 1, "{:?}", fired.results);
        assert!(fired.results.iter().all(|r| r.body_text == "ok"));
    }

    #[tokio::test]
    async fn a_refused_connect_is_an_error_on_every_request() {
        let fired = fire(
            &[
                req("GET", "http://127.0.0.1:1/x", None),
                req("GET", "http://127.0.0.1:1/x", None),
            ],
            None,
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(fired.results.len(), 2);
        assert!(fired
            .results
            .iter()
            .all(|r| r.status == 0 && !r.error.is_empty()));
    }
}
