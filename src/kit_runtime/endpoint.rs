//! The kit endpoint: how a template in a language other than JavaScript reaches cxg.
//!
//! A JS kit asks cxg for every request over the Node runner's stdin and stdout. A template in
//! Python, Go, shell or any other language cxg runs asks the same thing over HTTP: cxg listens
//! on a loopback port for the length of that one template, hands the template its address
//! (`CERT_X_GEN_KIT_ENDPOINT`) and a token (`CERT_X_GEN_KIT_TOKEN`), and answers each
//! `POST` of `{"op": ..., ...}` exactly as it answers the runner: the same operations, the same
//! audit rows, the same masking. The template reports its findings with `{"op": "report"}`,
//! and they are judged by the rules every JS kit is judged by, from what cxg itself sent,
//! received and watched. A template run on its own has no endpoint, so whatever it prints is
//! its own word.
//!
//! @comment -- "The endpoint listens on 127.0.0.1 only, for one template at a time, and answers only a request carrying the token minted for that template; a request without it is refused before its body is read as an operation. Every operation it answers is one the JS runner can already ask for, so it adds no reach the kit contract did not have."

use super::{answer, kit::Kit, Engine};
use crate::engine;
use crate::template::TemplateLoader;
use crate::types::{Context, KitEndpoint, Protocol, Target};
use serde_json::{json, Map, Value};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The longest request head the endpoint reads.
const MAX_HEAD: usize = 64 * 1024;
/// The largest request body it reads.
const MAX_BODY: usize = 16 * 1024 * 1024;
/// How long one request may take to arrive.
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The operations only the endpoint answers; every other one goes to `answer`, as from the
/// Node runner.
pub const ENDPOINT_OPS: &[&str] = &["init", "oast_url", "report"];

/// The operations the endpoint hands on to the engine, as the Node runner does.
pub const FORWARDED_OPS: &[&str] = &[
    "fetch",
    "raw",
    "ws",
    "socket",
    "grpc",
    "sse",
    "dns",
    "app",
    "app_probe",
    "app_storage",
    "ssh",
    "chain",
    "oracle",
    "race",
    "sqli",
    "cli_run",
    "file_read",
    "sealed_claim",
    "marker_mint",
    "oast_poll",
    "oast_reply",
    "oast_redirect",
];

/// `oastLabel` in the runner: the label a template plants and the label it polls are one string.
pub(super) fn oast_label(label: &Value) -> String {
    let raw = match label {
        Value::String(s) => s.to_lowercase(),
        Value::Null => "probe".into(),
        other => other.to_string().to_lowercase(),
    };
    let mut out = String::new();
    let mut gap = false;
    for c in raw.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' {
            if gap {
                out.push('-');
                gap = false;
            }
            out.push(c);
        } else {
            gap = true;
        }
    }
    let trimmed: String = out.trim_matches('-').chars().take(40).collect();
    if trimmed.is_empty() {
        "probe".into()
    } else {
        trimmed
    }
}

/// `cxg.oast.url(label, scheme)` in the runner.
fn oast_url(oast: &Value, label: &Value, scheme: &Value) -> Value {
    let Some(host) = oast["host"].as_str().filter(|h| !h.is_empty()) else {
        return Value::Null;
    };
    let label = oast_label(label);
    let scheme = scheme.as_str().filter(|s| !s.is_empty()).unwrap_or("http");
    if scheme == "https" {
        if let Some(tls) = oast["tls_host"].as_str().filter(|h| !h.is_empty()) {
            return json!(format!("https://{tls}/{label}"));
        }
    }
    if oast["url_mode"] == "path" {
        json!(format!("{scheme}://{host}/{label}"))
    } else {
        json!(format!("{scheme}://{label}.{host}"))
    }
}

/// What `{"op": "init"}` answers: the run as the template may know it. No credential is in
/// it; a template names an identity by role and cxg sends as that identity.
fn init_reply(init: &Value) -> Value {
    let mut out = init.as_object().cloned().unwrap_or_default();
    out.remove("source");
    out.remove("unsupported");
    let profiles = init["profiles"].as_array().cloned().unwrap_or_default();
    let identities: Map<String, Value> = init["bindings"]
        .as_object()
        .map(|b| {
            b.iter()
                .map(|(role, idx)| {
                    let profile = idx
                        .as_u64()
                        .and_then(|i| profiles.get(i as usize))
                        .cloned()
                        .unwrap_or(Value::Null);
                    (role.clone(), profile)
                })
                .collect()
        })
        .unwrap_or_default();
    out.insert("identities".into(), Value::Object(identities));
    Value::Object(out)
}

/// One parsed request.
#[derive(Debug, PartialEq)]
pub(super) struct Request {
    pub method: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}

/// Read one HTTP/1.1 request: its method, its `Authorization` header and its body.
pub(super) async fn read_request(stream: &mut TcpStream) -> Result<Request, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err("request head too large".into());
        }
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed before the request head ended".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let method = lines
        .next()
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or_default()
        .to_string();
    let mut authorization = None;
    let mut length = 0usize;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "authorization" => authorization = Some(value.trim().to_string()),
            "content-length" => {
                length = value
                    .trim()
                    .parse()
                    .map_err(|_| "Content-Length is not a number".to_string())?
            }
            "transfer-encoding" => {
                return Err("send the body with a Content-Length, not chunked".into())
            }
            _ => {}
        }
    }
    if length > MAX_BODY {
        return Err("request body too large".into());
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed before the request body ended".into());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length);
    Ok(Request {
        method,
        authorization,
        body,
    })
}

async fn respond(stream: &mut TcpStream, status: u16, body: &Value) {
    let text = body.to_string();
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let _ = stream
        .write_all(
            format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            )
            .as_bytes(),
        )
        .await;
    let _ = stream.shutdown().await;
}

/// What the template is run against: the run's HTTP target, or its program.
fn template_target(engine: &Engine<'_>) -> Target {
    if let Some(program) = &engine.run.program {
        if program.android.is_some() {
            return Target::new(program.target(), Protocol::Custom("android".into()));
        }
        return Target::new(program.path.to_string_lossy(), Protocol::Cli);
    }
    match url::Url::parse(&engine.run.target) {
        Ok(url) => {
            let protocol = if url.scheme() == "https" {
                Protocol::Https
            } else {
                Protocol::Http
            };
            let host = url.host_str().unwrap_or_default().to_string();
            match url.port_or_known_default() {
                Some(port) => Target::with_port(host, port, protocol),
                None => Target::new(host, protocol),
            }
        }
        Err(_) => Target::new(engine.run.target.clone(), Protocol::Http),
    }
}

/// Every engine that runs a template as a program of its own: all of cxg's languages but
/// JavaScript (a kit there runs in the Node runner) and YAML (cxg runs a YAML template's
/// requests itself; it has no program to call the endpoint).
fn program_engines() -> TemplateLoader {
    let mut loader = TemplateLoader::new();
    loader.register_engine(Box::new(engine::PythonEngine::new()));
    loader.register_engine(Box::new(engine::RustEngine::new()));
    loader.register_engine(Box::new(engine::ShellEngine::new()));
    loader.register_engine(Box::new(engine::CEngine::new()));
    loader.register_engine(Box::new(engine::CppEngine::new()));
    loader.register_engine(Box::new(engine::JavaEngine::new()));
    loader.register_engine(Box::new(engine::GoEngine::new()));
    loader.register_engine(Box::new(engine::RubyEngine::new()));
    loader.register_engine(Box::new(engine::PerlEngine::new()));
    loader.register_engine(Box::new(engine::PhpEngine::new()));
    loader
}

/// Run one kit in its own language and answer its requests at the endpoint. Returns its
/// findings, or why it failed.
pub(super) async fn execute(
    engine: &mut Engine<'_>,
    kit: &Kit,
    id: &str,
    runner: usize,
    init: &Value,
) -> Result<Vec<Value>, String> {
    let template = program_engines()
        .load_template(&kit.path)
        .await
        .map_err(|e| format!("cxg cannot run this template as a program: {e}"))?;
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| format!("the kit endpoint could not listen: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let token = uuid::Uuid::new_v4().simple().to_string();
    let target = template_target(engine);
    let context = Context {
        timeout: engine.run.template_timeout,
        egress_proxy: engine.run.proxy.clone(),
        kit_endpoint: Some(KitEndpoint {
            url: format!("http://{addr}/"),
            token: token.clone(),
            host: addr.ip().to_string(),
        }),
        ..Context::default()
    };
    let bindings = init["bindings"].as_object().cloned().unwrap_or_default();
    let ceiling = engine.run.template_timeout;
    let run = tokio::time::timeout(ceiling, template.execute_with_status(&target, &context));
    tokio::pin!(run);
    let mut reported: Option<Vec<Value>> = None;
    let finished = loop {
        tokio::select! {
            done = &mut run => break done,
            conn = listener.accept() => {
                let Ok((mut stream, _)) = conn else { continue };
                let request = match tokio::time::timeout(READ_TIMEOUT, read_request(&mut stream)).await {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => {
                        respond(&mut stream, 400, &json!({"error": e, "name": "BadRequest"})).await;
                        continue;
                    }
                    Err(_) => continue,
                };
                if request.authorization.as_deref() != Some(format!("Bearer {token}").as_str()) {
                    respond(&mut stream, 401, &json!({"error": format!("send Authorization: Bearer ${}", super::kit::ENDPOINT_TOKEN_ENV), "name": "Unauthorized"})).await;
                    continue;
                }
                if request.method != "POST" {
                    respond(&mut stream, 405, &json!({"error": "POST a JSON operation", "name": "BadRequest"})).await;
                    continue;
                }
                let Ok(mut msg) = serde_json::from_slice::<Value>(&request.body) else {
                    respond(&mut stream, 400, &json!({"error": "the body is not JSON", "name": "BadRequest"})).await;
                    continue;
                };
                // A template may name an identity by its role instead of its index.
                if let Some(role) = msg.get("role").and_then(Value::as_str).map(str::to_string) {
                    match bindings.get(&role) {
                        Some(idx) => msg["idx"] = idx.clone(),
                        None => {
                            respond(&mut stream, 200, &json!({"error": format!("no identity has the role {role:?}"), "name": "RangeError"})).await;
                            continue;
                        }
                    }
                }
                if msg.get("label").is_some() && msg["op"].as_str().is_some_and(|op| op.starts_with("oast_")) {
                    msg["label"] = json!(oast_label(&msg["label"]));
                }
                let reply = match msg["op"].as_str().unwrap_or_default() {
                    "init" => json!({"result": init_reply(init)}),
                    "oast_url" => json!({"result": oast_url(&init["oast"], &msg["label"], &msg["scheme"])}),
                    "report" => match msg["findings"].as_array() {
                        Some(findings) => {
                            reported = Some(findings.clone());
                            json!({"result": {"accepted": findings.len()}})
                        }
                        None => json!({"error": "report needs {\"findings\": [...]}", "name": "TypeError"}),
                    },
                    _ => {
                        let mut reply = Box::pin(answer(engine, id, runner, &msg)).await;
                        if let Some(o) = reply.as_object_mut() {
                            o.remove("rpc");
                        }
                        reply
                    }
                };
                let reply = engine.mask_sealed(reply);
                respond(&mut stream, 200, &reply).await;
                if let Some(reason) = &engine.hard_kill {
                    return Err(format!("scan hard-killed: {reason}"));
                }
            }
        }
    };
    if let Some(findings) = reported {
        return Ok(findings);
    }
    match finished {
        Err(_) => Err(format!(
            "template exceeded the {}s dispatch ceiling",
            ceiling.as_secs_f64()
        )),
        Ok(Err(e)) => Err(format!("the template failed before it reported: {e}")),
        Ok(Ok(_)) => Err(format!(
            "the template exited without reporting its findings to the kit endpoint ({{\"op\": \"report\", \"findings\": [...]}} to ${})",
            super::kit::ENDPOINT_ENV
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_is_sanitised_the_way_the_runner_does_it() {
        assert_eq!(oast_label(&json!("Login Hook!")), "login-hook");
        assert_eq!(oast_label(&json!("--a__b--")), "a-b");
        assert_eq!(oast_label(&json!("")), "probe");
        assert_eq!(oast_label(&Value::Null), "probe");
        assert_eq!(oast_label(&json!("x".repeat(60))).len(), 40);
    }

    #[test]
    fn a_canary_url_is_built_the_way_the_runner_builds_it() {
        let sub = json!({"host": "oast.example", "url_mode": "subdomain"});
        assert_eq!(
            oast_url(&sub, &json!("a b"), &Value::Null),
            "http://a-b.oast.example"
        );
        let path = json!({"host": "127.0.0.1:9", "url_mode": "path", "tls_host": "127.0.0.1:10"});
        assert_eq!(
            oast_url(&path, &json!("a"), &json!("http")),
            "http://127.0.0.1:9/a"
        );
        assert_eq!(
            oast_url(&path, &json!("a"), &json!("https")),
            "https://127.0.0.1:10/a"
        );
        assert_eq!(oast_url(&json!({}), &json!("a"), &Value::Null), Value::Null);
    }

    #[test]
    fn init_names_each_role_and_carries_no_source() {
        let init = json!({"source": "secret source", "unsupported": ["mail"],
            "profiles": [{"name": "alice", "index": 0}, {"name": "bob", "index": 1}],
            "bindings": {"owner": 0, "attacker": 1}, "target": "http://t"});
        let reply = init_reply(&init);
        assert!(reply.get("source").is_none());
        assert!(reply.get("unsupported").is_none());
        assert_eq!(reply["identities"]["attacker"]["name"], "bob");
        assert_eq!(reply["target"], "http://t");
    }

    #[tokio::test]
    async fn a_request_is_read_from_its_head_and_length() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"POST / HTTP/1.1\r\nHost: x\r\nauthorization: Bearer t\r\nContent-Length: 13\r\n\r\n{\"op\":\"init\"}")
                .await
                .unwrap();
            s
        });
        let (mut stream, _) = listener.accept().await.unwrap();
        let r = read_request(&mut stream).await.unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.authorization.as_deref(), Some("Bearer t"));
        assert_eq!(r.body, b"{\"op\":\"init\"}");
        drop(client.await);
    }
}
