//! Kit-declared assertions: a kit states what its own requests must have
//! returned, and the engine checks each statement against the traffic it sent.
//!
//! The oracle is the kit's (the agent that wrote it decides what pair of
//! requests settles the claim); the facts are the engine's. A kit can say
//! "this clean request as the entitled user got 200 and this hostile one as the
//! same user got 400", which no fixed status rule can express, and the verdict
//! still rests only on responses the engine itself received. A statement that
//! the traffic does not bear out never decides anything.

// @comment -- "Kit-declared paired-control oracle. A kit names its own requests by the request_id cxg returned, says which were controls and which the attack, and states each status or body marker; the engine checks every statement against its own observations of that kit's traffic and decides confirmed or refuted only when all hold. Bodies are read for a marker only and never copied into the record."

use serde_json::{json, Map, Value};
use std::collections::HashMap;

// @comment -- "An MCP tool that refuses answers HTTP 200 with isError true, so no status says the guard held, and the same answer is given by a tool that broke, a note that does not exist and a dead session. A refusal read from a body (refusal_says) therefore counts only beside engine-observed traffic that rules those out: the identical call served to an entitled identity after the attack, the attacker's own session served on the same URL, the guard's stated words in the error, and the protected marker absent from it."

/// Where the engine stamps its record of the check on the finding's evidence.
pub const EVIDENCE_KEY: &str = "_cxg_kit_assertions";

/// The longest body marker a kit may name.
const MARKER_MAX: usize = 200;
/// The shortest guard wording a kit may name: one or two characters match any message.
const REFUSAL_SAYS_MIN: usize = 4;
/// The most assertions one finding may carry.
const ASSERTIONS_MAX: usize = 32;

/// What the engine knows about one profile, for the entitlement check.
#[derive(Debug, Clone, Default)]
pub struct ProfileFacts {
    /// No credentials.
    pub anonymous: bool,
    /// The profile's tier, where the auth store gives one.
    pub tier: Option<i64>,
}

/// One request of the kit's as text: what was sent (URL and body) and what came back.
#[derive(Debug, Clone, Default)]
pub struct Exchange {
    /// The URL and the request body.
    pub sent: String,
    /// The response body.
    pub received: String,
}

/// How a JSON-RPC server (every MCP server is one) answered a call.
#[derive(Debug)]
enum RpcAnswer {
    /// A result that is not a tool error.
    Served,
    /// `result.isError: true`, with every string in the result.
    ToolError(Vec<String>),
    /// A JSON-RPC `error`, with its code and every string in it.
    Error(i64, Vec<String>),
}

fn strings_in(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|v| strings_in(v, out)),
        Value::Object(o) => o.values().for_each(|v| strings_in(v, out)),
        _ => {}
    }
}

/// Reads the one JSON-RPC response in a body, sent as JSON or as an event stream (MCP's
/// Streamable HTTP uses either). `None` when there is none, or more than one.
fn rpc_answer(body: &str) -> Option<RpcAnswer> {
    let messages: Vec<Value> = match serde_json::from_str::<Value>(body) {
        Ok(v) => vec![v],
        Err(_) => body
            .replace("\r\n", "\n")
            .split("\n\n")
            .filter_map(|event| {
                let data: Vec<&str> = event
                    .lines()
                    .filter_map(|l| l.strip_prefix("data:"))
                    .map(|l| l.strip_prefix(' ').unwrap_or(l))
                    .collect();
                serde_json::from_str(&data.join("\n")).ok()
            })
            .collect(),
    };
    let mut answers = messages.iter().filter(|m| {
        m["jsonrpc"] == "2.0" && (m.get("result").is_some() || m.get("error").is_some())
    });
    let answer = answers.next()?;
    if answers.next().is_some() {
        return None;
    }
    let mut said = Vec::new();
    if let Some(error) = answer.get("error").filter(|e| !e.is_null()) {
        strings_in(error, &mut said);
        return Some(RpcAnswer::Error(error["code"].as_i64()?, said));
    }
    if answer["result"]["isError"] == true {
        strings_in(&answer["result"], &mut said);
        return Some(RpcAnswer::ToolError(said));
    }
    Some(RpcAnswer::Served)
}

/// Whether a body carries the guard's stated words, as sent or inside its JSON-RPC answer.
fn says_in(body: &str, says: &str) -> bool {
    body.contains(says)
        || match rpc_answer(body) {
            Some(RpcAnswer::ToolError(said) | RpcAnswer::Error(_, said)) => {
                said.iter().any(|s| s.contains(says))
            }
            _ => false,
        }
}

/// JSON-RPC codes that say the call never reached the tool or the server broke on it:
/// parse error, invalid request, internal error. None of them is a guard's answer.
/// Unknown method and invalid params are not here: a server that hides a tool from a role
/// answers those, and the same call served to an entitled identity shows it was well formed.
const BROKEN_CALL_CODES: &[i64] = &[-32700, -32600, -32603];

#[derive(Debug, Clone)]
struct Assertion {
    role: Role,
    request: u64,
    status: Vec<u64>,
    body_contains: Option<String>,
    body_lacks: Option<String>,
    /// The guard's own words in a JSON-RPC error answer (an MCP tool refusing with 200).
    refusal_says: Option<String>,
    proves_session: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Control,
    Attack,
}

fn verdict(kind: &str, reason: impl Into<String>, checked: Vec<Value>, live: Vec<String>) -> Value {
    json!({"oracle": "kit_assertions", "verdict": kind, "reason": reason.into(),
        "checked": checked, "live_profiles": live})
}

fn parse(raw: &Value) -> Result<Vec<Assertion>, String> {
    let Some(items) = raw.as_array() else {
        return Err("evidence.assertions must be an array".into());
    };
    if items.is_empty() || items.len() > ASSERTIONS_MAX {
        return Err(format!(
            "evidence.assertions must hold 1 to {ASSERTIONS_MAX} entries"
        ));
    }
    let mut out = Vec::new();
    for (n, item) in items.iter().enumerate() {
        let Some(o) = item.as_object() else {
            return Err(format!("assertion {n} is not an object"));
        };
        let role = match o.get("role").and_then(Value::as_str) {
            Some("control") => Role::Control,
            Some("attack") => Role::Attack,
            _ => return Err(format!("assertion {n}: role must be 'control' or 'attack'")),
        };
        let Some(request) = o.get("request").and_then(Value::as_u64) else {
            return Err(format!(
                "assertion {n}: request must be the request_id cxg returned for that call"
            ));
        };
        let status = match o.get("status") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Number(s)) => s.as_u64().into_iter().collect(),
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_u64).collect(),
            Some(_) => return Err(format!("assertion {n}: status must be a number or a list")),
        };
        if status.is_empty() {
            return Err(format!("assertion {n}: status is required"));
        }
        let marker = |k: &str| -> Result<Option<String>, String> {
            match o.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) if !s.is_empty() && s.chars().count() <= MARKER_MAX => {
                    Ok(Some(s.clone()))
                }
                Some(_) => Err(format!(
                    "assertion {n}: {k} must be a non-empty string of at most {MARKER_MAX} characters"
                )),
            }
        };
        let refusal_says = marker("refusal_says")?;
        if let Some(says) = &refusal_says {
            if role != Role::Attack {
                return Err(format!(
                    "assertion {n}: refusal_says belongs on an attack, not a control"
                ));
            }
            if says.trim().chars().count() < REFUSAL_SAYS_MIN {
                return Err(format!(
                    "assertion {n}: refusal_says must quote at least {REFUSAL_SAYS_MIN} characters of the guard's message"
                ));
            }
        }
        out.push(Assertion {
            role,
            request,
            status,
            body_contains: marker("body_contains")?,
            body_lacks: marker("body_lacks")?,
            refusal_says,
            proves_session: o.get("proves_session") == Some(&Value::Bool(true)),
        });
    }
    Ok(out)
}

/// Whether an attack a JSON-RPC server answered 2xx was refused by its guard, as the kit
/// says. `Ok` describes the refusal; `Err` is why it cannot be read as one.
///
/// `controls` are the kit's served controls: 2xx, credentialed and not an error answer.
fn body_refusal(
    says: &str,
    attack: (&Assertion, &Value),
    controls: &[&(Assertion, &Value)],
    bodies: &HashMap<u64, Exchange>,
    facts: &dyn Fn(&str) -> Option<ProfileFacts>,
) -> Result<String, String> {
    let (a, o) = attack;
    let nothing = Exchange::default();
    let exchange = bodies.get(&a.request).unwrap_or(&nothing);
    let (kind, said) = match rpc_answer(&exchange.received) {
        Some(RpcAnswer::ToolError(said)) => ("an MCP tool error".to_string(), said),
        Some(RpcAnswer::Error(code, _)) if BROKEN_CALL_CODES.contains(&code) => {
            return Err(format!(
                "was answered with JSON-RPC error {code}, which says the call or the server broke, not that a guard refused it"
            ))
        }
        Some(RpcAnswer::Error(code, said)) => (format!("JSON-RPC error {code}"), said),
        Some(RpcAnswer::Served) => {
            return Err("was served: the answer is a result, not an error".into())
        }
        None => {
            return Err("has no single JSON-RPC answer in its body, so refusal_says cannot be read from it".into())
        }
    };
    if exchange.sent.contains(says) {
        return Err(
            "states a refusal_says that is in the request itself, so the server may only be echoing it"
                .into(),
        );
    }
    if !said.iter().any(|s| s.contains(says)) {
        return Err(format!(
            "was answered with {kind} that does not carry the stated refusal_says, so it failed for another reason"
        ));
    }
    let attacker = profile_of(o);
    let attacker_facts = facts(&attacker).unwrap_or_default();
    // The same call, served to somebody entitled once the attack was over: the record exists,
    // the arguments are right, the tool works, and the attack did not use the record up.
    let entitled: Vec<&(Assertion, &Value)> = controls
        .iter()
        .filter(|(_, c)| {
            let name = profile_of(c);
            c["call_key"].as_str().is_some_and(|k| !k.is_empty())
                && c["call_key"] == o["call_key"]
                && name != attacker
                && match (attacker_facts.tier, facts(&name).and_then(|f| f.tier)) {
                    (Some(at), Some(ct)) => ct >= at,
                    _ => true,
                }
        })
        .copied()
        .collect();
    if entitled.is_empty() {
        return Err(
            "has no control in which a different, at least as entitled, identity was served the identical call; without one a refusal looks the same as a wrong argument or a missing record"
                .into(),
        );
    }
    let Some((control, marker)) = entitled.iter().find_map(|(c, co)| {
        let marker = c.body_contains.as_deref()?;
        (c.request > a.request && !exchange.sent.contains(marker))
            .then_some((profile_of(co), marker))
    }) else {
        return Err(
            "needs the entitled identity served the identical call again after it, with a body_contains marker that is not in the request; that shows the record was still there to protect"
                .into(),
        );
    };
    if exchange.received.contains(marker) || said.iter().any(|s| s.contains(marker)) {
        return Err(
            "was answered with an error that still carries the entitled identity's marker".into(),
        );
    }
    let own_session = controls.iter().any(|(c, co)| {
        profile_of(co) == attacker
            && co["url"] == o["url"]
            && c.body_contains
                .as_deref()
                .is_some_and(|m| !bodies.get(&c.request).is_some_and(|e| e.sent.contains(m)))
    });
    if !attacker_facts.anonymous && !own_session {
        return Err(format!(
            "has no control in which {attacker} was served its own call on the same URL with a body_contains marker, so the refusal could be a dead session"
        ));
    }
    Ok(format!(
        "refused with {kind}, and the identical call served to {control} after it"
    ))
}

fn profile_of(o: &Value) -> String {
    o["profile"].as_str().unwrap_or_default().to_string()
}

fn origin_of(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .map(|u| u.origin().ascii_serialization())
}

/// Checks the kit's assertions against its own traffic. `None` when the finding
/// carries none, or states an outcome this oracle does not decide.
///
/// `seen` is the observations of this kit's own run; `bodies` the request and response
/// text by request id; `facts` what the engine knows about a profile by name.
pub fn evaluate(
    finding: &Map<String, Value>,
    seen: &[Value],
    bodies: &HashMap<u64, Exchange>,
    declared_refusals: &[u64],
    facts: &dyn Fn(&str) -> Option<ProfileFacts>,
) -> Option<Value> {
    let ev = finding.get("evidence")?.as_object()?;
    let raw = ev.get("assertions")?;
    let outcome = ev
        .get("outcome")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    if !matches!(outcome.as_str(), "confirmed" | "refuted") {
        return Some(verdict(
            "inconclusive",
            "kit assertions need evidence.outcome 'confirmed' or 'refuted' to say what they prove",
            Vec::new(),
            Vec::new(),
        ));
    }
    let assertions = match parse(raw) {
        Ok(a) => a,
        Err(why) => return Some(verdict("inconclusive", why, Vec::new(), Vec::new())),
    };
    let mut checked = Vec::new();
    let mut resolved: Vec<(Assertion, &Value)> = Vec::new();
    for (n, a) in assertions.into_iter().enumerate() {
        let Some(obs) = seen
            .iter()
            .find(|o| o["request_id"].as_u64() == Some(a.request))
        else {
            return Some(verdict(
                "inconclusive",
                format!(
                    "assertion {n} names request {} which this kit did not send through cxg",
                    a.request
                ),
                checked,
                Vec::new(),
            ));
        };
        if obs["redirected"] == true
            || obs["transport"] == "page_fetch"
            || obs["response_class"] == "edge"
            || obs["rate_limited"] == true
        {
            return Some(verdict(
                "inconclusive",
                format!(
                    "assertion {n}: request {} was redirected, answered by an edge or rate limit, or made by a page; its status does not speak for the application",
                    a.request
                ),
                checked,
                Vec::new(),
            ));
        }
        let status = obs["status"].as_u64().unwrap_or(0);
        let body = bodies
            .get(&a.request)
            .map(|e| e.received.as_str())
            .unwrap_or("");
        let status_ok = a.status.contains(&status);
        let contains_ok = a.body_contains.as_deref().is_none_or(|m| body.contains(m));
        let lacks_ok = a.body_lacks.as_deref().is_none_or(|m| !body.contains(m));
        // On a 2xx the words are read with the rest of the refusal (`body_refusal`).
        let says_ok = (200..300).contains(&status)
            || a.refusal_says.as_deref().is_none_or(|m| says_in(body, m));
        checked.push(json!({
            "role": if a.role == Role::Control { "control" } else { "attack" },
            "request": a.request, "profile": obs["profile"], "method": obs["method"],
            "path": obs["path"], "expected_status": a.status, "observed_status": status,
            "body_contains": a.body_contains.is_some().then_some(contains_ok),
            "body_lacks": a.body_lacks.is_some().then_some(lacks_ok),
            "refusal_says": a.refusal_says.as_deref().map(|m| says_in(body, m)),
        }));
        if !(status_ok && contains_ok && lacks_ok && says_ok) {
            let mut what = Vec::new();
            if !status_ok {
                what.push(format!("status {status}, expected {:?}", a.status));
            }
            if !contains_ok {
                what.push("the response lacked the stated marker".to_string());
            }
            if !lacks_ok {
                what.push("the response carried a marker it should lack".to_string());
            }
            if !says_ok {
                what.push("the response lacked the stated refusal_says".to_string());
            }
            return Some(verdict(
                "inconclusive",
                format!(
                    "kit assertion {n} did not hold on request {}: {}",
                    a.request,
                    what.join("; ")
                ),
                checked,
                Vec::new(),
            ));
        }
        resolved.push((a, obs));
    }
    let profile = profile_of;
    // @comment -- "A 2xx that carries a JSON-RPC error is not a control that was served: an MCP server answers 200 to a call that failed."
    let failed_call = |a: &Assertion| {
        bodies
            .get(&a.request)
            .and_then(|e| rpc_answer(&e.received))
            .is_some_and(|r| !matches!(r, RpcAnswer::Served))
    };
    let controls: Vec<&(Assertion, &Value)> = resolved
        .iter()
        .filter(|(a, o)| {
            a.role == Role::Control
                && o["status"]
                    .as_u64()
                    .is_some_and(|s| (200..300).contains(&s))
                && facts(&profile(o)).is_some_and(|f| !f.anonymous)
                && !failed_call(a)
        })
        .collect();
    let attacks: Vec<&(Assertion, &Value)> = resolved
        .iter()
        .filter(|(a, _)| a.role == Role::Attack)
        .collect();
    if controls.is_empty() || attacks.is_empty() {
        return Some(verdict(
            "inconclusive",
            "kit assertions need at least one control a credentialed identity was served (2xx, and not a JSON-RPC error) and one attack",
            checked,
            Vec::new(),
        ));
    }
    // Each attack must be paired with a control on the same origin and method.
    let paired = |o: &Value| -> Vec<&&(Assertion, &Value)> {
        controls
            .iter()
            .filter(|(_, c)| {
                c["method"] == o["method"]
                    && origin_of(c["url"].as_str().unwrap_or_default())
                        == origin_of(o["url"].as_str().unwrap_or_default())
            })
            .collect()
    };
    let mut live: Vec<String> = controls.iter().map(|(_, o)| profile(o)).collect();
    match outcome.as_str() {
        "refuted" => {
            let mut refusals = Vec::new();
            for (a, o) in &attacks {
                let status = o["status"].as_u64().unwrap_or(0);
                let how = format!("request {} as {}", a.request, profile(o));
                if let Some(says) = a
                    .refusal_says
                    .as_deref()
                    .filter(|_| (200..300).contains(&status))
                {
                    match body_refusal(says, (a, o), &controls, bodies, facts) {
                        Ok(refused) => refusals.push(format!("{how} {refused}")),
                        Err(why) => {
                            return Some(verdict(
                                "inconclusive",
                                format!("attack request {} {why}", a.request),
                                checked,
                                Vec::new(),
                            ))
                        }
                    }
                    continue;
                }
                if !((400..500).contains(&status) || declared_refusals.contains(&status)) {
                    return Some(verdict(
                        "inconclusive",
                        format!(
                            "attack request {} got {status}, which is not a refusal; a guard holding needs a 4xx or a declared refusal status, or, from a JSON-RPC or MCP server, refusal_says with the guard's own words",
                            a.request
                        ),
                        checked,
                        Vec::new(),
                    ));
                }
                if paired(o).is_empty() {
                    return Some(verdict(
                        "inconclusive",
                        format!(
                            "attack request {} has no successful control with the same method on the same origin",
                            a.request
                        ),
                        checked,
                        Vec::new(),
                    ));
                }
                if a.proves_session && a.body_contains.is_some() {
                    live.push(profile(o));
                }
                refusals.push(format!("{how} refused with {status}"));
            }
            live.sort();
            live.dedup();
            Some(verdict(
                "refuted",
                format!(
                    "kit-declared paired control held on engine-observed traffic: control served as {}; {}",
                    controls
                        .iter()
                        .map(|(_, o)| profile(o))
                        .collect::<Vec<_>>()
                        .join(", "),
                    refusals.join("; ")
                ),
                checked,
                live,
            ))
        }
        _ => {
            if let Some((a, _)) = attacks.iter().find(|(a, _)| a.refusal_says.is_some()) {
                return Some(verdict(
                    "inconclusive",
                    format!("attack request {} states refusal_says, which contradicts outcome 'confirmed'", a.request),
                    checked,
                    Vec::new(),
                ));
            }
            // A confirmation needs overlap: the attacker was served a marker that a
            // different, at least as entitled, identity was also served.
            for (a, o) in &attacks {
                let status = o["status"].as_u64().unwrap_or(0);
                let Some(marker) = a.body_contains.as_deref() else {
                    return Some(verdict(
                        "inconclusive",
                        format!("attack request {} states no body marker; a confirmation needs the attacker to be served what the entitled identity owns", a.request),
                        checked,
                        Vec::new(),
                    ));
                };
                if !(200..300).contains(&status) {
                    return Some(verdict(
                        "inconclusive",
                        format!(
                            "attack request {} was not served (status {status})",
                            a.request
                        ),
                        checked,
                        Vec::new(),
                    ));
                }
                let attacker = profile(o);
                let attacker_tier = facts(&attacker).and_then(|f| f.tier);
                let overlap = paired(o).into_iter().any(|(c, co)| {
                    let control = profile(co);
                    control != attacker
                        && c.body_contains.as_deref() == Some(marker)
                        && match (attacker_tier, facts(&control).and_then(|f| f.tier)) {
                            (Some(at), Some(ct)) => ct >= at,
                            _ => true,
                        }
                });
                if !overlap {
                    return Some(verdict(
                        "inconclusive",
                        format!(
                            "attack request {} has no control by a different identity that was served the same marker",
                            a.request
                        ),
                        checked,
                        Vec::new(),
                    ));
                }
                live.push(attacker);
            }
            live.sort();
            live.dedup();
            Some(verdict(
                "confirmed",
                "kit-declared overlap held on engine-observed traffic: the attacker was served the marker the entitled identity owns",
                checked,
                live,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(id: u64, profile: &str, status: u64, path: &str) -> Value {
        json!({"request_id": id, "profile": profile, "status": status, "method": "GET",
            "url": format!("http://127.0.0.1:3000{path}"), "path": path,
            "transport": "fetch", "redirected": false, "response_class": "app",
            "rate_limited": false})
    }

    fn facts(name: &str) -> Option<ProfileFacts> {
        match name {
            "anon" => Some(ProfileFacts {
                anonymous: true,
                tier: None,
            }),
            "lic" | "other" => Some(ProfileFacts {
                anonymous: false,
                tier: Some(1),
            }),
            "guest-tier" => Some(ProfileFacts {
                anonymous: false,
                tier: Some(0),
            }),
            _ => None,
        }
    }

    fn finding(outcome: &str, assertions: Value) -> Map<String, Value> {
        json!({"evidence": {"outcome": outcome, "assertions": assertions}})
            .as_object()
            .unwrap()
            .clone()
    }

    fn exchanges(bodies: &[(u64, &str)]) -> HashMap<u64, Exchange> {
        bodies
            .iter()
            .map(|(k, v)| {
                (
                    *k,
                    Exchange {
                        sent: String::new(),
                        received: v.to_string(),
                    },
                )
            })
            .collect()
    }

    fn run(f: &Map<String, Value>, seen: &[Value], bodies: &[(u64, &str)]) -> Value {
        let bodies = exchanges(bodies);
        evaluate(f, seen, &bodies, &[], &facts).expect("a record")
    }

    #[test]
    fn a_clean_200_and_a_hostile_400_as_the_same_user_refutes() {
        let seen = [obs(1, "lic", 200, "/a/ok"), obs(2, "lic", 400, "/a/..%2f")];
        let f = finding(
            "refuted",
            json!([{"role":"control","request":1,"status":200},
                   {"role":"attack","request":2,"status":[400],"body_contains":"invalid_request"}]),
        );
        let r = run(&f, &seen, &[(2, "{\"error\":\"invalid_request\"}")]);
        assert_eq!(r["verdict"], "refuted", "{r}");
        assert_eq!(r["live_profiles"], json!(["lic"]));
    }

    #[test]
    fn a_statement_the_traffic_does_not_bear_out_decides_nothing() {
        let seen = [obs(1, "lic", 200, "/a/ok"), obs(2, "lic", 200, "/a/..%2f")];
        let f = finding(
            "refuted",
            json!([{"role":"control","request":1,"status":200},
                   {"role":"attack","request":2,"status":400}]),
        );
        let r = run(&f, &seen, &[]);
        assert_eq!(r["verdict"], "inconclusive");
        assert!(r["reason"].as_str().unwrap().contains("did not hold"));
    }

    #[test]
    fn a_missing_marker_decides_nothing() {
        let seen = [obs(1, "lic", 200, "/a/ok"), obs(2, "lic", 400, "/a/x")];
        let f = finding(
            "refuted",
            json!([{"role":"control","request":1,"status":200},
                   {"role":"attack","request":2,"status":400,"body_contains":"invalid_request"}]),
        );
        assert_eq!(run(&f, &seen, &[(2, "nope")])["verdict"], "inconclusive");
    }

    #[test]
    fn a_request_this_kit_did_not_send_decides_nothing() {
        let seen = [obs(1, "lic", 200, "/a/ok")];
        let f = finding(
            "refuted",
            json!([{"role":"control","request":1,"status":200},
                   {"role":"attack","request":9,"status":400}]),
        );
        assert_eq!(run(&f, &seen, &[])["verdict"], "inconclusive");
    }

    #[test]
    fn an_anonymous_control_is_not_a_control() {
        let seen = [obs(1, "anon", 200, "/a/ok"), obs(2, "lic", 400, "/a/x")];
        let f = finding(
            "refuted",
            json!([{"role":"control","request":1,"status":200},
                   {"role":"attack","request":2,"status":400}]),
        );
        assert_eq!(run(&f, &seen, &[])["verdict"], "inconclusive");
    }

    #[test]
    fn a_redirected_attack_does_not_speak_for_the_application() {
        let mut attack = obs(2, "lic", 403, "/a/x");
        attack["redirected"] = json!(true);
        let seen = [obs(1, "lic", 200, "/a/ok"), attack];
        let f = finding(
            "refuted",
            json!([{"role":"control","request":1,"status":200},
                   {"role":"attack","request":2,"status":403}]),
        );
        assert_eq!(run(&f, &seen, &[])["verdict"], "inconclusive");
    }

    #[test]
    fn a_session_marker_on_the_refusal_proves_that_session_live() {
        let seen = [obs(1, "lic", 200, "/a"), obs(2, "other", 402, "/a")];
        let f = finding(
            "refuted",
            json!([{"role":"control","request":1,"status":200},
                   {"role":"attack","request":2,"status":402,"body_contains":"trial_expired","proves_session":true}]),
        );
        let bodies = exchanges(&[(2, "trial_expired")]);
        let r = evaluate(&f, &seen, &bodies, &[402], &facts).unwrap();
        assert_eq!(r["verdict"], "refuted", "{r}");
        assert_eq!(r["live_profiles"], json!(["lic", "other"]));
    }

    #[test]
    fn a_served_attack_is_not_a_refusal() {
        let seen = [obs(1, "lic", 200, "/a"), obs(2, "other", 200, "/a")];
        let f = finding(
            "refuted",
            json!([{"role":"control","request":1,"status":200},
                   {"role":"attack","request":2,"status":200}]),
        );
        assert_eq!(run(&f, &seen, &[])["verdict"], "inconclusive");
    }

    #[test]
    fn overlap_with_a_different_identity_confirms() {
        let seen = [obs(1, "lic", 200, "/r/1"), obs(2, "other", 200, "/r/1")];
        let f = finding(
            "confirmed",
            json!([{"role":"control","request":1,"status":200,"body_contains":"GSTIN-OWNER"},
                   {"role":"attack","request":2,"status":200,"body_contains":"GSTIN-OWNER"}]),
        );
        let r = run(&f, &seen, &[(1, "GSTIN-OWNER"), (2, "x GSTIN-OWNER")]);
        assert_eq!(r["verdict"], "confirmed", "{r}");
    }

    #[test]
    fn the_same_identity_on_both_sides_cannot_confirm() {
        let seen = [obs(1, "lic", 200, "/r/1"), obs(2, "lic", 200, "/r/1")];
        let f = finding(
            "confirmed",
            json!([{"role":"control","request":1,"status":200,"body_contains":"M"},
                   {"role":"attack","request":2,"status":200,"body_contains":"M"}]),
        );
        assert_eq!(
            run(&f, &seen, &[(1, "M"), (2, "M")])["verdict"],
            "inconclusive"
        );
    }

    const ANA: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ana-price-list"}],"isError":false}}"#;
    const BEN: &str =
        r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ben-dentist"}]}}"#;
    const REFUSED: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Note not found"}],"isError":true}}"#;

    /// A `get_note` call to an MCP server: request id, who asked, note, status, answer.
    type Call<'a> = (u64, &'a str, u64, u64, &'a str);

    /// Ben's own note, the attack on Ana's, then Ana reading hers: a fixed tool's retest.
    const HELD: [Call<'_>; 3] = [
        (1, "other", 2, 200, BEN),
        (2, "other", 1, 200, REFUSED),
        (3, "lic", 1, 200, ANA),
    ];

    fn held_assertions() -> Value {
        json!([{"role":"control","request":1,"status":200,"body_contains":"ben-dentist"},
               {"role":"attack","request":2,"status":200,"refusal_says":"Note not found"},
               {"role":"control","request":3,"status":200,"body_contains":"ana-price-list"}])
    }

    fn mcp(calls: &[Call<'_>], outcome: &str, assertions: Value) -> Value {
        let seen: Vec<Value> = calls
            .iter()
            .map(|(id, who, note, status, _)| {
                let mut o = obs(*id, who, *status, "/mcp");
                o["method"] = json!("POST");
                o["call_key"] = json!(format!("get_note {note}"));
                o
            })
            .collect();
        let bodies = calls
            .iter()
            .map(|(id, _, note, _, body)| {
                (
                    *id,
                    Exchange {
                        sent: format!(r#"{{"name":"get_note","arguments":{{"id":{note}}}}}"#),
                        received: body.to_string(),
                    },
                )
            })
            .collect();
        evaluate(&finding(outcome, assertions), &seen, &bodies, &[], &facts).expect("a record")
    }

    /// The retest of a fixed tool with one call or one assertion changed: it must not be
    /// recorded as held, and the reason must say why.
    #[track_caller]
    fn undecided(calls: &[Call<'_>], assertions: Value, why: &str) {
        let r = mcp(calls, "refuted", assertions);
        assert_eq!(r["verdict"], "inconclusive", "{r}");
        assert!(r["reason"].as_str().unwrap().contains(why), "{r}");
    }

    #[test]
    fn an_mcp_tool_that_refuses_with_200_is_a_guard_that_held() {
        let r = mcp(&HELD, "refuted", held_assertions());
        assert_eq!(r["verdict"], "refuted", "{r}");
        assert_eq!(r["live_profiles"], json!(["lic", "other"]));
        assert_eq!(r["checked"][1]["refusal_says"], true);
        assert!(!r.to_string().contains("ana-price-list"), "{r}");
    }

    #[test]
    fn an_event_stream_and_a_json_rpc_error_are_read_too() {
        let sse = |body: &str| format!("event: message\r\ndata: {body}\r\n\r\n");
        let (ben, ana) = (sse(BEN), sse(ANA));
        let hidden =
            sse(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Note not found"}}"#);
        let calls = [
            (1, "other", 2, 200, ben.as_str()),
            (2, "other", 1, 200, hidden.as_str()),
            (3, "lic", 1, 200, ana.as_str()),
        ];
        let r = mcp(&calls, "refuted", held_assertions());
        assert_eq!(r["verdict"], "refuted", "{r}");
    }

    #[test]
    fn a_tool_error_without_refusal_says_is_still_undecided() {
        let mut a = held_assertions();
        a[1] = json!({"role":"attack","request":2,"status":200});
        undecided(&HELD, a, "which is not a refusal");
    }

    #[test]
    fn a_tool_that_failed_for_another_reason_did_not_refuse() {
        let mut calls = HELD;
        calls[1].4 = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"database timeout"}],"isError":true}}"#;
        undecided(&calls, held_assertions(), "failed for another reason");
    }

    #[test]
    fn a_served_answer_that_carries_the_words_is_not_a_refusal() {
        let mut calls = HELD;
        calls[1].4 = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Note not found"}]}}"#;
        undecided(&calls, held_assertions(), "was served");
    }

    #[test]
    fn a_broken_call_is_not_a_refusal() {
        for code in ["-32700", "-32600", "-32603"] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{code},"message":"Note not found"}}}}"#
            );
            let mut calls = HELD;
            calls[1].4 = &body;
            undecided(&calls, held_assertions(), "the server broke");
        }
    }

    #[test]
    fn a_body_with_no_single_json_rpc_answer_is_not_read() {
        let two = format!("data: {REFUSED}\n\ndata: {REFUSED}\n\n");
        for body in [
            "Note not found",
            r#"{"isError":true,"text":"Note not found"}"#,
            &two,
        ] {
            let mut calls = HELD;
            calls[1].4 = body;
            undecided(&calls, held_assertions(), "no single JSON-RPC answer");
        }
    }

    #[test]
    fn a_wrong_argument_that_nobody_is_served_is_not_a_refusal() {
        // The attack asked for note 9, which does not exist, so everyone is refused it.
        let mut calls = HELD;
        calls[1].2 = 9;
        undecided(&calls, held_assertions(), "identical call");
    }

    #[test]
    fn a_control_that_answered_with_a_tool_error_was_not_served() {
        let mut calls = HELD;
        calls[2].4 = REFUSED;
        let mut a = held_assertions();
        a[2] = json!({"role":"control","request":3,"status":200});
        undecided(&calls, a, "identical call");
    }

    #[test]
    fn a_record_that_was_gone_before_the_attack_is_not_a_refusal() {
        // Ana's own call came first (it could have deleted the note), and nothing after
        // the attack shows the note was still there.
        let calls = [
            (1, "lic", 1, 200, ANA),
            (2, "other", 2, 200, BEN),
            (3, "other", 1, 200, REFUSED),
        ];
        let a = json!([{"role":"control","request":1,"status":200,"body_contains":"ana-price-list"},
               {"role":"control","request":2,"status":200,"body_contains":"ben-dentist"},
               {"role":"attack","request":3,"status":200,"refusal_says":"Note not found"}]);
        undecided(&calls, a, "again after it");
    }

    #[test]
    fn a_dead_session_is_not_a_refusal() {
        let mut a = held_assertions();
        a.as_array_mut().unwrap().remove(0);
        undecided(&HELD, a, "dead session");
    }

    #[test]
    fn an_error_that_still_leaks_the_record_is_not_a_refusal() {
        let mut calls = HELD;
        calls[1].4 = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Note not found: ana-price-list"}],"isError":true}}"#;
        undecided(&calls, held_assertions(), "still carries");
    }

    #[test]
    fn words_the_server_may_only_be_echoing_do_not_count() {
        let mut calls = HELD;
        calls[1].4 = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"get_note crashed"}],"isError":true}}"#;
        let mut a = held_assertions();
        a[1]["refusal_says"] = json!("get_note");
        undecided(&calls, a, "in the request itself");
    }

    #[test]
    fn a_marker_that_is_in_the_request_proves_no_record() {
        let mut a = held_assertions();
        a[2]["body_contains"] = json!("id");
        undecided(&HELD, a, "not in the request");
    }

    #[test]
    fn a_less_entitled_control_does_not_show_the_record_was_protected() {
        let mut calls = HELD;
        calls[2].1 = "guest-tier";
        undecided(&calls, held_assertions(), "at least as entitled");
    }

    #[test]
    fn an_anonymous_attacker_needs_no_session_of_its_own() {
        let mut calls = HELD;
        calls[1].1 = "anon";
        let r = mcp(&calls, "refuted", held_assertions());
        assert_eq!(r["verdict"], "refuted", "{r}");
    }

    #[test]
    fn refusal_says_is_refused_where_it_cannot_mean_a_refusal() {
        let mut a = held_assertions();
        a[2]["refusal_says"] = json!("Note not found");
        undecided(&HELD, a, "belongs on an attack");
        let mut a = held_assertions();
        a[1]["refusal_says"] = json!("not");
        undecided(&HELD, a, "at least 4");
        let r = mcp(&HELD, "confirmed", held_assertions());
        assert_eq!(r["verdict"], "inconclusive", "{r}");
        assert!(r["reason"].as_str().unwrap().contains("contradicts"), "{r}");
    }

    #[test]
    fn a_4xx_must_carry_the_stated_words_too() {
        let mut calls = HELD;
        calls[1].3 = 403;
        let mut a = held_assertions();
        a[1]["status"] = json!([200, 403]);
        let r = mcp(&calls, "refuted", a.clone());
        assert_eq!(r["verdict"], "refuted", "{r}");
        calls[1].4 = "Forbidden host";
        undecided(&calls, a, "lacked the stated refusal_says");
    }

    #[test]
    fn no_assertions_is_not_this_oracle() {
        let f = json!({"evidence": {"outcome": "refuted"}})
            .as_object()
            .unwrap()
            .clone();
        assert!(evaluate(&f, &[], &HashMap::new(), &[], &facts).is_none());
    }
}
