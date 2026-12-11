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

/// Where the engine stamps its record of the check on the finding's evidence.
pub const EVIDENCE_KEY: &str = "_cxg_kit_assertions";

/// The longest body marker a kit may name.
const MARKER_MAX: usize = 200;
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

#[derive(Debug, Clone)]
struct Assertion {
    role: Role,
    request: u64,
    status: Vec<u64>,
    body_contains: Option<String>,
    body_lacks: Option<String>,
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
        out.push(Assertion {
            role,
            request,
            status,
            body_contains: marker("body_contains")?,
            body_lacks: marker("body_lacks")?,
            proves_session: o.get("proves_session") == Some(&Value::Bool(true)),
        });
    }
    Ok(out)
}

fn origin_of(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .map(|u| u.origin().ascii_serialization())
}

/// Checks the kit's assertions against its own traffic. `None` when the finding
/// carries none, or states an outcome this oracle does not decide.
///
/// `seen` is the observations of this kit's own run; `bodies` the response text
/// by request id; `facts` what the engine knows about a profile by name.
pub fn evaluate(
    finding: &Map<String, Value>,
    seen: &[Value],
    bodies: &HashMap<u64, String>,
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
        let body = bodies.get(&a.request).map(String::as_str).unwrap_or("");
        let status_ok = a.status.contains(&status);
        let contains_ok = a.body_contains.as_deref().is_none_or(|m| body.contains(m));
        let lacks_ok = a.body_lacks.as_deref().is_none_or(|m| !body.contains(m));
        checked.push(json!({
            "role": if a.role == Role::Control { "control" } else { "attack" },
            "request": a.request, "profile": obs["profile"], "method": obs["method"],
            "path": obs["path"], "expected_status": a.status, "observed_status": status,
            "body_contains": a.body_contains.is_some().then_some(contains_ok),
            "body_lacks": a.body_lacks.is_some().then_some(lacks_ok),
        }));
        if !(status_ok && contains_ok && lacks_ok) {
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
    let profile = |o: &Value| o["profile"].as_str().unwrap_or_default().to_string();
    let controls: Vec<&(Assertion, &Value)> = resolved
        .iter()
        .filter(|(a, o)| {
            a.role == Role::Control
                && o["status"]
                    .as_u64()
                    .is_some_and(|s| (200..300).contains(&s))
                && facts(&profile(o)).is_some_and(|f| !f.anonymous)
        })
        .collect();
    let attacks: Vec<&(Assertion, &Value)> = resolved
        .iter()
        .filter(|(a, _)| a.role == Role::Attack)
        .collect();
    if controls.is_empty() || attacks.is_empty() {
        return Some(verdict(
            "inconclusive",
            "kit assertions need at least one control a credentialed identity was served (2xx) and one attack",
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
            for (a, o) in &attacks {
                let status = o["status"].as_u64().unwrap_or(0);
                if !((400..500).contains(&status) || declared_refusals.contains(&status)) {
                    return Some(verdict(
                        "inconclusive",
                        format!(
                            "attack request {} got {status}, which is not a refusal; a guard holding needs a 4xx or a declared refusal status",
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
            }
            live.sort();
            live.dedup();
            let pairs: Vec<String> = attacks
                .iter()
                .map(|(a, o)| {
                    format!(
                        "request {} as {} refused with {}",
                        a.request,
                        profile(o),
                        o["status"]
                    )
                })
                .collect();
            Some(verdict(
                "refuted",
                format!(
                    "kit-declared paired control held on engine-observed traffic: control served as {}; {}",
                    controls
                        .iter()
                        .map(|(_, o)| profile(o))
                        .collect::<Vec<_>>()
                        .join(", "),
                    pairs.join("; ")
                ),
                checked,
                live,
            ))
        }
        _ => {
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
            _ => None,
        }
    }

    fn finding(outcome: &str, assertions: Value) -> Map<String, Value> {
        json!({"evidence": {"outcome": outcome, "assertions": assertions}})
            .as_object()
            .unwrap()
            .clone()
    }

    fn run(f: &Map<String, Value>, seen: &[Value], bodies: &[(u64, &str)]) -> Value {
        let bodies: HashMap<u64, String> =
            bodies.iter().map(|(k, v)| (*k, v.to_string())).collect();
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
        let bodies: HashMap<u64, String> = [(2, "trial_expired".to_string())].into();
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

    #[test]
    fn no_assertions_is_not_this_oracle() {
        let f = json!({"evidence": {"outcome": "refuted"}})
            .as_object()
            .unwrap()
            .clone();
        assert!(evaluate(&f, &[], &HashMap::new(), &[], &facts).is_none());
    }
}
