//! A port of `pentest/class_oracles.py`: the engine-owned oracles for the response-observable
//! and in-band classes (SSTI and command injection, path traversal / XXE / SSRF file read,
//! open redirect, CORS, mass assignment, user enumeration, IP-header bypass and business
//! logic), as pure decisions over measurements `Engine::oracle` took itself. Each record is
//! stamped verbatim onto its reserved evidence key.
//!
// @comment -- "Pure decisions over engine measurements: the engine chooses the marker, file, host, origin, nonce and absent account, so a kit supplies only a request shape and cannot satisfy an oracle by reflecting its own input."

use regex::{Regex, RegexBuilder};
use serde_json::{json, Map, Value};
use std::sync::LazyLock;

use super::pyfmt::{float_of, g, int_of, repr_of, str_of};
use super::triage::py_repr;

/// `class_oracles.TOKEN_OPERAND_A`.
pub const TOKEN_OPERAND_A: &str = "__CXG_A__";
/// `class_oracles.TOKEN_OPERAND_B`.
pub const TOKEN_OPERAND_B: &str = "__CXG_B__";
/// `class_oracles.TOKEN_FILE`.
pub const TOKEN_FILE: &str = "__CXG_FILE__";
/// `class_oracles.TOKEN_REDIR`.
pub const TOKEN_REDIR: &str = "__CXG_REDIR__";
/// `class_oracles.TOKEN_VALUE`.
pub const TOKEN_VALUE: &str = "__CXG_VALUE__";
/// `class_oracles.TOKEN_ABSENT`.
pub const TOKEN_ABSENT: &str = "__CXG_ABSENT__";
/// `class_oracles.MARKER_OPERAND_MIN`.
pub const MARKER_OPERAND_MIN: u64 = 10_000_019;
/// `class_oracles.MARKER_OPERAND_MAX`.
pub const MARKER_OPERAND_MAX: u64 = 99_999_989;
/// `class_oracles.SPOOF_IP_VALUE`.
pub const SPOOF_IP_VALUE: &str = "127.0.0.1";
/// `class_oracles.IP_TRUST_HEADERS`.
pub const IP_TRUST_HEADERS: &[&str] = &[
    "X-Forwarded-For",
    "X-Real-IP",
    "X-Forwarded-Host",
    "X-Client-IP",
    "True-Client-IP",
];

/// `class_oracles.CONTENT_CANARIES`: (file the engine substitutes, signature it knows, label).
pub const CONTENT_CANARIES: &[(&str, &str, &str)] = &[
    ("/etc/passwd", r"root:.*?:0:0:", "unix-passwd"),
    (
        "/etc/hosts",
        r"(?m)^\s*127\.0\.0\.1\s+localhost",
        "unix-hosts",
    ),
    ("c:\\windows\\win.ini", r"(?i)\[extensions\]", "win-ini"),
    ("c:\\boot.ini", r"(?i)\[boot loader\]", "win-boot"),
    (
        "http://169.254.169.254/latest/meta-data/",
        r"(?m)^(ami-id|instance-id|iam/|hostname)",
        "aws-imds",
    ),
];

/// The reserved evidence keys, as `JsEngine._CLASS_ORACLE_KEYS` maps class to key.
pub const CLASS_ORACLE_KEYS: &[(&str, &str)] = &[
    ("ssti", MARKER_KEY),
    ("command_injection", MARKER_KEY),
    ("ssrf", CONTENT_KEY),
    ("xxe", CONTENT_KEY),
    ("path_traversal", CONTENT_KEY),
    ("open_redirect", REDIRECT_KEY),
    ("cors_misconfiguration", CORS_KEY),
    ("mass_assignment", MASSASSIGN_KEY),
    ("user_enumeration", USERENUM_KEY),
    ("ip_header_bypass", IPHDR_KEY),
    ("business_logic", BIZLOGIC_KEY),
];
/// The marker-echo record key.
pub const MARKER_KEY: &str = "_cxg_marker_oracle";
/// The content-readback record key.
pub const CONTENT_KEY: &str = "_cxg_content_oracle";
/// The open-redirect record key.
pub const REDIRECT_KEY: &str = "_cxg_redirect_oracle";
/// The CORS record key.
pub const CORS_KEY: &str = "_cxg_cors_oracle";
/// The mass-assignment record key.
pub const MASSASSIGN_KEY: &str = "_cxg_massassign_oracle";
/// The user-enumeration record key.
pub const USERENUM_KEY: &str = "_cxg_userenum_oracle";
/// The IP-header-bypass record key.
pub const IPHDR_KEY: &str = "_cxg_iphdr_oracle";
/// The business-logic record key.
pub const BIZLOGIC_KEY: &str = "_cxg_bizlogic_oracle";
/// The command-injection delay record key (`js_engine.DELAY_ORACLE_KEY`). It names no class
/// in `CLASS_ORACLE_KEYS`: a delay that fires is never routed, it only stops a refutation.
pub const DELAY_KEY: &str = "_cxg_delay_oracle";
/// The delay record's `oracle` (`js_engine.DELAY_ORACLE_CHANNEL`).
pub const DELAY_CHANNEL: &str = "command_delay";

/// `mutator._MARKER_ORACLE_CLASS`: which class a marker-echo record's `oracle` names.
pub fn marker_class(oracle: &str) -> Option<&'static str> {
    match oracle {
        "command_echo" => Some("command_injection"),
        "ssti_eval" => Some("ssti"),
        _ => None,
    }
}

/// The reserved key a class's oracle stamps.
pub fn key_for_class(class: &str) -> Option<&'static str> {
    CLASS_ORACLE_KEYS
        .iter()
        .find(|(c, _)| *c == class)
        .map(|(_, k)| *k)
}

/// The distinct reserved keys, in `_CLASS_ORACLE_KEYS` order, then the delay key.
pub fn keys() -> Vec<&'static str> {
    let mut out: Vec<&str> = Vec::new();
    for (_, k) in CLASS_ORACLE_KEYS {
        if !out.contains(k) {
            out.push(k);
        }
    }
    out.push(DELAY_KEY);
    out
}

/// `marker_value(a, b)`: the product the sink computes.
pub fn marker_value(a: u64, b: u64) -> String {
    (u128::from(a) * u128::from(b)).to_string()
}

/// `evaluate_marker_echo`.
pub fn evaluate_marker_echo(
    inject_body: &str,
    control_body: &str,
    marker: &str,
    oracle: &str,
    request_fingerprint: &str,
) -> Value {
    if marker.is_empty() {
        return json!({"oracle": oracle, "observed": false, "unsupported": true, "marker": "",
            "present_under_injection": false, "present_in_control": false, "reflected": false,
            "reason": "no arithmetic marker was supplied; nothing to look for"});
    }
    let reflected = request_fingerprint.contains(marker);
    let present_inject = inject_body.contains(marker);
    let present_control = control_body.contains(marker);
    let observed = present_inject && !present_control && !reflected;
    let m = py_repr(marker);
    let reason = if observed {
        format!("the engine-chosen product {m} was evaluated and echoed in the injection response and is absent from the benign control; it is not a substring of the request, so the sink COMPUTED it rather than reflecting input")
    } else if reflected {
        format!("marker {m} is present in the request itself, so a response carrying it proves reflection of input, not evaluation by the sink \u{2014} not counted")
    } else if present_inject && present_control {
        format!("marker {m} appears in BOTH the injection and the control response, so its presence is not attributable to the injection")
    } else if !present_inject {
        format!("marker {m} was not echoed in the injection response; the sink did not evaluate the expression")
    } else {
        format!("marker {m} did not satisfy the marker-echo oracle")
    };
    json!({"oracle": oracle, "observed": observed, "marker": marker,
        "present_under_injection": present_inject, "present_in_control": present_control,
        "reflected": reflected, "reason": reason})
}

/// `evaluate_content_readback`.
pub fn evaluate_content_readback(
    inject_body: &str,
    control_body: &str,
    signature: &str,
    file: &str,
    label: &str,
    request_fingerprint: &str,
) -> Value {
    let rx = match Regex::new(signature) {
        Ok(rx) => rx,
        Err(e) => {
            return json!({"oracle": "content_readback", "observed": false, "unsupported": true,
                "file": file, "label": label, "signature": signature,
                "present_under_injection": false, "present_in_control": false, "reflected": false,
                "reason": format!("the engine's content signature did not compile: {e}")})
        }
    };
    let matched_text = rx
        .find(inject_body)
        .map(|m| m.as_str().to_string())
        .unwrap_or_default();
    let present_inject = rx.is_match(inject_body);
    let present_control = rx.is_match(control_body);
    let reflected = !matched_text.is_empty() && request_fingerprint.contains(&matched_text);
    let observed = present_inject && !present_control && !reflected;
    let f = py_repr(file);
    let reason = if observed {
        format!("the engine's signature for {f} ({label}) matched the injection response and is absent from the benign control; the matched disclosure is not a substring of the request, so the response carried the file's content")
    } else if reflected {
        "the matched text is present in the request itself, so the response carrying it proves reflection of input, not a file read \u{2014} not counted".to_string()
    } else if present_inject && present_control {
        format!("the signature for {f} matched BOTH the injection and the control response, so its presence is not attributable to the injection")
    } else if !present_inject {
        format!("the signature for {f} did not match the injection response; the file's content was not disclosed")
    } else {
        format!("the content-readback oracle for {f} was not satisfied")
    };
    json!({"oracle": "content_readback", "observed": observed, "file": file, "label": label,
        "signature": signature, "present_under_injection": present_inject,
        "present_in_control": present_control, "reflected": reflected,
        "matched_text": matched_text.chars().take(120).collect::<String>(), "reason": reason})
}

/// Python `str.strip()`.
fn strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

/// `_location_authority`: the host a Location redirects to, lower-cased, or `""`.
pub fn location_authority(location: &str) -> String {
    static ABSOLUTE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^[a-z][a-z0-9+.\-]*://([^/?#]+)").unwrap());
    let loc = strip(location);
    if loc.is_empty() {
        return String::new();
    }
    let norm = loc.replace('\\', "/");
    let last_at = |s: &str| strip(s.rsplit('@').next().unwrap_or("")).to_lowercase();
    if let Some(c) = ABSOLUTE.captures(&norm) {
        return last_at(&c[1]);
    }
    if let Some(rest) = norm.strip_prefix("//") {
        let host = rest.split('/').next().unwrap_or("");
        let host = host.split('?').next().unwrap_or("");
        let host = host.split('#').next().unwrap_or("");
        return last_at(host);
    }
    String::new()
}

/// `evaluate_open_redirect`.
pub fn evaluate_open_redirect(location: &str, expected_host: &str, status: &Value) -> Value {
    let expected = strip(expected_host).to_lowercase();
    let authority = location_authority(location);
    let observed = !expected.is_empty() && authority == expected;
    let st = str_of(status);
    let reason = if observed {
        format!("the raw client observed a Location redirecting to the engine-chosen host {} (status {st}); the app follows an attacker-named destination, not a value the template guessed", py_repr(&expected))
    } else if authority.is_empty() {
        format!(
            "the Location header carries no off-origin authority ({}); the redirect stays within the origin",
            py_repr(location)
        )
    } else {
        format!("the Location authority {} is not the engine-chosen host {}; the destination was not attacker-controlled", py_repr(&authority), py_repr(&expected))
    };
    json!({"oracle": "open_redirect", "observed": observed, "expected_host": expected,
        "observed_authority": authority, "location": location.chars().take(300).collect::<String>(),
        "status": status, "reason": reason})
}

/// `evaluate_cors`.
pub fn evaluate_cors(acao: Option<&str>, acac: Option<&str>, attacker_origin: &str) -> Value {
    let origin = strip(attacker_origin);
    let acao_s = strip(acao.unwrap_or(""));
    let acac_s = strip(acac.unwrap_or("")).to_lowercase();
    let reflects = !origin.is_empty() && acao_s.to_lowercase() == origin.to_lowercase();
    let wildcard = acao_s == "*";
    let credentialed = acac_s == "true";
    let observed = reflects && credentialed;
    let reason = if observed {
        format!("the app reflected the engine's attacker origin {} in Access-Control-Allow-Origin AND set Access-Control-Allow-Credentials: true; a page on that origin can read this response with the victim's credentials", py_repr(origin))
    } else if wildcard {
        format!("Access-Control-Allow-Origin is '*' (credentials {}); a wildcard cannot carry credentials in any browser, so this exposes only data a public request already reaches \u{2014} not a credentialed cross-origin bypass", if credentialed { "allowed" } else { "not allowed" })
    } else if reflects {
        "the app reflected the attacker origin but did NOT allow credentials, so a cross-origin read carries no session; not a confirmed bypass".to_string()
    } else if !acao_s.is_empty() {
        format!("Access-Control-Allow-Origin is {}, which is not the engine's attacker origin; the app did not grant the attacker a cross-origin read", py_repr(acao_s))
    } else {
        "no Access-Control-Allow-Origin was returned to the attacker origin; CORS did not open a cross-origin read".to_string()
    };
    json!({"oracle": "cors", "observed": observed, "attacker_origin": origin,
        "access_control_allow_origin": acao_s, "access_control_allow_credentials": acac_s,
        "reflects_attacker_origin": reflects, "wildcard": wildcard,
        "credentialed": credentialed, "reason": reason})
}

/// `evaluate_mass_assignment`; `readback` is `Err(detail)` when the readback did not run.
pub fn evaluate_mass_assignment(
    readback: Result<&Value, &str>,
    expected_value: &str,
    field: &str,
) -> Value {
    let readback_value = match readback {
        Err(detail) => {
            return json!({"oracle": "mass_assignment", "observed": false, "unsupported": true,
                "field": field, "expected_value": expected_value, "readback_value": null,
                "reason": format!("the state readback of {} could not be performed: {}", py_repr(field),
                    if detail.is_empty() { "no readback result" } else { detail })})
        }
        Ok(v) => v,
    };
    let got = if readback_value.is_null() {
        String::new()
    } else {
        str_of(readback_value)
    };
    let observed = !expected_value.is_empty() && got == expected_value;
    let reason = if observed {
        format!("a fresh state readback shows {} now holds the engine-chosen nonce {}; the elevated field accepted an attacker-controlled write and it PERSISTED, read back from the resource's own state", py_repr(field), py_repr(expected_value))
    } else if expected_value.is_empty() {
        "no engine nonce was supplied; nothing to verify the readback against".to_string()
    } else {
        format!("the state readback of {} returned {}, not the engine-chosen nonce {}; the elevated write did not take effect", py_repr(field), py_repr(&got), py_repr(expected_value))
    };
    json!({"oracle": "mass_assignment", "observed": observed, "field": field,
        "expected_value": expected_value, "readback_value": got, "reason": reason})
}

const ACCT: &str = "\u{0}ACCT\u{0}";

/// `_mask`: each submitted account identifier replaced by one fixed placeholder.
fn mask(body: &str, identifiers: &[&str]) -> String {
    let mut out = body.to_string();
    for ident in identifiers {
        if ident.is_empty() {
            continue;
        }
        if let Ok(rx) = RegexBuilder::new(&regex::escape(ident))
            .case_insensitive(true)
            .build()
        {
            out = rx.replace_all(&out, regex::NoExpand(ACCT)).into_owned();
        }
    }
    out
}

/// `evaluate_user_enumeration`.
pub fn evaluate_user_enumeration(
    present_body: &str,
    present_status: &Value,
    absent_body: &str,
    absent_status: &Value,
    present_account: &str,
    absent_account: &str,
) -> Value {
    let p = mask(present_body, &[present_account, absent_account]);
    let a = mask(absent_body, &[present_account, absent_account]);
    let content_diff = p != a;
    let length_diff = p.chars().count() != a.chars().count();
    let (ps, as_) = (str_of(present_status), str_of(absent_status));
    let status_diff = ps != as_;
    let observed = content_diff;
    let reason = if observed {
        let kind = if length_diff && p.replace(ACCT, "") == a.replace(ACCT, "") {
            "length"
        } else {
            "content"
        };
        format!("the endpoint answered the known-present account and the engine-chosen absent account with responses that differ in {kind} even after both account strings are masked out (present status {ps}, absent status {as_}); the response discloses which accounts exist")
    } else if status_diff {
        format!("the two arms differ only in HTTP status (present {ps}, absent {as_}); the masked bodies are identical, and a status difference alone is not a sound enumeration signal \u{2014} held, not confirmed")
    } else {
        format!("the endpoint answered the present and absent accounts identically (status {ps}); it does not disclose which accounts exist")
    };
    json!({"oracle": "user_enumeration", "observed": observed,
        "present_status": present_status, "absent_status": absent_status,
        "present_account": present_account, "absent_account": absent_account,
        "content_diff": content_diff, "length_diff": length_diff,
        "status_diff": status_diff, "reason": reason})
}

/// `_access_decision`.
pub fn access_decision(status: &Value) -> &'static str {
    match int_of(status) {
        Some(s) if (200..300).contains(&s) => "allow",
        Some(401 | 403) => "deny",
        Some(429) => "limit",
        _ => "other",
    }
}

/// `evaluate_ip_header_bypass`.
pub fn evaluate_ip_header_bypass(
    baseline_status: &Value,
    spoofed_status: &Value,
    header: &str,
    spoof_value: &str,
) -> Value {
    let base = access_decision(baseline_status);
    let spoof = access_decision(spoofed_status);
    let observed = matches!(base, "deny" | "limit") && spoof == "allow";
    let (bs, ss) = (str_of(baseline_status), str_of(spoofed_status));
    let reason = if observed {
        format!("adding {header}: {spoof_value} turned a {base} ({bs}) into an allow ({ss}); the application trusts a client-supplied forwarding header to make an allowlist or rate-limit decision, and the attacker controls it")
    } else if base == spoof {
        format!("{header} did not change the decision (baseline {bs}, spoofed {ss}, both {base}); the header is not trusted for this decision")
    } else {
        format!("{header} changed the response (baseline {bs}/{base}, spoofed {ss}/{spoof}) but not from a denied/limited outcome into an allowed one, so it is not an exploitable allowlist or rate-limit bypass")
    };
    json!({"oracle": "ip_header_bypass", "observed": observed, "header": header,
        "spoof_value": spoof_value, "baseline_status": baseline_status,
        "spoofed_status": spoofed_status, "baseline_decision": base,
        "spoofed_decision": spoof, "reason": reason})
}

/// `evaluate_business_logic`; `readback` is `Err(detail)` when the readback did not run.
/// `Err` from this function is where Python's `float()` raises on a declared bound.
pub fn evaluate_business_logic(
    readback: Result<&Value, &str>,
    field: &str,
    invariant: &Value,
) -> Result<Value, String> {
    let inv = match invariant {
        Value::Object(o) => Value::Object(o.clone()),
        _ => Value::Object(Map::new()),
    };
    let readback_value = match readback {
        Err(detail) => {
            return Ok(
                json!({"oracle": "business_logic", "observed": false, "unsupported": true,
                "field": field, "readback_value": null, "invariant": inv,
                "reason": format!("the state readback of {} could not be performed: {}", py_repr(field),
                    if detail.is_empty() { "no readback result" } else { detail })}),
            )
        }
        Ok(v) => v.clone(),
    };
    let get = |k: &str| inv.get(k).filter(|v| !v.is_null()).cloned();
    let (vmax, vmin, equals, not_equals) =
        (get("max"), get("min"), get("equals"), get("not_equals"));
    if vmax.is_none() && vmin.is_none() && equals.is_none() && not_equals.is_none() {
        return Ok(
            json!({"oracle": "business_logic", "observed": false, "unsupported": true,
            "field": field, "readback_value": readback_value, "invariant": inv,
            "reason": "no invariant (max / min / equals / not_equals) was declared, so the readback value could not be checked against a rule"}),
        );
    }
    if readback_value.is_null() {
        return Ok(
            json!({"oracle": "business_logic", "observed": false, "field": field,
            "readback_value": null, "invariant": inv,
            "reason": format!("the invariant field {} was absent from the readback, so no state could be checked against the declared invariant", py_repr(field))}),
        );
    }
    let mut observed = false;
    let reason;
    if vmax.is_some() || vmin.is_some() {
        let Some(value) = float_of(&readback_value) else {
            return Ok(
                json!({"oracle": "business_logic", "observed": false, "field": field,
                "readback_value": readback_value, "invariant": inv,
                "reason": format!("the invariant field {} read back as {}, which is not numeric, so the declared max/min bound could not be checked", py_repr(field), repr_of(&readback_value))}),
            );
        };
        let bound = |v: &Option<Value>| -> Result<Option<f64>, String> {
            match v {
                None => Ok(None),
                Some(b) => float_of(b)
                    .map(Some)
                    .ok_or_else(|| format!("could not convert {} to float", repr_of(b))),
            }
        };
        let (max, min) = (bound(&vmax)?, bound(&vmin)?);
        if let Some(mx) = max.filter(|mx| value > *mx) {
            observed = true;
            reason = format!("after the action the engine read back {field}={} from the resource's own state, exceeding the declared maximum of {} \u{2014} a business-rule invariant broken, read back from state", g(value), g(mx));
        } else if let Some(mn) = min.filter(|mn| value < *mn) {
            observed = true;
            reason = format!("after the action the engine read back {field}={} from the resource's own state, below the declared minimum of {} \u{2014} a business-rule invariant broken, read back from state", g(value), g(mn));
        } else {
            let mut bound = String::new();
            if let Some(mx) = max {
                bound.push_str(&format!("<= {}", g(mx)));
            }
            if max.is_some() && min.is_some() {
                bound.push_str(" and ");
            }
            if let Some(mn) = min {
                bound.push_str(&format!(">= {}", g(mn)));
            }
            reason = format!("the invariant held: the engine read back {field}={} after the action, within the declared bound ({bound})", g(value));
        }
    } else if let Some(eq) = &equals {
        if str_of(&readback_value) != str_of(eq) {
            observed = true;
            reason = format!("after the action the engine read back {field}={}, which is not the required {} \u{2014} the invariant that {} must equal {} was broken, read back from state", repr_of(&readback_value), repr_of(eq), py_repr(field), repr_of(eq));
        } else {
            reason = format!(
                "the invariant held: {} read back as the required {}",
                py_repr(field),
                repr_of(eq)
            );
        }
    } else {
        let ne = not_equals.unwrap_or(Value::Null);
        if str_of(&readback_value) == str_of(&ne) {
            observed = true;
            reason = format!("after the action the engine read back {field}={}, the forbidden value \u{2014} the invariant that {} must not equal {} was broken, read back from state", repr_of(&readback_value), py_repr(field), repr_of(&ne));
        } else {
            reason = format!(
                "the invariant held: {} read back as {}, not the forbidden {}",
                py_repr(field),
                repr_of(&readback_value),
                repr_of(&ne)
            );
        }
    }
    Ok(
        json!({"oracle": "business_logic", "observed": observed, "field": field,
        "readback_value": readback_value, "invariant": inv, "reason": reason}),
    )
}

/// `JsEngine._extract_field`: a dotted path into a readback's JSON.
pub fn extract_field(obj: &Value, path: &str) -> Value {
    let mut cur = obj;
    for key in path.split('.') {
        if key.is_empty() {
            continue;
        }
        match cur {
            Value::Object(o) if o.contains_key(key) => cur = &o[key],
            Value::Array(items)
                if !key.trim_start_matches('-').is_empty()
                    && key
                        .trim_start_matches('-')
                        .chars()
                        .all(|c| c.is_ascii_digit()) =>
            {
                let Ok(i) = key.parse::<i64>() else {
                    return Value::Null;
                };
                let len = items.len() as i64;
                let at = if i < 0 { len + i } else { i };
                if at < 0 || at >= len {
                    return Value::Null;
                }
                cur = &items[at as usize];
            }
            _ => return Value::Null,
        }
    }
    cur.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reflected_marker_is_never_evaluation() {
        let r = evaluate_marker_echo("x 42", "", "42", "ssti_eval", "GET /?q=42");
        assert_eq!(r["observed"], false);
        assert_eq!(r["reflected"], true);
        let r = evaluate_marker_echo("x 42", "", "42", "ssti_eval", "GET /?q=6*7");
        assert_eq!(r["observed"], true);
    }

    #[test]
    fn location_authority_reads_the_tricks() {
        assert_eq!(
            location_authority("https://a@Evil.example/x"),
            "evil.example"
        );
        assert_eq!(location_authority("\\\\evil.example/x"), "evil.example");
        assert_eq!(location_authority("/local"), "");
    }

    #[test]
    fn the_readback_path_walks_lists_and_negatives() {
        let v = json!({"a": [{"b": 1}, {"b": 2}]});
        assert_eq!(extract_field(&v, "a.-1.b"), json!(2));
        assert_eq!(extract_field(&v, "a.5.b"), Value::Null);
        assert_eq!(extract_field(&v, "a.--1"), Value::Null);
    }
}
