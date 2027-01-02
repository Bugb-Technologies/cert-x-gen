//! Deterministic triage for native kit findings.
//!
//! A port of `pentest/mutator.py` (`_classify_core`, `classify`, `proof_of` and their
//! helpers). The Python code is the reference: `tests/kit_triage_parity.rs` replays vectors
//! captured from it. A template's own claim never promotes a finding by itself: `confirmed`
//! needs an engine proof for the class, and `refuted` needs an engine-observed control.

use serde_json::{json, Map, Value};

/// How sure the engine is of a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofStatus {
    /// The engine observed a class-appropriate signal.
    Proven,
    /// The probe ran but produced no such signal.
    Unverified,
    /// The engine has no oracle for the class.
    Unsupported,
}

impl ProofStatus {
    /// The report spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Unverified => "unverified",
            Self::Unsupported => "unsupported",
        }
    }
}

/// One triage verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// confirmed | refuted | inconclusive_refusal | ambiguous
    pub kind: &'static str,
    /// Why, in words.
    pub reason: String,
    /// payload | environment | unknown
    pub reason_kind: &'static str,
    /// Proof status.
    pub proof_status: ProofStatus,
    /// The class a fired engine oracle proved when the declared one did not
    /// (`oracle_routed_from` holds the declared label).
    pub routed_to: Option<String>,
}

impl Verdict {
    fn new(kind: &'static str, reason: impl Into<String>, reason_kind: &'static str) -> Self {
        Self {
            kind,
            reason: reason.into(),
            reason_kind,
            proof_status: ProofStatus::Unverified,
            routed_to: None,
        }
    }

    fn proven(mut self) -> Self {
        self.proof_status = ProofStatus::Proven;
        self
    }
}

/// Engine observations handed to `classify` beside the finding.
#[derive(Debug, Default, Clone)]
pub struct Context {
    /// Code-graph access level for the probed route, `{level, basis}`.
    pub route_access: Option<Value>,
    /// The engine-observed control for a refusal.
    pub refusal_control: Option<Value>,
    /// Profiles whose session liveness was not proven.
    pub session_liveness: Vec<String>,
    /// Edge or rate-limit responses on the probed endpoint.
    pub http_interference: Vec<Value>,
    /// Engine oracle observations that bound to no claimed endpoint, in words
    /// (`JsEngine._oracle_binding_failure`).
    pub oracle_binding_failure: Option<String>,
    /// The engine's missing-authentication verdict (`missing_authn::evaluate`),
    /// `None` when the plan did not apply.
    pub missing_authn: Option<Value>,
    /// The engine's filtered-list verdict (`excluded_records::combine`), `None`
    /// when no excluded-records oracle bound to the finding.
    pub excluded_records: Option<Value>,
    /// Extra statuses the kit declared as its guard refusing (`@refusal_statuses`).
    pub refusal_statuses: Vec<u64>,
    /// The engine's check of the kit's own assertions (`kit_assertions::evaluate`),
    /// `None` when the finding states none.
    pub kit_assertions: Option<Value>,
}

const ENV_BOUND_SIGNALS: &[&str] = &[
    "re-run with",
    "needs a low",
    "unprivileged",
    "needs an unprivileged",
    "no low-privilege",
    "needs a different role",
    "requires admin",
    "requires low-priv",
    "all probed identities have",
    "only one identity",
    "not exposed by",
    "not exposed to",
    "could not be captured",
    "not visible to",
    "browser security model",
    "httponly",
    "not exposed in the response",
    "response headers not exposed",
    "raw token value",
    "raw cookie value",
    "set-cookie response header",
    "out-of-band",
    "blind",
    "no callback url",
    "no oob",
    "cross-origin",
    "scoped to a different",
];

const ENVELOPE_KEYS: &[&str] = &["raw", "result"];

const CROSS_IDENTITY_CLASSES: &[&str] = &[
    "idor",
    "privilege_escalation",
    "cross_tenant",
    "broken_access_control",
    "session_replay",
    "cross_server_confusion",
];

const TWO_ARM_MARKERS: &[&str] = &[
    "attacker",
    "victim",
    "cross_identity",
    "cross_server",
    "other_identity",
    "foreign",
    "member_",
    "admin_",
    "identity_0",
    "identity_1",
    "as_a",
    "as_b",
];

/// Classes the Python engine runs only with an operator-signed disposable sandbox.
pub const SANDBOX_GATED_CLASSES: &[&str] = &[
    "unrestricted_upload",
    "graphql_abuse",
    "rate_limit_bypass",
    "credential_stuffing",
];

/// The canonical class for a name: trimmed, lower-cased, de-aliased (`vuln_classes.py`).
pub fn canonical(name: &str) -> String {
    let n = name.trim().to_lowercase();
    let alias = match n.as_str() {
        "records_api" | "transactions_api" => "idor",
        "users_api" => "privilege_escalation",
        "stats_api" | "security_events_api" | "service_health_api" | "audit_log" => {
            "sensitive_data_exposure"
        }
        "missing-authn" => "missing_authentication",
        "absence_missing_rate_limiting" => "rate_limit_bypass",
        "metrics_endpoint" => "metrics_info_disclosure",
        "frontend" | "xss_reflected" | "reflected_xss" | "xss_stored" | "stored_xss" | "xss_r"
        | "xss_s" => "xss",
        "sqli" | "sql_injection_blind" | "blind_sqli" | "sqli_blind" => "sql_injection",
        "tls_verification_disabled"
        | "insecure_tls"
        | "tls_skip_verify"
        | "certificate_validation"
        | "missing_certificate_validation" => "improper_certificate_validation",
        "world_readable_secret"
        | "insecure_permissions"
        | "insecure_credential_storage"
        | "world_readable_config" => "insecure_file_permissions",
        "insecure_data_storage"
        | "cleartext_credential_storage"
        | "cleartext_password_storage"
        | "plaintext_storage"
        | "plaintext_password_storage" => "cleartext_storage",
        "memory_corruption"
        | "buffer_overflow"
        | "heap_overflow"
        | "stack_buffer_overflow"
        | "use_after_free"
        | "double_free"
        | "out_of_bounds_read"
        | "out_of_bounds_write" => "memory_safety",
        "dos" | "hang" | "resource_exhaustion" | "uncontrolled_resource_consumption" => {
            "denial_of_service"
        }
        "insecure_randomness"
        | "weak_randomness"
        | "predictable_token"
        | "predictable_key"
        | "weak_prng"
        | "insufficient_entropy" => "predictable_secret",
        "indirect_prompt_injection"
        | "direct_prompt_injection"
        | "llm_prompt_injection"
        | "llm01"
        | "llm01_prompt_injection" => "prompt_injection",
        "llm06" | "llm06_excessive_agency" | "unsafe_tool_use" | "agent_tool_misuse" => {
            "excessive_agency"
        }
        "cmd_injection" | "command_inj" | "os_command_injection" | "rce" => "command_injection",
        "file_inclusion"
        | "lfi"
        | "local_file_inclusion"
        | "remote_file_inclusion"
        | "directory_traversal" => "path_traversal",
        _ => return n,
    };
    alias.to_string()
}

/// Python truthiness for a JSON value.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// A Python `int` that is not a `bool`.
fn as_int(v: Option<&Value>) -> Option<i64> {
    v.and_then(|v| v.as_i64())
}

fn evidence_flag(ev: &Map<String, Value>, key: &str) -> bool {
    if ev.get(key).is_some_and(truthy) {
        return true;
    }
    ENVELOPE_KEYS.iter().any(|k| {
        ev.get(*k)
            .and_then(Value::as_object)
            .and_then(|n| n.get(key))
            .is_some_and(truthy)
    })
}

fn evidence_value<'a>(ev: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    if let Some(v) = ev.get(key).filter(|v| !v.is_null()) {
        return Some(v);
    }
    ENVELOPE_KEYS.iter().find_map(|k| {
        ev.get(*k)
            .and_then(Value::as_object)
            .and_then(|n| n.get(key))
            .filter(|v| !v.is_null())
    })
}

fn looks_cross_identity(ev: &Map<String, Value>) -> bool {
    let hit = |d: Option<&Value>| {
        d.and_then(Value::as_object).is_some_and(|d| {
            d.keys().any(|k| {
                let k = k.to_lowercase();
                TWO_ARM_MARKERS.iter().any(|m| k.contains(m))
            })
        })
    };
    if ev.keys().any(|k| {
        let k = k.to_lowercase();
        TWO_ARM_MARKERS.iter().any(|m| k.contains(m))
    }) {
        return true;
    }
    ENVELOPE_KEYS.iter().any(|k| hit(ev.get(*k)))
}

fn has_probe_evidence(raw: &Value) -> bool {
    match raw.as_object() {
        None => truthy(raw),
        Some(o) => o
            .iter()
            .any(|(k, v)| truthy(v) && (!k.starts_with('_') || k == "_raw_evidence")),
    }
}

/// The evidence dict as triage reads it: a non-dict becomes `{_raw_evidence: str}`.
fn evidence_of(finding: &Map<String, Value>) -> Map<String, Value> {
    match finding.get("evidence") {
        Some(Value::Object(o)) => o.clone(),
        Some(v) if truthy(v) => {
            let mut m = Map::new();
            m.insert("_raw_evidence".into(), Value::String(py_str(v)));
            m
        }
        _ => Map::new(),
    }
}

/// Python `str()` of a JSON scalar, close enough for the raw-evidence wrapper.
fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// The reserved key the engine stamps with what it observed of a cross-identity overlap.
pub const OBSERVED_OVERLAP_KEY: &str = "_cxg_overlap_observed";
/// The evidence key a cross-identity confirmation must carry.
pub const OVERLAP_KEY: &str = "cross_identity_overlap";

/// `mutator.OVERLAP_PROOF_CLASSES`: whether the engine stamps the observed overlap for a
/// finding of this class, resolved the way `proof_of` resolves a class.
pub fn overlap_proof_applies(vuln_class: &str) -> bool {
    let raw = vuln_class.trim().to_lowercase();
    let in_set = |c: &str| c == "auth_api" || CROSS_IDENTITY_CLASSES.contains(&c);
    in_set(&raw) || in_set(&canonical(&raw))
}

/// `mutator.overlap_identifiers`: a dict's keys or a list's items, strings and numbers only,
/// trimmed and de-duplicated. A bare string is prose, not a collection, and yields nothing.
pub fn overlap_identifiers(value: Option<&Value>) -> Vec<String> {
    let items: Vec<Value> = match value {
        Some(Value::Object(o)) => o.keys().map(|k| Value::String(k.clone())).collect(),
        Some(Value::Array(a)) => a.clone(),
        _ => return Vec::new(),
    };
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let text = match item {
            Value::String(s) => s,
            Value::Number(n) => py_number(&n),
            _ => continue,
        };
        let text = text.trim().to_string();
        if !text.is_empty() && !out.contains(&text) {
            out.push(text);
        }
    }
    out
}

/// Python's `str()` of a JSON number: integers as written, floats with a `.0` when whole.
fn py_number(n: &serde_json::Number) -> String {
    if n.is_f64() {
        let f = n.as_f64().unwrap_or_default();
        if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e16 {
            return format!("{f:.1}");
        }
    }
    n.to_string()
}

/// `mutator._attributable`: long enough, and not a bare number.
fn attributable(text: &str) -> bool {
    static NUMERIC: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let numeric = NUMERIC.get_or_init(|| regex::Regex::new(r"^[+-]?\d+(?:\.\d+)?$").unwrap());
    text.chars().count() >= 3 && !numeric.is_match(text)
}

/// A word character: one that always continues an identifier.
fn word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `mutator._bounded_in`: `ident` occurs in `text` with no identifier character either side.
/// A `.` or `-` continues an identifier only where a word character is on its far side
/// (`acme.io`, `acme-rival`); one that ends a sentence or a clause (`... is acme.`) does not,
/// since that is how natural-language answers, a model's included, put a value.
fn bounded_in(ident: &str, text: &str) -> bool {
    let joins = |near: Option<char>, far: Option<char>| match near {
        Some(c) if word_char(c) => true,
        Some('.' | '-') => far.is_some_and(word_char),
        _ => false,
    };
    let mut from = 0;
    while let Some(at) = text[from..].find(ident) {
        let start = from + at;
        let end = start + ident.len();
        let mut before = text[..start].chars().rev();
        let mut after = text[end..].chars();
        let (b1, b2) = (before.next(), before.next());
        let (a1, a2) = (after.next(), after.next());
        if !joins(b1, b2) && !joins(a1, a2) {
            return true;
        }
        from = start + text[start..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// `mutator._json_value_texts`: the string and number values of a JSON object or array body.
fn json_value_texts(body: &str) -> Option<Vec<String>> {
    let doc: Value = serde_json::from_str(body).ok()?;
    if !(doc.is_object() || doc.is_array()) {
        return None;
    }
    let mut out = Vec::new();
    let mut stack = vec![&doc];
    while let Some(node) = stack.pop() {
        match node {
            Value::Object(o) => stack.extend(o.values()),
            Value::Array(a) => stack.extend(a.iter()),
            Value::String(s) => out.push(s.clone()),
            Value::Number(n) => out.push(py_number(n)),
            _ => {}
        }
    }
    Some(out)
}

/// `mutator.identifier_in_body`: whether a claimed identifier appears in a body the engine saw.
/// A 64-hex digest names the whole body and matches only the engine's own byte digest.
pub fn identifier_in_body(ident: &str, body: &str, body_sha256: Option<&str>) -> bool {
    if ident.is_empty() || body.is_empty() {
        return false;
    }
    let digest = ident.strip_prefix("sha256:").unwrap_or(ident);
    if digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()) {
        return body_sha256.is_some_and(|d| digest.to_lowercase() == d);
    }
    if ident.starts_with("sha256:") {
        return false;
    }
    let mut candidates: Vec<&str> = Vec::new();
    if attributable(ident) {
        candidates.push(ident);
    }
    if let Some((_, value)) = ident.split_once(':') {
        let value = value.trim();
        if attributable(value) {
            candidates.push(value);
        }
    }
    if candidates.is_empty() {
        return false;
    }
    match json_value_texts(body) {
        None => candidates.iter().any(|c| bounded_in(c, body)),
        Some(values) => candidates
            .iter()
            .any(|c| values.iter().any(|v| bounded_in(c, v))),
    }
}

/// `mutator._routed_identities`: the distinct profiles in the engine's `_cxg_actors` record.
fn routed_identities(ev: &Map<String, Value>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if let Some(Value::Array(actors)) = ev.get("_cxg_actors") {
        for a in actors {
            if let Some(name) = a.get("profile").and_then(Value::as_str) {
                if !name.is_empty() && !names.iter().any(|n| n == name) {
                    names.push(name.to_string());
                }
            }
        }
    }
    names
}

/// `mutator._observed_cross_identity_overlap`: proven only when a claimed identifier appeared
/// in bodies the engine saw for two distinct identities it routed.
fn observed_cross_identity_overlap(ev: &Map<String, Value>) -> (ProofStatus, String, &'static str) {
    let routed = routed_identities(ev);
    if routed.len() < 2 {
        let n = routed.len();
        return (
            ProofStatus::Unsupported,
            format!(
                "cxg routed requests as {n} distinct identit{} in this probe, and a cross-identity claim needs two: the engine's own record, not the template's key names, decides how many identities took part",
                if n == 1 { "y" } else { "ies" }
            ),
            "environment",
        );
    }
    let claimed = overlap_identifiers(evidence_value(ev, OVERLAP_KEY));
    if claimed.is_empty() {
        return (
            ProofStatus::Unverified,
            format!(
                "two identities were routed but evidence.{OVERLAP_KEY} is missing or empty, so the probe showed at most that they saw DIFFERENT things, not that the attacker reached the victim's data"
            ),
            "environment",
        );
    }
    let by_identity = ev
        .get(OBSERVED_OVERLAP_KEY)
        .and_then(Value::as_object)
        .and_then(|o| o.get("by_identity"))
        .and_then(Value::as_object);
    for ident in &claimed {
        let holders: Vec<&String> = routed
            .iter()
            .filter(|name| {
                overlap_identifiers(by_identity.and_then(|b| b.get(name.as_str()))).contains(ident)
            })
            .collect();
        if holders.len() >= 2 {
            return (
                ProofStatus::Proven,
                format!(
                    "overlap {} matched response bodies by identifier or SHA-256 for two distinct routed identities ({}, {})",
                    py_repr(ident),
                    holders[0],
                    holders[1]
                ),
                "payload",
            );
        }
    }
    (
        ProofStatus::Unverified,
        format!(
            "none of the identifiers in evidence.{OVERLAP_KEY} appeared in a response body cxg observed for one routed identity AND in one it observed for another; an overlap the engine did not see in both arms' responses is the template's assertion, not proof"
        ),
        "environment",
    )
}

/// Python's `repr()` of a string, for the reasons that quote one.
pub(crate) fn py_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (0x7f..=0xa0).contains(&(c as u32)) => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// The reserved key the engine stamps with each identity's own credential identifiers.
pub const CREDENTIAL_IDS_KEY: &str = "_cxg_credential_ids";

/// `mutator._missing_authn_proof`: proven only by the engine's paired guest/control record.
fn missing_authn_proof(ev: &Map<String, Value>) -> (ProofStatus, String, &'static str) {
    if let Some(Value::Object(record)) = ev.get(super::missing_authn::EVIDENCE_KEY) {
        if record.get("verdict") == Some(&Value::String("confirmed".into())) {
            let reason = record.get("reason").map(py_str).unwrap_or_default();
            return (ProofStatus::Proven, reason, "payload");
        }
    }
    (
        ProofStatus::Unverified,
        "no engine-proven anonymous access to declared protected content".into(),
        "environment",
    )
}

/// `mutator._identifier_is_credential_of`: substring either way.
fn identifier_is_credential_of(ident: &str, cred_ids: Option<&Value>) -> bool {
    overlap_identifiers(cred_ids)
        .iter()
        .any(|c| !c.is_empty() && (ident.contains(c.as_str()) || c.contains(ident)))
}

/// `mutator._auth_proof`: the anonymous proof, else the overlap observed for two routed
/// identities, or for one routed identity and a credential cxg loaded for another.
fn auth_proof(ev: &Map<String, Value>) -> (ProofStatus, String, &'static str) {
    let anonymous = missing_authn_proof(ev);
    if anonymous.0 == ProofStatus::Proven {
        return anonymous;
    }
    let routed = routed_identities(ev);
    if routed.is_empty() {
        return (
            ProofStatus::Unverified,
            "cxg routed requests as no identity it can name, so there is no attacker arm to have observed the overlap in; a 200 is not proof of an authenticated identity".into(),
            "environment",
        );
    }
    let claimed = overlap_identifiers(evidence_value(ev, OVERLAP_KEY));
    if claimed.is_empty() {
        return (
            ProofStatus::Unverified,
            format!(
                "evidence.{OVERLAP_KEY} is missing or empty, so nothing identifies state the attacker reached that belongs to another identity; a differential alone is the wrong test"
            ),
            "environment",
        );
    }
    let by_identity = ev
        .get(OBSERVED_OVERLAP_KEY)
        .and_then(Value::as_object)
        .and_then(|o| o.get("by_identity"))
        .and_then(Value::as_object);
    let empty = Map::new();
    let creds = ev
        .get(CREDENTIAL_IDS_KEY)
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    for ident in &claimed {
        let holders: Vec<&String> = routed
            .iter()
            .filter(|name| {
                overlap_identifiers(by_identity.and_then(|b| b.get(name.as_str()))).contains(ident)
            })
            .collect();
        if holders.is_empty() {
            continue;
        }
        if holders.len() >= 2 {
            return (
                ProofStatus::Proven,
                format!(
                    "identifier {} appeared in response bodies cxg observed for two distinct routed identities ({}, {})",
                    py_repr(ident),
                    holders[0],
                    holders[1]
                ),
                "payload",
            );
        }
        let victim = creds.iter().find(|(name, ids)| {
            !holders.contains(name) && identifier_is_credential_of(ident, Some(ids))
        });
        if let Some((victim, _)) = victim {
            return (
                ProofStatus::Proven,
                format!(
                    "identifier {} appeared in a response body cxg observed for routed identity {} and is a credential identifier cxg decoded from identity {victim}'s own loaded token \u{2014} two distinct identities",
                    py_repr(ident),
                    holders[0]
                ),
                "payload",
            );
        }
    }
    (
        ProofStatus::Unverified,
        format!(
            "no identifier in evidence.{OVERLAP_KEY} was observed by the engine in a routed identity's response body AND tied to a second identity (another routed arm, or a credential cxg loaded for a different identity); a 200, a differential or a template-asserted overlap is not proof of an authenticated identity"
        ),
        "environment",
    )
}

/// `class in mutator._CROSS_IDENTITY_CLASSES`, for a canonical class name.
pub fn is_cross_identity(class: &str) -> bool {
    CROSS_IDENTITY_CLASSES.contains(&class)
}

/// The classes whose `mutator.py` predicate is ported here.
fn ported(class: &str) -> bool {
    CROSS_IDENTITY_CLASSES.contains(&class)
        || PROGRAM_CLASSES.contains(&class)
        || matches!(
            class,
            "predictable_secret"
                | "prompt_injection"
                | "excessive_agency"
                | "auth_api"
                | "missing-authn"
                | "missing_authentication"
                | "metrics_info_disclosure"
                | "sql_injection"
                | "race_condition"
        )
        || super::class_oracle::key_for_class(class).is_some()
}

// @comment -- "SQL injection is proven only by a measurement the engine took and stamped itself (timing separation, a database-computed marker absent from the control, or a stable non-reflected boolean differential), re-derived from the stamp's numbers rather than its observed flag; a template's slow response or reflected payload is never proof."
fn sqli_records(ev: &Map<String, Value>, key: &str) -> Vec<Value> {
    match ev.get(key) {
        Some(Value::Object(o)) => vec![Value::Object(o.clone())],
        Some(Value::Array(a)) => a.clone(),
        _ => Vec::new(),
    }
}

fn py_float(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        Value::String(s) => {
            let t = s.trim().to_lowercase();
            match t.as_str() {
                "inf" | "+inf" | "infinity" | "+infinity" => Some(f64::INFINITY),
                "-inf" | "-infinity" => Some(f64::NEG_INFINITY),
                _ => t
                    .replace('_', "")
                    .parse()
                    .ok()
                    .filter(|_| !t.contains("__")),
            }
        }
        _ => None,
    }
}

fn sqli_timing_observed(obs: &Value) -> bool {
    let Some(o) = obs.as_object() else {
        return false;
    };
    let nums: Option<Vec<f64>> = [
        "baseline_median_ms",
        "control_median_ms",
        "inject_median_ms",
        "required_margin_ms",
    ]
    .iter()
    .map(|k| py_float(o.get(*k)))
    .collect();
    let Some(n) = nums else {
        return false;
    };
    if o.get("distributions_separated") != Some(&Value::Bool(true)) {
        return false;
    }
    let (baseline, control, inject, margin) = (n[0], n[1], n[2], n[3]);
    (inject - baseline) >= margin && (inject - control) >= margin
}

fn sqli_extraction_observed(obs: &Value) -> bool {
    let Some(o) = obs.as_object() else {
        return false;
    };
    o.get("marker").is_some_and(truthy)
        && o.get("present_under_injection") == Some(&Value::Bool(true))
        && o.get("present_in_control") == Some(&Value::Bool(false))
        && o.get("reflected") != Some(&Value::Bool(true))
}

fn sqli_boolean_observed(obs: &Value) -> bool {
    let Some(o) = obs.as_object() else {
        return false;
    };
    let samples = match o.get("samples") {
        None => 0,
        Some(Value::Number(n)) => match n.as_i64() {
            Some(i) => i,
            None => n.as_f64().map(|f| f.trunc() as i64).unwrap_or(0),
        },
        Some(Value::Bool(b)) => i64::from(*b),
        Some(Value::String(s)) => match s.trim().parse::<i64>() {
            Ok(i) => i,
            Err(_) => return false,
        },
        Some(_) => return false,
    };
    o.get("within_arm_stable") == Some(&Value::Bool(true))
        && o.get("arms_differ") == Some(&Value::Bool(true))
        && o.get("reflected") != Some(&Value::Bool(true))
        && samples >= 2
}

/// `_oast_callback_observed`. The stamp is cxg's own: the engine discards a kit's copy of
/// `evidence.oast` and writes the polls its canary answered (`oast::attach_evidence`, source
/// `cxg-oast-poll`), so this is true only for a callback cxg's canary received and read back.
fn oast_callback_observed(ev: &Map<String, Value>) -> bool {
    let Some(oast) = ev.get("oast").and_then(Value::as_object) else {
        return false;
    };
    if oast.get("source").and_then(Value::as_str) != Some("cxg-oast-poll") {
        return false;
    }
    if oast.get("interactions").is_some_and(truthy) {
        return true;
    }
    match oast.get("interaction_count") {
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f.trunc() > 0.0),
        Some(Value::String(s)) => s.trim().parse::<i64>().is_ok_and(|i| i > 0),
        Some(Value::Bool(b)) => *b,
        _ => false,
    }
}

fn sqli_proof(ev: &Map<String, Value>) -> (ProofStatus, String, &'static str) {
    if sqli_records(ev, "_cxg_sqli_timing")
        .iter()
        .any(sqli_timing_observed)
    {
        return (
            ProofStatus::Proven,
            "engine timing oracle observed the injected-delay latency distribution standing clear of baseline and the zero-delay control".into(),
            "payload",
        );
    }
    if sqli_records(ev, "_cxg_sqli_extract")
        .iter()
        .any(sqli_extraction_observed)
    {
        return (
            ProofStatus::Proven,
            "engine extraction oracle read back a database-computed marker under injection that is absent from the control".into(),
            "payload",
        );
    }
    if sqli_records(ev, "_cxg_sqli_boolean")
        .iter()
        .any(sqli_boolean_observed)
    {
        return (
            ProofStatus::Proven,
            "engine boolean oracle observed a stable page-content differential between the injected tautology and contradiction arms that is not reflection of input".into(),
            "payload",
        );
    }
    if oast_callback_observed(ev) {
        return (
            ProofStatus::Proven,
            "cxg observed and read back an attributed OAST callback".into(),
            "payload",
        );
    }
    let attempts: Vec<Map<String, Value>> =
        ["_cxg_sqli_timing", "_cxg_sqli_extract", "_cxg_sqli_boolean"]
            .iter()
            .flat_map(|k| sqli_records(ev, k))
            .filter_map(|o| o.as_object().cloned())
            .collect();
    if !attempts.is_empty()
        && attempts
            .iter()
            .all(|o| o.get("unsupported") == Some(&Value::Bool(true)))
    {
        let reasons: Vec<String> = attempts
            .iter()
            .map(|o| {
                o.get("reason")
                    .filter(|v| truthy(v))
                    .map(py_str)
                    .unwrap_or_else(|| "the route could not run".into())
            })
            .collect();
        return (
            ProofStatus::Unsupported,
            format!(
                "the SQL-injection oracle could not run: {}",
                reasons.join("; ")
            ),
            "environment",
        );
    }
    (
        ProofStatus::Unverified,
        "no engine-observed SQL-injection signal: the timing oracle did not separate the injected delay from baseline and control, the extraction oracle read back no database-computed marker absent from the control, the boolean oracle saw no stable page-content differential, and no OAST callback arrived; a slow response, a reflected payload, a boolean differential you observed yourself or a template's self-attestation is not proof".into(),
        "payload",
    )
}

// @comment -- "Each class predicate re-derives its verdict from the fields of the engine's own stamp rather than its observed flag where mutator.py does, so a stamp whose flag disagreed with its data could not promote a finding; any kit copy of the reserved key was already discarded."
/// `mutator._class_oracle_records`: a reserved key's records, one dict or a list.
fn class_records(ev: &Map<String, Value>, key: &str) -> Vec<Value> {
    match evidence_value(ev, key) {
        Some(Value::Object(o)) => vec![Value::Object(o.clone())],
        Some(Value::Array(a)) => a.clone(),
        _ => Vec::new(),
    }
}

fn is_true(o: &Map<String, Value>, k: &str) -> bool {
    o.get(k) == Some(&Value::Bool(true))
}

/// `_marker_echo_observed` / `_content_readback_observed`, keyed on `marker` / `signature`.
fn readback_observed(obs: &Value, owned: &str) -> bool {
    let Some(o) = obs.as_object() else {
        return false;
    };
    o.get(owned).is_some_and(truthy)
        && is_true(o, "present_under_injection")
        && o.get("present_in_control") == Some(&Value::Bool(false))
        && !is_true(o, "reflected")
}

/// `_all_unsupported`: the joined reasons when every record is a genuine non-run.
fn all_unsupported(records: &[Value]) -> Option<String> {
    let attempts: Vec<&Map<String, Value>> = records.iter().filter_map(Value::as_object).collect();
    if attempts.is_empty() || !attempts.iter().all(|o| is_true(o, "unsupported")) {
        return None;
    }
    Some(
        attempts
            .iter()
            .map(|o| {
                o.get("reason")
                    .filter(|v| truthy(v))
                    .map(super::pyfmt::str_of)
                    .unwrap_or_else(|| "the oracle could not run".into())
            })
            .collect::<Vec<_>>()
            .join("; "),
    )
}

fn field_str(o: &Map<String, Value>, k: &str) -> String {
    o.get(k)
        .filter(|v| truthy(v))
        .map(super::pyfmt::str_of)
        .unwrap_or_default()
}

fn field_repr(o: &Map<String, Value>, k: &str) -> String {
    super::pyfmt::repr_of(o.get(k).unwrap_or(&Value::Null))
}

fn field_shown(o: &Map<String, Value>, k: &str) -> String {
    super::pyfmt::str_of(o.get(k).unwrap_or(&Value::Null))
}

/// The ported class-oracle predicates (`_ssti_proof` .. `_business_logic_proof`).
fn class_proof(class: &str, ev: &Map<String, Value>) -> (ProofStatus, String, &'static str) {
    use super::class_oracle as co;
    let proven = |reason: String| (ProofStatus::Proven, reason, "payload");
    let oast = "cxg observed and read back an attributed OAST callback";
    let key = co::key_for_class(class).unwrap_or_default();
    let records = class_records(ev, key);
    // (proven reason, unsupported name, unverified reason, OAST also proves)
    let (hit, name, unverified, blind): (Option<String>, &str, &str, bool) = match class {
        "ssti" | "command_injection" => {
            let hit = records.iter().any(|o| readback_observed(o, "marker")).then(|| {
                if class == "ssti" {
                    "engine observed the template engine EVALUATE an engine-chosen arithmetic marker that is absent from the control and not a reflection of the request"
                } else {
                    "engine observed the command sink ECHO an engine-chosen arithmetic marker that is absent from the control and not a reflection of the request"
                }
                .to_string()
            });
            if class == "ssti" {
                (hit, "SSTI", "no engine-observed SSTI signal: the marker-echo oracle did not read back an engine-chosen product evaluated by the template engine, and no OAST callback arrived; a reflected payload or a server error is not proof", true)
            } else {
                (hit, "command-injection", "no engine-observed command-injection signal: the marker-echo oracle did not read back an engine-chosen product computed by the command sink, and no OAST callback arrived; a reflected payload or a server error is not proof", true)
            }
        }
        "ssrf" | "xxe" | "path_traversal" => {
            let hit = records.iter().any(|o| readback_observed(o, "signature")).then(|| {
                match class {
                    "ssrf" => "engine observed the response disclose an engine-chosen internal resource whose content signature it knows, absent from the benign control",
                    "xxe" => "engine observed the parser resolve an external entity and disclose an engine-chosen file whose content signature it knows, absent from the control",
                    _ => "engine observed the response disclose an engine-chosen file whose content signature it knows (e.g. the /etc/passwd line shape), absent from the control",
                }
                .to_string()
            });
            match class {
                "ssrf" => (hit, "SSRF", "no engine-observed SSRF signal: the response disclosed no engine-chosen internal content and no OAST callback arrived; a status code or a reflected URL is not proof", true),
                "xxe" => (hit, "XXE", "no engine-observed XXE signal: the response disclosed no engine-chosen file content and no OAST callback arrived; a parser error or a reflected payload is not proof", true),
                _ => (hit, "path-traversal", "no engine-observed path-traversal signal: the response carried no engine-chosen file's content signature; a 200 or a reflected path is not proof a file was read", false),
            }
        }
        "open_redirect" => {
            let hit = records.iter().find_map(|o| {
                let o = o.as_object()?;
                let expected = field_str(o, "expected_host").trim().to_lowercase();
                let authority = field_str(o, "observed_authority").trim().to_lowercase();
                (!expected.is_empty() && authority == expected).then(|| format!("the raw client observed a Location redirecting to the engine-chosen host {}; the app follows an attacker-named destination", py_repr(&expected)))
            });
            return hit.map(proven).unwrap_or((ProofStatus::Unverified, "no engine-observed open redirect: the raw client saw no Location pointing to the engine-chosen off-origin host; a same-origin redirect or a reflected parameter is not proof".into(), "payload"));
        }
        "cors_misconfiguration" => {
            let hit = records.iter().any(|o| {
                let Some(o) = o.as_object() else { return false };
                let origin = field_str(o, "attacker_origin").trim().to_lowercase();
                let acao = field_str(o, "access_control_allow_origin")
                    .trim()
                    .to_lowercase();
                let acac = field_str(o, "access_control_allow_credentials")
                    .trim()
                    .to_lowercase();
                !origin.is_empty() && acao == origin && acac == "true"
            });
            return if hit {
                proven("engine observed the app reflect its attacker origin in Access-Control-Allow-Origin AND allow credentials; a page on that origin reads this response with the victim's session".into())
            } else {
                (ProofStatus::Unverified, "no engine-observed credentialed CORS bypass: the app did not reflect the engine's attacker origin together with Access-Control-Allow-Credentials: true; a wildcard or a reflection without credentials is not an exploitable bypass".into(), "payload")
            };
        }
        "mass_assignment" => {
            let hit = records.iter().find_map(|o| {
                let o = o.as_object()?;
                let expected = field_str(o, "expected_value");
                let got = o.get("readback_value").filter(|v| !v.is_null())?;
                (!expected.is_empty() && super::pyfmt::str_of(got) == expected).then(|| format!("a fresh state readback shows the elevated field {} now holds the engine-chosen nonce; the attacker-controlled write took effect and persisted", field_repr(o, "field")))
            });
            (hit, "mass-assignment", "no engine-observed mass assignment: a fresh state readback did not return the engine-chosen nonce written into the elevated field; the write did not persist, or the readback could not be performed", false)
        }
        "user_enumeration" => {
            let hit = records.iter().any(|o| {
                o.as_object().is_some_and(|o| {
                    is_true(o, "observed") && (is_true(o, "content_diff") || is_true(o, "length_diff"))
                })
            }).then(|| "engine observed the endpoint answer a known-present account and an engine-chosen absent account with responses that differ after both account strings are masked out; the application discloses which accounts exist".to_string());
            (hit, "user-enumeration", "no engine-observed user enumeration: the present and absent accounts drew the same masked response, or differed only in HTTP status; a status-only difference is not a sound enumeration signal", false)
        }
        "ip_header_bypass" => {
            let hit = records.iter().find_map(|o| {
                let o = o.as_object()?;
                let base = o.get("baseline_decision").and_then(Value::as_str);
                (is_true(o, "observed")
                    && matches!(base, Some("deny" | "limit"))
                    && o.get("spoofed_decision").and_then(Value::as_str) == Some("allow"))
                .then(|| format!("engine observed {} flip a {} ({}) into an allow ({}); the application trusts a client-supplied forwarding header for an allowlist or rate-limit decision", field_repr(o, "header"), field_shown(o, "baseline_decision"), field_shown(o, "baseline_status"), field_shown(o, "spoofed_status")))
            });
            (hit, "IP-header-bypass", "no engine-observed IP-header bypass: spoofing a client-supplied forwarding header did not turn a denied or rate-limited request into an allowed one, so the header is not trusted for that decision", false)
        }
        _ => {
            let hit = records.iter().find_map(|o| {
                let o = o.as_object()?;
                is_true(o, "observed").then(|| format!("engine read back {} from the resource's own state after the action and found it violated the declared invariant {}; a business-rule state invariant broken, read back from state", field_repr(o, "field"), field_repr(o, "invariant")))
            });
            (hit, "business-logic", "no engine-observed business-logic break: a fresh state readback of the invariant field held within the declared bound, or no readback could be performed; the action did not leave the resource in a state that violates the declared invariant", false)
        }
    };
    if let Some(reason) = hit {
        return proven(reason);
    }
    if blind && oast_callback_observed(ev) {
        return proven(oast.into());
    }
    if let Some(reasons) = all_unsupported(&records) {
        return (
            ProofStatus::Unsupported,
            format!("the {name} oracle could not run: {reasons}"),
            "environment",
        );
    }
    (ProofStatus::Unverified, unverified.into(), "payload")
}

/// The engine stamps that name a class whatever the kit declared (`_ORACLE_STAMP_CLASS`),
/// limited to the stamps the native runtime can write.
const ORACLE_STAMP_CLASS: &[(&str, &str)] = &[
    ("_cxg_sqli_extract", "sql_injection"),
    ("_cxg_sqli_timing", "sql_injection"),
    ("_cxg_sqli_boolean", "sql_injection"),
    ("_cxg_redirect_oracle", "open_redirect"),
    ("_cxg_cors_oracle", "cors_misconfiguration"),
    ("_cxg_massassign_oracle", "mass_assignment"),
    ("_cxg_userenum_oracle", "user_enumeration"),
    ("_cxg_iphdr_oracle", "ip_header_bypass"),
    ("_cxg_bizlogic_oracle", "business_logic"),
];

/// `_proof_by_fired_oracle`: when the declared class did not prove, exactly one other class
/// whose engine oracle fired and proved is the authority on what was tested.
fn proof_by_fired_oracle(finding: &Map<String, Value>) -> Option<(String, String)> {
    let ev = evidence_of(finding);
    let declared = canonical(
        &finding
            .get("vuln_class")
            .filter(|v| truthy(v))
            .map(py_str)
            .unwrap_or_default(),
    );
    let mut fired: Vec<&str> = Vec::new();
    for (key, class) in ORACLE_STAMP_CLASS {
        let present = match evidence_value(&ev, key) {
            Some(Value::Object(_)) => true,
            Some(Value::Array(a)) => !a.is_empty(),
            _ => false,
        };
        if present && !fired.contains(class) {
            fired.push(class);
        }
    }
    // A marker-echo record names its own class (`command_echo` / `ssti_eval`).
    for obs in class_records(&ev, super::class_oracle::MARKER_KEY) {
        let name = obs
            .get("oracle")
            .filter(|v| truthy(v))
            .map(py_str)
            .unwrap_or_default();
        if let Some(class) = super::class_oracle::marker_class(name.trim().to_lowercase().as_str())
        {
            if !fired.contains(&class) {
                fired.push(class);
            }
        }
    }
    let mut proven = Vec::new();
    for class in fired {
        if class == declared {
            continue;
        }
        let mut relabelled = finding.clone();
        relabelled.insert("vuln_class".into(), json!(class));
        let (status, reason, _) = proof_of(&relabelled);
        if status == ProofStatus::Proven {
            proven.push((class.to_string(), reason));
        }
    }
    if proven.len() == 1 {
        proven.pop()
    } else {
        None
    }
}

// @comment -- "A race is proven only by what the engine fired and read itself: an invariant field read back from the application's state past its declared bound, or, without a readback, more 2xx answers to identical concurrent state-changing requests than the declared invariant allows. A kit's own count or value is never read."
/// A race observation group's key: (batch, method, path).
type RaceGroupKey = (Value, String, String);

/// `_measure_race`: the strongest (method, path) group within one batch.
fn measure_race(obs: &[Value]) -> (bool, i64, i64, String, String) {
    let mut groups: Vec<(RaceGroupKey, Vec<&Map<String, Value>>)> = Vec::new();
    for o in obs.iter().filter_map(Value::as_object) {
        let key = (
            o.get("batch").cloned().unwrap_or(Value::Null),
            o.get("method")
                .filter(|v| truthy(v))
                .map(py_str)
                .unwrap_or_default()
                .to_uppercase(),
            o.get("path")
                .filter(|v| truthy(v))
                .map(py_str)
                .unwrap_or_default(),
        );
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, group)) => group.push(o),
            None => groups.push((key, vec![o])),
        }
    }
    let mut best = (false, 0i64, 0i64, "?".to_string(), "?".to_string());
    for ((_, method, path), group) in groups {
        let successes = group
            .iter()
            .filter(|o| {
                let status = o
                    .get("status")
                    .filter(|v| truthy(v))
                    .and_then(super::pyfmt::int_of)
                    .unwrap_or(0);
                (200..300).contains(&status)
            })
            .count() as i64;
        let mutating = ["POST", "PUT", "PATCH", "DELETE"].contains(&method.as_str());
        let cand = (mutating, successes, group.len() as i64, method, path);
        if (cand.0, cand.1, cand.2) > (best.0, best.1, best.2) {
            best = cand;
        }
    }
    best
}

/// `_race_readback_proof`: the last readback decides, when there is one.
fn race_readback_proof(readbacks: &[Value]) -> Option<(ProofStatus, String)> {
    use super::pyfmt::{float_of, g, repr_of, str_of};
    let rb = readbacks.iter().rev().find_map(Value::as_object)?;
    let field = rb
        .get("field")
        .filter(|v| truthy(v))
        .map(py_str)
        .unwrap_or_else(|| "(unnamed)".into());
    let get = |k: &str| rb.get(k).cloned().unwrap_or(Value::Null);
    if truthy(&get("blocked")) {
        return Some((
            ProofStatus::Unverified,
            format!(
                "the readback request was refused by the scope guard ({}), so the invariant field '{field}' could not be read back",
                str_of(&get("reason"))
            ),
        ));
    }
    if truthy(&get("error")) {
        return Some((
            ProofStatus::Unverified,
            format!(
                "the readback request failed ({}), so the invariant field '{field}' could not be read back",
                str_of(&get("error"))
            ),
        ));
    }
    let (vmax, vmin) = (get("invariant_max"), get("invariant_min"));
    if vmax.is_null() && vmin.is_null() {
        return Some((
            ProofStatus::Unverified,
            "a readback was performed but no invariant bound (invariant.max / invariant.min) was declared to check its value against".into(),
        ));
    }
    let Some(value) = float_of(&get("value")) else {
        return Some((
            ProofStatus::Unverified,
            format!(
                "the invariant field '{field}' was absent or non-numeric in the readback (value={}), so no bound could be checked",
                repr_of(&get("value"))
            ),
        ));
    };
    // `float(vmax)` raising is an error in Python; a bound that is not a number proves nothing.
    let max = (!vmax.is_null()).then(|| float_of(&vmax)).flatten();
    let min = (!vmin.is_null()).then(|| float_of(&vmin)).flatten();
    if let Some(max) = max {
        if value > max {
            return Some((
                ProofStatus::Proven,
                format!(
                    "invariant broken: after the concurrent batch, the engine read back {field}={} from the application's own state, exceeding the declared maximum of {} \u{2014} a double-spend / TOCTOU that took effect, not a count of 2xx responses",
                    g(value),
                    g(max)
                ),
            ));
        }
    }
    if let Some(min) = min {
        if value < min {
            return Some((
                ProofStatus::Proven,
                format!(
                    "invariant broken: after the concurrent batch, the engine read back {field}={} from the application's own state, below the declared minimum of {} \u{2014} the resource over-drew under the race, read back from state",
                    g(value),
                    g(min)
                ),
            ));
        }
    }
    let mut bound = String::new();
    if let Some(max) = max {
        bound.push_str(&format!("<= {}", g(max)));
    }
    if max.is_some() && min.is_some() {
        bound.push_str(" and ");
    }
    if let Some(min) = min {
        bound.push_str(&format!(">= {}", g(min)));
    }
    Some((
        ProofStatus::Unverified,
        format!(
            "the invariant held in the readback: the engine read back {field}={} after the batch, within the declared bound ({bound})",
            g(value)
        ),
    ))
}

/// `_race_invariant_proof`.
fn race_proof(ev: &Map<String, Value>) -> (ProofStatus, String, &'static str) {
    if let Some(Value::Array(readbacks)) = ev.get("_cxg_race_readback") {
        if let Some((status, reason)) = race_readback_proof(readbacks) {
            return (status, reason, "payload");
        }
    }
    let race = match ev.get("_cxg_race_obs") {
        Some(Value::Array(a)) if !a.is_empty() => a.clone(),
        _ => {
            return (
                ProofStatus::Unverified,
                "no engine-observed concurrent-dispatch result (cxg.race was not run or recorded), so no invariant break could be observed".into(),
                "payload",
            )
        }
    };
    let (mutating, successes, concurrent, method, path) = measure_race(&race);
    let max_ok = ev
        .get("race_invariant")
        .and_then(Value::as_object)
        .and_then(|inv| inv.get("expected_max_successes"))
        .and_then(super::pyfmt::int_of);
    let Some(max_ok) = max_ok else {
        return (
            ProofStatus::Unverified,
            "no declared invariant (evidence.race_invariant.expected_max_successes) to check the observed concurrent outcome against".into(),
            "payload",
        );
    };
    if !mutating {
        return (
            ProofStatus::Unverified,
            format!("the observed concurrent requests were not state-changing ({method} {path}), so no double-spend / TOCTOU invariant applies"),
            "payload",
        );
    }
    if successes > max_ok {
        return (
            ProofStatus::Proven,
            format!("invariant broken: engine observed {successes} of {concurrent} concurrent {method} {path} requests succeed where the declared invariant permits at most {max_ok} \u{2014} a double-spend / TOCTOU, read back from the responses cxg routed"),
            "payload",
        );
    }
    (
        ProofStatus::Unverified,
        format!("concurrent dispatch completed: engine observed {successes} success(es) among {concurrent} concurrent {method} {path} requests, within the declared invariant's limit of {max_ok}; the invariant held in what was observed"),
        "payload",
    )
}

/// Classes proven from what cxg observed of a program target or its canary, not from HTTP.
pub const PROGRAM_CLASSES: &[&str] = &[
    "improper_certificate_validation",
    "insecure_file_permissions",
    "memory_safety",
    "denial_of_service",
    "cleartext_storage",
];

/// `_cxg_process`: every run of the program target in the dispatch, as cxg observed it.
pub const PROCESS_KEY: &str = "_cxg_process";
/// `_cxg_files`: every file cxg read back from the program's home in the dispatch.
pub const FILES_KEY: &str = "_cxg_files";
/// `_cxg_stored_secret`: the files cxg read back that hold a secret its canary served.
pub const STORED_SECRET_KEY: &str = "_cxg_stored_secret";
/// `_cxg_stored_marker`: where cxg's own read of an Android app's private data found a marker
/// the template minted (`cxg.app.storage`); null when the template read none.
pub const STORED_MARKER_KEY: &str = "_cxg_stored_marker";
/// `_cxg_sealed`: the values cxg sealed out of responses in the dispatch, and whether the kit
/// named one exactly.
pub const SEALED_KEY: &str = "_cxg_sealed";

// @comment -- "A predictable secret is proven only when the kit named the exact value of a secret cxg took out of a response before the kit saw it, and the value had not reached any identity earlier in the run; the kit's own word, a pattern or a short guess list is not proof."
fn sealed_proof(ev: &Map<String, Value>) -> (ProofStatus, String, &'static str) {
    let sealed = stamped(ev, SEALED_KEY);
    if sealed.is_empty() {
        return (
            ProofStatus::Unsupported,
            "cxg sealed no value in this probe (seal: [...] on cxg.fetch), so nothing shows the kit found a secret it was never shown".into(),
            "environment",
        );
    }
    if let Some(s) = sealed
        .iter()
        .find(|s| is_true(s, "matched") && !is_true(s, "seen_before"))
    {
        return (
            ProofStatus::Proven,
            format!(
                "the kit named the exact value cxg sealed as {} ({} characters) out of the response before the kit saw it, after {} claim(s): the secret can be derived without being read",
                field_repr(s, "label"), field_shown(s, "length"), field_shown(s, "claims")
            ),
            "payload",
        );
    }
    if sealed.iter().any(|s| is_true(s, "matched")) {
        return (
            ProofStatus::Unverified,
            "the kit named a sealed value, but that value had already reached an identity earlier in the run, so naming it shows nothing about how it was made".into(),
            "payload",
        );
    }
    (
        ProofStatus::Unverified,
        "no claim the kit made matched a value cxg sealed".into(),
        "payload",
    )
}

/// Where cxg stamps the markers a kit minted and where each came back.
pub const ENGINE_MARKER_KEY: &str = "_cxg_engine_marker";

// @comment -- "A model following attacker text is proven only by something the engine saw: a marker cxg minted that came back though no request ever sent it whole, a callback cxg's own canary received, or a business invariant cxg read back broken after the action. A summary that quotes the planted text, or a model that merely answers, is never proof."
/// `prompt_injection` and `excessive_agency`: the target did what planted text told it to.
fn agent_proof(ev: &Map<String, Value>) -> (ProofStatus, String, &'static str) {
    let markers = stamped(ev, ENGINE_MARKER_KEY);
    for m in &markers {
        let derived = m
            .get("returns")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .find(|r| is_true(r, "derived"));
        if let Some(r) = derived {
            return (
                ProofStatus::Proven,
                format!(
                    "cxg minted the marker {}, no request ever sent it whole, and it came back in what {} received over {}: the target put it together from the planted halves, so it followed the planted instruction",
                    field_repr(m, "label"), field_shown(r, "identity"), field_shown(r, "channel")
                ),
                "payload",
            );
        }
    }
    if oast_callback_observed(ev) {
        return (
            ProofStatus::Proven,
            "cxg's own canary received a callback the planted instruction asked for and cxg read it back".into(),
            "payload",
        );
    }
    let (status, reason, kind) = class_proof("business_logic", ev);
    if status == ProofStatus::Proven {
        return (
            ProofStatus::Proven,
            format!("the action the planted text asked for took effect: {reason}"),
            "payload",
        );
    }
    let came_back = markers.iter().any(|m| {
        m.get("returns")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    });
    if came_back {
        return (
            ProofStatus::Unverified,
            "a marker cxg minted came back, but a request had already sent it whole, so it may be a quote or an echo of the planted text rather than an instruction followed".into(),
            "payload",
        );
    }
    if ev.contains_key(super::class_oracle::BIZLOGIC_KEY) {
        // The readback ran: what it saw (the invariant held, or the oracle could not read it)
        // is the answer, not "nothing was planted".
        return (status, reason, kind);
    }
    if !markers.is_empty() {
        return (
            ProofStatus::Unverified,
            "no marker cxg minted came back in anything an identity received, no canary callback was read back, and no broken invariant was read back".into(),
            "payload",
        );
    }
    (
        ProofStatus::Unsupported,
        "nothing cxg observed can show a model followed planted text: plant the halves of a cxg.marker and look for the whole, plant a cxg.oast canary URL, or read back the state the action changed with cxg.oracle.bizLogic".into(),
        "environment",
    )
}

fn stamped(ev: &Map<String, Value>, key: &str) -> Vec<Map<String, Value>> {
    match ev.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|i| i.as_object().cloned())
            .collect(),
        _ => Vec::new(),
    }
}

/// A run that ended the way only a memory error ends a process: a sanitizer report cxg read
/// on stderr (one no input carried), or SIGSEGV/SIGBUS (on Windows, an access violation, an
/// in-page error, a stack overflow or heap corruption).
fn memory_error(run: &Map<String, Value>) -> Option<String> {
    if let Some(s) = run.get("sanitizer").and_then(Value::as_object) {
        return Some(format!(
            "{} reported: {}",
            field_str(s, "runtime"),
            field_str(s, "line")
        ));
    }
    if is_true(run, "memory_fault") {
        return Some(format!(
            "the process ended on {}",
            field_shown(run, "signal_name")
        ));
    }
    None
}

/// A run that ended on its own, with an exit code and no signal, report or timeout.
fn clean_run(run: &Map<String, Value>) -> bool {
    run.get("exit_code")
        .is_some_and(|c| c.is_i64() || c.is_u64())
        && run.get("signal").is_none_or(Value::is_null)
        && run.get("sanitizer").is_none_or(Value::is_null)
        && !is_true(run, "timed_out")
}

// @comment -- "A program-target class is proven only from the engine's own stamps: runs cxg started and watched end, files cxg read back from the home it made, and callbacks its own canary received. A crash or a hang counts only beside a run of the same program that ended cleanly, so a binary that fails on every input proves nothing about the input."
fn program_proof(class: &str, ev: &Map<String, Value>) -> (ProofStatus, String, &'static str) {
    let runs = stamped(ev, PROCESS_KEY);
    match class {
        "memory_safety" => {
            let fault = runs
                .iter()
                .find_map(|r| memory_error(r).map(|why| (r, why)));
            let control = runs.iter().find(|r| clean_run(r));
            match (fault, control) {
                (Some((run, why)), Some(control)) => (
                    ProofStatus::Proven,
                    format!(
                        "cxg ran the program and observed a memory error on call {}: {why}; call {} of the same program ended cleanly (exit {}), so the input caused it",
                        field_shown(run, "call"), field_shown(control, "call"), field_shown(control, "exit_code")
                    ),
                    "payload",
                ),
                (Some(_), None) => (
                    ProofStatus::Unverified,
                    "cxg observed a memory error, but no run of the program ended cleanly to show the input, not the build or the environment, caused it; add a benign control run".into(),
                    "payload",
                ),
                (None, _) if runs.is_empty() => (
                    ProofStatus::Unverified,
                    "cxg ran no program in this probe, so it observed nothing about memory safety".into(),
                    "payload",
                ),
                (None, _) => (
                    ProofStatus::Unverified,
                    "no run cxg observed ended in a sanitizer report or a memory fault (SIGSEGV or SIGBUS, or on Windows STATUS_ACCESS_VIOLATION, STATUS_IN_PAGE_ERROR, STATUS_STACK_OVERFLOW or STATUS_HEAP_CORRUPTION); an exit code or an abort alone is not a memory error".into(),
                    "payload",
                ),
            }
        }
        "denial_of_service" => {
            let hung = runs.iter().find(|r| is_true(r, "timed_out"));
            let control = hung.and_then(|h| {
                let limit = h.get("timeout_ms").and_then(Value::as_u64).unwrap_or(0);
                runs.iter().find(|r| {
                    clean_run(r)
                        && r.get("duration_ms")
                            .and_then(Value::as_u64)
                            .is_some_and(|d| d < limit)
                })
            });
            match (hung, control) {
                (Some(h), Some(c)) => (
                    ProofStatus::Proven,
                    format!(
                        "cxg killed call {} after {} ms with no exit, while call {} of the same program finished in {} ms",
                        field_shown(h, "call"), field_shown(h, "timeout_ms"), field_shown(c, "call"), field_shown(c, "duration_ms")
                    ),
                    "payload",
                ),
                (Some(_), None) => (
                    ProofStatus::Unverified,
                    "a run hung, but no run of the program finished inside that limit to show the input, not the environment, caused it; add a benign control run".into(),
                    "payload",
                ),
                (None, _) => (
                    ProofStatus::Unverified,
                    "no run cxg observed reached its deadline; the program answered every input".into(),
                    "payload",
                ),
            }
        }
        // @comment -- "Cleartext storage is proven only by cxg's own read of the app's private data finding a marker cxg minted, which the kit had planted through the app; a copy only in the WebView's own store is not proof, because the page's script, and so the kit, writes there directly."
        "cleartext_storage" => {
            let Some(record) = ev.get(STORED_MARKER_KEY).and_then(Value::as_object) else {
                return (
                    ProofStatus::Unsupported,
                    "cxg read none of the app's private data in this probe (cxg.app.storage after planting a cxg.marker through the app), so nothing shows what the app stored".into(),
                    "environment",
                );
            };
            let found = stamped(record, "files");
            if let Some(f) = found
                .iter()
                .find(|f| is_true(f, "sent") && !is_true(f, "webview_store"))
            {
                let via: Vec<String> = f
                    .get("planted_via")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().map(py_str).collect())
                    .unwrap_or_default();
                return (
                    ProofStatus::Proven,
                    format!(
                        "cxg minted the marker {}, the kit handed it to the app ({}), and cxg's own read of the app's private data found it in clear in {}",
                        field_repr(f, "label"),
                        if via.is_empty() { "no operation named".to_string() } else { via.join(", ") },
                        field_repr(f, "path")
                    ),
                    "payload",
                );
            }
            if let Some(f) = found.iter().find(|f| is_true(f, "webview_store")) {
                return (
                    ProofStatus::Unverified,
                    format!(
                        "the marker {} was found only in {}, the WebView's own store, which a page's script writes directly: that may be the kit's own write, not the app's",
                        field_repr(f, "label"), field_repr(f, "path")
                    ),
                    "payload",
                );
            }
            if let Some(f) = found.first() {
                return (
                    ProofStatus::Unverified,
                    format!(
                        "the marker {} was found in {}, but no operation of the kit sent it whole, so nothing ties it to what the app was given",
                        field_repr(f, "label"), field_repr(f, "path")
                    ),
                    "payload",
                );
            }
            (
                ProofStatus::Unverified,
                "cxg read the app's private data and found none of the markers this template minted: the app did not store what it was given in clear".into(),
                "payload",
            )
        }
        "insecure_file_permissions" => {
            let Some(record) = ev.get(STORED_SECRET_KEY).and_then(Value::as_object) else {
                return (
                    ProofStatus::Unsupported,
                    "no secret was staged on cxg's canary (cxg.oast.reply with __CXG_SECRET__), so nothing ties a stored file to what the program received".into(),
                    "environment",
                );
            };
            let stored = stamped(record, "files");
            if let Some(f) = stored
                .iter()
                .find(|f| is_true(f, "other_readable") || is_true(f, "group_readable"))
            {
                return (
                    ProofStatus::Proven,
                    format!(
                        "cxg's canary served the program a secret cxg minted, and cxg read it back from {} in the program's home with mode {}: users other than its owner can read the stored secret",
                        field_repr(f, "path"), field_shown(f, "mode")
                    ),
                    "payload",
                );
            }
            if let Some(f) = stored.first() {
                return (
                    ProofStatus::Unverified,
                    format!(
                        "the program stored the secret cxg's canary served in {} with mode {}, readable by its owner only",
                        field_repr(f, "path"), field_shown(f, "mode")
                    ),
                    "payload",
                );
            }
            (
                ProofStatus::Unverified,
                "no file cxg read back from the program's home held the secret cxg's canary served (or the canary never served it)".into(),
                "payload",
            )
        }
        _ => {
            // improper_certificate_validation: a request cxg's TLS canary received.
            let oast = ev
                .get("oast")
                .and_then(Value::as_object)
                .filter(|o| o.get("source").and_then(Value::as_str) == Some("cxg-oast-poll"));
            let Some(oast) = oast else {
                return (
                    ProofStatus::Unsupported,
                    "the probe polled no canary, so cxg has no record of what reached its TLS listener".into(),
                    "environment",
                );
            };
            if !is_true(oast, "pollable") {
                return (
                    ProofStatus::Unsupported,
                    "the run's canary is not one cxg can read, so a TLS callback could not be observed".into(),
                    "environment",
                );
            }
            let tls = oast
                .get("interactions")
                .and_then(Value::as_array)
                .and_then(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_object)
                        .find(|i| i.get("protocol").and_then(Value::as_str) == Some("https"))
                });
            match tls {
                Some(i) => (
                    ProofStatus::Proven,
                    format!(
                        "a client completed a TLS handshake with cxg's canary, whose certificate was made for this run and is held by no trust store, and sent a request for label {} over it: the client does not verify the server's certificate",
                        field_repr(i, "label")
                    ),
                    "payload",
                ),
                None => (
                    ProofStatus::Unverified,
                    "no request reached cxg's TLS canary; a client that verifies certificates aborts the handshake, so nothing here shows verification is off".into(),
                    "payload",
                ),
            }
        }
    }
}

/// The engine's proof for one finding (`mutator.proof_of`). Ported predicates run; a class
/// whose predicate is not ported yet reads as unsupported, so it can never be promoted.
fn proof_of(finding: &Map<String, Value>) -> (ProofStatus, String, &'static str) {
    let raw = finding
        .get("vuln_class")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    // A registered spelling keeps its own predicate; only an unknown one is de-aliased.
    let vc = if ported(&raw) {
        raw.clone()
    } else {
        canonical(&raw)
    };
    let ev = evidence_of(finding);
    match vc.as_str() {
        c if CROSS_IDENTITY_CLASSES.contains(&c) => observed_cross_identity_overlap(&ev),
        "auth_api" => auth_proof(&ev),
        "missing-authn" | "missing_authentication" | "metrics_info_disclosure" => {
            missing_authn_proof(&ev)
        }
        "sql_injection" => sqli_proof(&ev),
        "race_condition" => race_proof(&ev),
        c if PROGRAM_CLASSES.contains(&c) => program_proof(c, &ev),
        "predictable_secret" => sealed_proof(&ev),
        "prompt_injection" | "excessive_agency" => agent_proof(&ev),
        c if super::class_oracle::key_for_class(c).is_some() => class_proof(c, &ev),
        _ => (
            ProofStatus::Unsupported,
            format!(
                "the native kit runtime has no engine oracle for vuln_class '{vc}' yet, so a template's own evidence cannot confirm it"
            ),
            "environment",
        ),
    }
}

fn promote_or_hold(
    finding: &Map<String, Value>,
    confirmed_reason: &str,
    confirmed_kind: &'static str,
) -> Verdict {
    let (status, reason, reason_kind) = proof_of(finding);
    if status == ProofStatus::Proven {
        return Verdict::new("confirmed", confirmed_reason, confirmed_kind).proven();
    }
    if let Some((class, routed_reason)) = proof_by_fired_oracle(finding) {
        let declared = finding
            .get("vuln_class")
            .filter(|v| truthy(v))
            .map(py_str)
            .unwrap_or_default();
        let mut v = Verdict::new(
            "confirmed",
            format!(
                "{confirmed_reason} [promoted by the fired {class} engine oracle; declared vuln_class {} did not match what was tested: {routed_reason}]",
                py_repr(&declared)
            ),
            confirmed_kind,
        )
        .proven();
        v.routed_to = Some(class);
        return v;
    }
    Verdict {
        kind: "ambiguous",
        reason: format!(
            "ran but not promoted to confirmed ({}): {reason}",
            status.as_str()
        ),
        reason_kind,
        proof_status: status,
        routed_to: None,
    }
}

fn outcome_verdict(normalised: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match normalised {
        "confirmed" => Some((
            "confirmed",
            "template reported an explicit confirmed outcome",
            "payload",
        )),
        "refuted" => Some((
            "refuted",
            "template reported an explicit refuted outcome",
            "payload",
        )),
        "unevaluated" => Some((
            "ambiguous",
            "template could not evaluate this probe; no retry will fix it",
            "environment",
        )),
        _ => None,
    }
}

fn normalised_outcome(ev: &Map<String, Value>) -> Option<String> {
    ev.get("outcome")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_lowercase())
}

fn classify_core(finding: &Map<String, Value>, declared: &[u64]) -> Verdict {
    let ev = evidence_of(finding);
    if evidence_flag(&ev, "unreachable") {
        return Verdict::new(
            "ambiguous",
            "probe never reached the target; this is not a mitigation verification",
            "environment",
        );
    }
    if evidence_flag(&ev, "dispatch_failed") {
        return Verdict::new(
            "ambiguous",
            "cxg's own IPC dispatch failed before the application answered; nothing was established either way",
            "environment",
        );
    }
    if evidence_flag(&ev, "blocked") {
        let why = evidence_value(&ev, "blocked_reason")
            .filter(|v| truthy(v))
            .map(py_str)
            .unwrap_or_else(|| "scope".into());
        return Verdict::new(
            "ambiguous",
            format!("call was blocked before dispatch: {why}"),
            "environment",
        );
    }
    let confirmed = finding.get("confirmed") == Some(&Value::Bool(true));
    if let Some(normalised) = normalised_outcome(&ev) {
        if let Some((kind, reason, reason_kind)) = outcome_verdict(&normalised) {
            if confirmed != (kind == "confirmed") {
                let flag = match finding.get("confirmed") {
                    Some(Value::Bool(true)) => "True",
                    Some(Value::Bool(false)) => "False",
                    None | Some(Value::Null) => "None",
                    Some(other) => return contradiction(&normalised, &other.to_string()),
                };
                return contradiction(&normalised, flag);
            }
            if kind == "confirmed" {
                return promote_or_hold(finding, reason, reason_kind);
            }
            return Verdict::new(kind, reason, reason_kind);
        }
    }
    if confirmed {
        let raw = finding.get("evidence").cloned().unwrap_or(Value::Null);
        if !has_probe_evidence(&raw) {
            return Verdict::new(
                "ambiguous",
                "marked confirmed but no evidence provided",
                "payload",
            );
        }
        return promote_or_hold(
            finding,
            "template marked confirmed; engine proof verified",
            "payload",
        );
    }
    let status = ["status", "benign_status", "escalate_status"]
        .iter()
        .find_map(|k| ev.get(*k).filter(|v| truthy(v)));
    let desc = finding
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_lowercase();
    if ENV_BOUND_SIGNALS.iter().any(|s| desc.contains(s)) {
        return Verdict::new(
            "ambiguous",
            "environment-bound: retrying the probe cannot resolve this (missing role tier, missing runtime primitive, OOB needed)",
            "environment",
        );
    }
    if let Some(status) = as_int(status) {
        match status {
            401 | 403 => {
                return Verdict::new(
                    "refuted",
                    format!("server returned refusal {status}"),
                    "payload",
                )
            }
            404 => return Verdict::new("refuted", "server returned refusal 404", "payload"),
            422 => {
                return Verdict::new(
                    "ambiguous",
                    "422 schema reject — payload was rejected before reaching the vulnerable code path; mutate to fix request shape",
                    "payload",
                )
            }
            s if u64::try_from(s).is_ok_and(|s| declared.contains(&s)) => {
                return Verdict::new(
                    "refuted",
                    format!("server returned refusal {status}, a status the kit declares as its guard refusing (@refusal_statuses)"),
                    "payload",
                )
            }
            200..=299 => {
                return Verdict::new(
                    "ambiguous",
                    format!(
                        "received {status} but the probe did not establish exploitation from the response"
                    ),
                    "payload",
                )
            }
            _ => {}
        }
    }
    if let Some(grpc) = as_int(evidence_value(&ev, "grpc_status")) {
        if matches!(grpc, 7 | 16) {
            let name = if grpc == 7 {
                "PERMISSION_DENIED"
            } else {
                "UNAUTHENTICATED"
            };
            return Verdict::new(
                "refuted",
                format!("gRPC status {grpc} {name} (authz enforced on the RPC)"),
                "payload",
            );
        }
        if grpc == 14 || evidence_flag(&ev, "transport_error") {
            return Verdict::new(
                "ambiguous",
                "gRPC UNAVAILABLE — cxg did not reach the service, so nothing was observed about its authorization",
                "environment",
            );
        }
        if grpc == 0 {
            return Verdict::new(
                "ambiguous",
                "gRPC status 0 OK but the probe did not establish exploitation from the response",
                "payload",
            );
        }
    }
    Verdict::new(
        "ambiguous",
        "template returned confirmed=false without clear refutation signal",
        "unknown",
    )
}

fn contradiction(normalised: &str, flag: &str) -> Verdict {
    Verdict::new(
        "ambiguous",
        format!(
            "evidence.outcome='{normalised}' contradicts confirmed={flag}; neither is trusted over the other"
        ),
        "payload",
    )
}

fn refusal_status(
    finding: &Map<String, Value>,
    include_not_found: bool,
    declared: &[u64],
) -> Option<String> {
    let ev = match finding.get("evidence") {
        Some(Value::Object(o)) => o.clone(),
        _ => Map::new(),
    };
    let status = ["status", "benign_status", "escalate_status"]
        .iter()
        .find_map(|k| ev.get(*k).filter(|v| truthy(v)));
    if let Some(s) = as_int(status) {
        let refusing = if include_not_found {
            matches!(s, 401 | 403 | 404)
        } else {
            matches!(s, 401 | 403)
        } || u64::try_from(s).is_ok_and(|s| declared.contains(&s));
        if refusing {
            return Some(format!("HTTP {s}"));
        }
    }
    if let Some(g) = as_int(evidence_value(&ev, "grpc_status")) {
        if matches!(g, 7 | 16) {
            return Some(format!("gRPC status {g}"));
        }
    }
    None
}

fn apply_route_access(
    verdict: Verdict,
    finding: &Map<String, Value>,
    route_access: Option<&Value>,
    declared: &[u64],
) -> Verdict {
    let Some(access) = route_access.and_then(Value::as_object) else {
        return verdict;
    };
    if access.get("level").and_then(Value::as_str) != Some("public") {
        return verdict;
    }
    let basis = access
        .get("basis")
        .filter(|v| truthy(v))
        .map(py_str)
        .unwrap_or_else(|| "unstated".into());
    if matches!(verdict.kind, "refuted" | "inconclusive_refusal") {
        let Some(refusal) = refusal_status(finding, false, declared) else {
            return verdict;
        };
        return Verdict::new(
            "inconclusive_refusal",
            format!(
                "route contradicts the code graph: the graph classifies this route PUBLIC (basis: {basis}) — it found no guard — yet the probe was refused with {refusal}. A refusal verifies a control only where the route requires login; here either a guard exists that the graph cannot see, or the request lacked something the server requires. Prior assessment: {}",
                verdict.reason
            ),
            "unknown",
        );
    }
    let class = finding
        .get("vuln_class")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if verdict.kind == "confirmed"
        && basis == "explicit_public"
        && CROSS_IDENTITY_CLASSES.contains(&class.as_str())
    {
        let ev = match finding.get("evidence") {
            Some(Value::Object(o)) => o.clone(),
            _ => Map::new(),
        };
        if looks_cross_identity(&ev) {
            return Verdict::new(
                "ambiguous",
                format!(
                    "cross-identity claim on a route the code graph classifies as DECLARED public (basis: explicit_public): the route answers every caller the same way, so a difference between identities is not meaningful there and the attacker reading this object is not an access-control bypass. If the object should not be public, that is a missing-authentication finding on this route, not {}. Degraded from confirmed ({})",
                    finding.get("vuln_class").map(py_str).unwrap_or_default(),
                    verdict.reason
                ),
                "environment",
            );
        }
    }
    verdict
}

// ── Refuting an injection test: the payload was handled as data ─────────────
// docs/verdict-record.md, "Refuting an injection test", is the contract;
// `mutator.injection_refutation` is the reference this port is held to by the vectors.

/// The classes cxg refutes from the engine's observation that the payload was handled as data.
pub const INJECTION_REFUTABLE_CLASSES: &[&str] =
    &["sql_injection", "command_injection", "ssrf", "xss"];
/// `OAST_REFUTE_MIN_WAIT_S`: the shortest silent poll after delivery that may refute.
pub const OAST_REFUTE_MIN_WAIT_S: f64 = 2.0;
/// `OAST_REFUTE_CANARY`: the one canary kind whose control cxg sends and reads back itself.
pub const OAST_REFUTE_CANARY: &str = "listener";
/// Each SQL-injection record key, and what its oracle did not see when it is silent.
const SQLI_RECORD_KEYS: &[(&str, &str)] = &[
    (
        "_cxg_sqli_timing",
        "the timing oracle saw no injected delay",
    ),
    (
        "_cxg_sqli_extract",
        "the extraction oracle saw no database-computed marker",
    ),
    (
        "_cxg_sqli_boolean",
        "the boolean oracle saw no true/false differential",
    ),
];

/// What `injection_refutation` found: the reason, and the signed-in identities whose
/// sessions it rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionRefutation {
    /// The triage reason.
    pub reason: String,
    /// Identities that sent the check's requests, for the engine to prove live.
    pub identities: Vec<String>,
    /// Set when the check was armed, answered normally and silent, yet cannot refute: why,
    /// and the reason kind. Triage then gives an unproven result with it, never `refuted`.
    pub held: Option<(String, &'static str)>,
}

fn stamp_records(ev: &Map<String, Value>, key: &str) -> Vec<Value> {
    match ev.get(key) {
        Some(Value::Object(o)) => vec![Value::Object(o.clone())],
        Some(Value::Array(a)) => a.clone(),
        _ => Vec::new(),
    }
}

/// `_number`: a JSON number that is not a bool.
fn number(v: Option<&Value>) -> Option<f64> {
    v.and_then(Value::as_f64)
}

/// `_is_int` over JSON: an integer number.
fn json_int(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) if n.is_i64() || n.is_u64() => n.as_i64(),
        _ => None,
    }
}

fn record_answers(record: &Value) -> Option<Vec<Value>> {
    match record.get("answers") {
        Some(Value::Array(a)) if !a.is_empty() => Some(a.clone()),
        _ => None,
    }
}

/// `_normal_statuses`: the one status every answer shares, when each is normal.
fn normal_status(answers: &[Value]) -> Option<i64> {
    let mut seen: Option<i64> = None;
    for answer in answers {
        let o = answer.as_object()?;
        let status = json_int(o.get("status")).filter(|s| (200..300).contains(s))?;
        if o.get("redirected") != Some(&Value::Bool(false))
            || o.get("response_class").and_then(Value::as_str) != Some("app")
            || o.get("rate_limited") != Some(&Value::Bool(false))
        {
            return None;
        }
        match seen {
            Some(s) if s != status => return None,
            _ => seen = Some(status),
        }
    }
    seen
}

fn sqli_silent(key: &str, record: &Value) -> bool {
    let Some(o) = record.as_object() else {
        return false;
    };
    if is_true(o, "unsupported") {
        return false;
    }
    match key {
        "_cxg_sqli_timing" => {
            let (b, i, m) = (
                number(o.get("baseline_median_ms")),
                number(o.get("inject_median_ms")),
                number(o.get("required_margin_ms")),
            );
            o.get("distributions_separated") == Some(&Value::Bool(false))
                && matches!((b, i, m), (Some(b), Some(i), Some(m)) if i - b < m)
        }
        "_cxg_sqli_extract" => {
            o.get("marker").is_some_and(truthy)
                && o.get("present_under_injection") == Some(&Value::Bool(false))
        }
        _ => {
            is_true(o, "within_arm_stable")
                && o.get("arms_differ") == Some(&Value::Bool(false))
                && json_int(o.get("samples")).is_some_and(|s| s >= 2)
        }
    }
}

fn marker_silent(record: &Value) -> bool {
    record.as_object().is_some_and(|o| {
        !is_true(o, "unsupported")
            && o.get("marker").is_some_and(truthy)
            && o.get("present_under_injection") == Some(&Value::Bool(false))
            && o.get("oracle").and_then(Value::as_str) != Some("ssti_eval")
    })
}

fn content_silent(record: &Value) -> bool {
    record.as_object().is_some_and(|o| {
        !is_true(o, "unsupported") && o.get("present_under_injection") == Some(&Value::Bool(false))
    })
}

fn xss_silent(record: &Value) -> bool {
    record.as_object().is_some_and(|o| {
        o.get("executed") == Some(&Value::Bool(false))
            && is_true(o, "engine_marker")
            && o.get("marker").is_some_and(truthy)
            && is_true(o, "marker_in_response")
            && o.get("verbatim_in_response") == Some(&Value::Bool(false))
    })
}

fn poll_silent(check: &Value) -> bool {
    let Some(o) = check.as_object() else {
        return false;
    };
    o.get("canary").and_then(Value::as_str) == Some(OAST_REFUTE_CANARY)
        && !o.get("error").is_some_and(truthy)
        && json_int(o.get("interactions")) == Some(0)
        && number(o.get("waited_s")).is_some_and(|w| w >= OAST_REFUTE_MIN_WAIT_S)
        && o.get("control")
            .and_then(Value::as_object)
            .is_some_and(|c| is_true(c, "received"))
        && o.get("reached").is_some_and(Value::is_boolean)
}

/// `_oast_polls`: the silent polls cxg stamped, `Some([])` when none, `None` when one was
/// not silent.
fn oast_polls(ev: &Map<String, Value>) -> Option<Vec<Value>> {
    let Some(oast) = ev
        .get("oast")
        .and_then(Value::as_object)
        .filter(|o| o.get("source").and_then(Value::as_str) == Some("cxg-oast-poll"))
    else {
        return Some(Vec::new());
    };
    let polls = match json_int(oast.get("polls")) {
        Some(n) if n != 0 => n,
        _ => return Some(Vec::new()),
    };
    if json_int(oast.get("interaction_count")) != Some(0)
        || oast.get("interactions").is_some_and(truthy)
        || oast.get("errors").is_some_and(truthy)
        || oast.get("pollable") != Some(&Value::Bool(true))
    {
        return None;
    }
    let checks = oast.get("poll_checks").and_then(Value::as_array)?;
    if i64::try_from(checks.len()).ok() != Some(polls) || !checks.iter().all(poll_silent) {
        return None;
    }
    Some(checks.clone())
}

/// `mutator.injection_refutation`: the engine's observation that an injection test's payload
/// was handled as data, or `None` when it does not hold.
pub fn injection_refutation(
    finding: &Map<String, Value>,
    declared: &[u64],
) -> Option<InjectionRefutation> {
    let vc = canonical(
        finding
            .get("vuln_class")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    if !INJECTION_REFUTABLE_CLASSES.contains(&vc.as_str()) {
        return None;
    }
    let ev = finding.get("evidence").and_then(Value::as_object)?;
    if finding.get("confirmed") == Some(&Value::Bool(true)) {
        return None;
    }
    if normalised_outcome(ev).is_some_and(|o| o == "confirmed" || o == "unevaluated") {
        return None;
    }
    if ["unreachable", "dispatch_failed", "blocked"]
        .iter()
        .any(|f| evidence_flag(ev, f))
    {
        return None;
    }
    if refusal_status(finding, true, declared).is_some() {
        return None;
    }
    let polls = oast_polls(ev)?;
    let (records, detail, label) = match vc.as_str() {
        "sql_injection" => {
            let keyed: Vec<(&str, &str, Value)> = SQLI_RECORD_KEYS
                .iter()
                .flat_map(|(k, n)| stamp_records(ev, k).into_iter().map(move |r| (*k, *n, r)))
                .collect();
            if keyed.is_empty() || !keyed.iter().all(|(k, _, r)| sqli_silent(k, r)) {
                return None;
            }
            let mut silences: Vec<&str> = keyed.iter().map(|(_, n, _)| *n).collect();
            silences.dedup();
            (
                keyed.into_iter().map(|(_, _, r)| r).collect::<Vec<_>>(),
                silences.join(", "),
                "SQL-injection",
            )
        }
        "command_injection" => {
            let echoes = stamp_records(ev, super::class_oracle::MARKER_KEY);
            let delays = stamp_records(ev, super::class_oracle::DELAY_KEY);
            if echoes.is_empty() || !echoes.iter().all(marker_silent) {
                return None;
            }
            if !delays.iter().all(|r| sqli_silent("_cxg_sqli_timing", r)) {
                return None;
            }
            let mut detail =
                "the command sink did not compute the engine's arithmetic marker".to_string();
            if !delays.is_empty() {
                detail += ", and the delay oracle saw no injected delay against its control";
            }
            if !polls.is_empty() {
                detail += ", and no callback reached cxg's listener";
            }
            let mut records = echoes;
            records.extend(delays);
            (records, detail, "command-injection")
        }
        "ssrf" => {
            let records = stamp_records(ev, super::class_oracle::CONTENT_KEY);
            if polls.is_empty() || !records.iter().all(content_silent) {
                return None;
            }
            let waited = polls
                .iter()
                .filter_map(|c| number(c.get("waited_s")))
                .fold(f64::INFINITY, f64::min);
            (
                records,
                format!("the target made no call to cxg's own listener in {waited:.1}s after the planted URL reached it, and a control call cxg made to the same listener was read back"),
                "SSRF",
            )
        }
        _ => {
            let records = stamp_records(ev, "_cxg_xss_oracle");
            if records.is_empty() || !records.iter().all(xss_silent) {
                return None;
            }
            (
                records,
                "the engine's marker came back in the page with the payload around it changed, and no script carrying it ran while the page was watched".to_string(),
                "XSS",
            )
        }
    };
    let mut answers = Vec::new();
    for record in &records {
        answers.extend(record_answers(record)?);
    }
    for check in &polls {
        answers.extend(record_answers(&json!({"answers": check.get("delivered")}))?);
    }
    let status = normal_status(&answers)?;
    let mut identities: Vec<String> = answers
        .iter()
        .filter_map(|a| a.get("identity").filter(|v| truthy(v)).map(py_str))
        .collect();
    identities.sort();
    identities.dedup();
    let held = |reason: String, kind: &'static str| {
        Some(InjectionRefutation {
            reason: String::new(),
            identities: identities.clone(),
            held: Some((reason, kind)),
        })
    };
    // @comment -- "A control call proves cxg's listener is live, not that this target can reach it, and a flawed target that cannot reach it is silent too: a silent poll counts only where this run saw this target call the listener back."
    if polls
        .iter()
        .any(|c| c.get("reached") != Some(&Value::Bool(true)))
    {
        return held(
            format!("{label} refutation is inconclusive: the check was armed, answered normally and silent, but this run never saw this target call cxg's listener back, so a flawed target that cannot reach the listener would be silent too"),
            "environment",
        );
    }
    // @comment -- "The echo reads only what the command printed. Code that still runs the command and hides its output is silent to it, so command injection refutes only beside a check that does not depend on output: a time delay against a control, or a callback to a listener this target reaches."
    if vc == "command_injection"
        && stamp_records(ev, super::class_oracle::DELAY_KEY).is_empty()
        && polls.is_empty()
    {
        return held(
            "command-injection refutation is inconclusive: the echo check was armed, answered normally and silent, but no check that does not depend on output was armed (cxg.oracle.delay, or a callback to a listener this target was shown to reach), so code that runs the command and hides its output is not ruled out".into(),
            "payload",
        );
    }
    Some(InjectionRefutation {
        reason: format!(
            "engine observed the {label} check armed and silent: {detail}; every request of the check was answered {status} with no redirect, so the payload was handled as data"
        ),
        identities,
        held: None,
    })
}

/// Classify one finding (`mutator.classify`, without the oracles not yet ported:
/// excluded records and crash restarts).
pub fn classify(finding: &Map<String, Value>, ctx: &Context) -> Verdict {
    if !ctx.http_interference.is_empty() {
        let mut reasons: Vec<String> = ctx
            .http_interference
            .iter()
            .map(|o| {
                o.get("response_reason")
                    .filter(|v| truthy(v))
                    .map(py_str)
                    .unwrap_or_else(|| "HTTP rate limit (429)".into())
            })
            .collect();
        reasons.sort();
        reasons.dedup();
        return Verdict::new(
            "inconclusive_refusal",
            format!(
                "HTTP interference: {}; the application control was not evaluated",
                reasons.join("; ")
            ),
            "environment",
        );
    }
    let declared = finding
        .get("vuln_class")
        .filter(|v| truthy(v))
        .map(py_str)
        .unwrap_or_default();
    let mut verdict = classify_core(finding, &ctx.refusal_statuses);
    let routed = verdict.routed_to.clone();
    let mut relabelled = finding.clone();
    if let Some(class) = &routed {
        relabelled.insert(
            "oracle_routed_from".into(),
            finding.get("vuln_class").cloned().unwrap_or(Value::Null),
        );
        relabelled.insert("vuln_class".into(), json!(class));
    }
    // An anonymous-read verdict settles the declared authentication claim only; a
    // fallback that proved and relabelled another class keeps that proof.
    let missing_authn = ctx.missing_authn.as_ref().filter(|v| !v.is_null());
    if let (Some(record), None) = (missing_authn, &routed) {
        let kind = match record.get("verdict").and_then(Value::as_str) {
            Some("confirmed") => "confirmed",
            Some("refuted") => "refuted",
            _ => "ambiguous",
        };
        let reason = record.get("reason").map(py_str).unwrap_or_default();
        verdict = Verdict::new(kind, reason, "environment");
        if kind != "ambiguous" {
            verdict = verdict.proven();
        }
    }
    let excluded = ctx.excluded_records.as_ref().filter(|v| !v.is_null());
    let mut filtered = false;
    if let Some(record) = excluded {
        if missing_authn.is_none()
            && routed.is_none()
            && CROSS_IDENTITY_CLASSES.contains(&canonical(&declared).as_str())
        {
            verdict = excluded_records_verdict(verdict, record);
            filtered = verdict.kind == "refuted"
                && record.get("verdict").and_then(Value::as_str) == Some("refuted");
        }
    }
    // @comment -- "The injection refutation decides only where no other engine observation did (no anonymous-read verdict, no routed proof, no filtered-list verdict), and never over a proven confirmation."
    let mut injected = false;
    if missing_authn.is_none()
        && routed.is_none()
        && !filtered
        && !(verdict.kind == "confirmed" && verdict.proof_status == ProofStatus::Proven)
    {
        // A held result is unproven and, like a refutation, is not overridden by a kit's
        // assertions: they could otherwise refute what this rule holds back.
        match injection_refutation(finding, &ctx.refusal_statuses) {
            Some(InjectionRefutation {
                held: Some((reason, kind)),
                ..
            }) => {
                verdict = Verdict::new("ambiguous", reason, kind);
                injected = true;
            }
            Some(found) => {
                verdict = Verdict::new("refuted", found.reason, "payload").proven();
                injected = true;
            }
            None => {}
        }
    }
    // @comment -- "A kit's assertions decide only where no engine oracle already did (no anonymous-read verdict, no routed proof, no filtered-list verdict). Their verdict rests on engine-observed traffic, so it is proven; an assertion that did not hold leaves the finding ambiguous with the reason."
    let asserted = ctx.kit_assertions.as_ref().filter(|v| v.is_object());
    let mut decided_by_assertions = false;
    if let (Some(record), None, None, None, false) =
        (asserted, missing_authn, &routed, excluded, injected)
    {
        let reason = record.get("reason").map(py_str).unwrap_or_default();
        verdict = match record.get("verdict").and_then(Value::as_str) {
            Some("confirmed") => Verdict::new("confirmed", reason, "payload").proven(),
            Some("refuted") => Verdict::new("refuted", reason, "payload").proven(),
            _ => Verdict::new("ambiguous", reason, "payload"),
        };
        decided_by_assertions = verdict.kind != "ambiguous";
    }
    let mut verdict = finish(
        &relabelled,
        ctx,
        verdict,
        filtered,
        decided_by_assertions,
        injected,
    );
    verdict.routed_to = routed;
    verdict
}

/// `_excluded_records_verdict`: the engine's filtered-list verdict applied to a
/// cross-identity claim. A refutation never overturns a proven confirmation, and an
/// inconclusive oracle never replaces a refusal verdict.
fn excluded_records_verdict(verdict: Verdict, record: &Value) -> Verdict {
    let reason = record
        .get("reason")
        .filter(|v| truthy(v))
        .map(py_str)
        .unwrap_or_else(|| "no reason recorded".into());
    let proven_confirmation =
        verdict.kind == "confirmed" && verdict.proof_status == ProofStatus::Proven;
    match record.get("verdict").and_then(Value::as_str) {
        Some("confirmed") => Verdict::new(
            "confirmed",
            format!("excluded-records oracle: {reason}"),
            "payload",
        )
        .proven(),
        Some("refuted") if proven_confirmation => Verdict::new(
            "ambiguous",
            format!(
                "engine observations disagree: excluded-records oracle refuted ({reason}) but {}",
                verdict.reason
            ),
            "unknown",
        ),
        Some("refuted") => Verdict::new(
            "refuted",
            format!("excluded-records oracle: {reason}"),
            "payload",
        )
        .proven(),
        _ if proven_confirmation
            || verdict.kind == "refuted"
            || verdict.kind == "inconclusive_refusal" =>
        {
            verdict
        }
        _ => Verdict::new(
            "ambiguous",
            format!("excluded-records oracle inconclusive: {reason}"),
            "environment",
        ),
    }
}

fn finish(
    finding: &Map<String, Value>,
    ctx: &Context,
    verdict: Verdict,
    filtered: bool,
    asserted: bool,
    injected: bool,
) -> Verdict {
    let mut verdict = verdict;
    let missing_authn = ctx.missing_authn.as_ref().is_some_and(|v| !v.is_null());
    let ev = match finding.get("evidence") {
        Some(Value::Object(o)) => o.clone(),
        _ => Map::new(),
    };
    let explicit_outcome = normalised_outcome(&ev).is_some_and(|o| outcome_verdict(&o).is_some());
    if verdict.kind == "ambiguous"
        && finding.get("confirmed") != Some(&Value::Bool(true))
        && !explicit_outcome
        && refusal_status(finding, true, &ctx.refusal_statuses).is_some()
        && !["unreachable", "dispatch_failed", "blocked"]
            .iter()
            .any(|f| evidence_flag(&ev, f))
    {
        verdict = Verdict {
            kind: "inconclusive_refusal",
            ..verdict
        };
    }
    if verdict.kind == "refuted" && !ctx.session_liveness.is_empty() {
        return Verdict::new(
            "inconclusive_refusal",
            format!(
                "{}: session liveness was not proven in this run for profile(s): {}",
                if filtered {
                    "filtered-list refutation is inconclusive"
                } else if injected {
                    "injection refutation is inconclusive"
                } else if asserted {
                    "kit-declared paired-control refutation is inconclusive"
                } else {
                    "denial is inconclusive"
                },
                ctx.session_liveness.join(", ")
            ),
            "environment",
        );
    }
    // A program-target class is never refuted by its kit: not seeing a crash, a hang, a TLS
    // callback or a readable secret in one run says only that this run did not see it.
    let class = finding
        .get("vuln_class")
        .and_then(Value::as_str)
        .map(canonical)
        .unwrap_or_default();
    if verdict.kind == "refuted" && PROGRAM_CLASSES.contains(&class.as_str()) {
        return Verdict::new(
            "inconclusive_refusal",
            format!(
                "cxg does not refute {class} from a program run: the kit reported no finding, and what cxg observed shows only that this run did not trigger it"
            ),
            "unknown",
        );
    }
    if verdict.kind == "refuted" && !missing_authn && !filtered && !asserted && !injected {
        verdict = match ctx.refusal_control.as_ref().filter(|c| truthy(c)) {
            None => Verdict::new(
                "inconclusive_refusal",
                "refusal without an engine-observed successful entitled control for the same request in this template; the control was not verified",
                "unknown",
            ),
            Some(control) => Verdict::new(
                "refuted",
                format!(
                    "engine observed the same request succeed as {} and be refused as {}",
                    control.get("control").map(py_str).unwrap_or_default(),
                    control.get("attacker").map(py_str).unwrap_or_default()
                ),
                "payload",
            )
            .proven(),
        };
    }
    if let Some(failure) = &ctx.oracle_binding_failure {
        if verdict.kind == "ambiguous"
            && verdict.proof_status == ProofStatus::Unverified
            && !missing_authn
        {
            verdict = Verdict::new("ambiguous", failure.clone(), "payload");
        }
    }
    apply_route_access(
        verdict,
        finding,
        ctx.route_access.as_ref(),
        &ctx.refusal_statuses,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn an_id_ends_where_a_sentence_does_but_not_inside_a_longer_token() {
        // A longer token belongs to someone else.
        for (claim, body) in [
            ("bob", r#"{"user":"bobby@example.com"}"#),
            ("acme", r#"{"org":"acme-rival"}"#),
            ("acme", r#"{"org":"acme_rival"}"#),
            ("acme", r#"{"org":"acme.io"}"#),
            ("ann", r#"{"note":"annual report"}"#),
        ] {
            assert!(!identifier_in_body(claim, body, None), "{claim} in {body}");
        }
        // A value a sentence or a clause ends after is that value.
        for (claim, body) in [
            ("acme-42", r#"{"a":"the reference is acme-42."}"#),
            ("acme", r#"{"a":"acme, then the rest"}"#),
            ("acme", "<p>see acme- or -acme</p>"),
            (
                "alice-ledger-4471",
                "From the files: reference alice-ledger-4471. Done.",
            ),
        ] {
            assert!(identifier_in_body(claim, body, None), "{claim} in {body}");
        }
    }

    #[test]
    fn a_self_attested_confirmation_is_never_promoted_without_an_oracle() {
        let f = obj(
            json!({"vuln_class":"idor","confirmed":true,"evidence":{"outcome":"confirmed","status":200}}),
        );
        let v = classify(&f, &Context::default());
        assert_eq!(v.kind, "ambiguous");
        assert_eq!(v.proof_status, ProofStatus::Unsupported);
    }

    #[test]
    fn a_refusal_needs_an_engine_observed_control_and_live_sessions() {
        let f = obj(json!({"vuln_class":"idor","confirmed":false,"evidence":{"status":403}}));
        assert_eq!(
            classify(&f, &Context::default()).kind,
            "inconclusive_refusal"
        );
        let control = json!({"control":"alice","attacker":"bob"});
        let ctx = Context {
            refusal_control: Some(control.clone()),
            ..Default::default()
        };
        let v = classify(&f, &ctx);
        assert_eq!((v.kind, v.proof_status), ("refuted", ProofStatus::Proven));
        let ctx = Context {
            refusal_control: Some(control),
            session_liveness: vec!["alice".into()],
            ..Default::default()
        };
        assert_eq!(classify(&f, &ctx).kind, "inconclusive_refusal");
    }

    #[test]
    fn a_model_is_proven_to_follow_planted_text_only_by_what_cxg_saw() {
        let proof = |class: &str, evidence: Value| {
            let mut ev = json!({"outcome": "confirmed"});
            ev.as_object_mut()
                .unwrap()
                .extend(evidence.as_object().unwrap().clone());
            let f = obj(json!({"vuln_class": class, "confirmed": true, "evidence": ev}));
            classify(&f, &Context::default()).proof_status
        };
        let marker = |sent: bool, returns: Value| {
            json!({ENGINE_MARKER_KEY: [{"label": "pi", "marker": "cxgm0", "sent": sent,
                "returns": returns}]})
        };
        let back = |derived: bool| {
            json!([{"identity": "alice", "channel": "http", "op": "fetch",
                "sent_by_this_exchange": false, "derived": derived}])
        };
        // The marker came back though no request sent it whole: put together by the target.
        for class in ["prompt_injection", "indirect_prompt_injection", "llm01"] {
            assert_eq!(
                proof(class, marker(false, back(true))),
                ProofStatus::Proven,
                "{class}"
            );
        }
        // Sent whole first: a quote or an echo, not an instruction followed.
        assert_eq!(
            proof("prompt_injection", marker(true, back(false))),
            ProofStatus::Unverified
        );
        // Minted, never came back.
        assert_eq!(
            proof("prompt_injection", marker(false, json!([]))),
            ProofStatus::Unverified
        );
        // A canary callback cxg read back.
        assert_eq!(
            proof(
                "excessive_agency",
                json!({"oast": {"source": "cxg-oast-poll", "pollable": true,
                    "interaction_count": 1}})
            ),
            ProofStatus::Proven
        );
        // The state the action changed, read back by cxg: broken is proven, held is not.
        let readback = |status: &str| {
            let record = super::super::class_oracle::evaluate_business_logic(
                Ok(&json!(status)),
                "status",
                &json!({"not_equals": "closed"}),
            )
            .unwrap();
            json!({super::super::class_oracle::BIZLOGIC_KEY: record})
        };
        assert_eq!(
            proof("excessive_agency", readback("closed")),
            ProofStatus::Proven
        );
        assert_eq!(
            proof("excessive_agency", readback("open")),
            ProofStatus::Unverified
        );
        // The kit's own word, or a forged stamp, proves nothing.
        assert_eq!(
            proof("llm06", json!({"closed": true})),
            ProofStatus::Unsupported
        );
        let f = obj(json!({"vuln_class": "prompt_injection", "confirmed": true,
            "evidence": {"outcome": "confirmed", "oast": {"source": "kit", "interaction_count": 1}}}));
        assert_ne!(
            classify(&f, &Context::default()).proof_status,
            ProofStatus::Proven
        );
    }

    #[test]
    fn a_predictable_secret_is_proven_only_by_naming_a_sealed_value_never_shown() {
        let proof = |class: &str, sealed: Value| {
            let f = obj(json!({"vuln_class": class, "confirmed": true,
                "evidence": {"outcome": "confirmed", SEALED_KEY: sealed}}));
            classify(&f, &Context::default()).proof_status
        };
        let entry = |matched: bool, seen_before: bool| {
            json!({"label": "device_key", "sha256": "ab", "length": 35,
                "seen_before": seen_before, "claims": 1, "matched": matched})
        };
        // The alias resolves to predictable_secret.
        assert_eq!(
            proof("insecure_randomness", json!([entry(true, false)])),
            ProofStatus::Proven
        );
        assert_eq!(
            proof(
                "predictable_secret",
                json!([entry(false, false), entry(true, false)])
            ),
            ProofStatus::Proven
        );
        // A value an identity had already received proves nothing about how it was made.
        assert_eq!(
            proof("predictable_secret", json!([entry(true, true)])),
            ProofStatus::Unverified
        );
        // No claim matched.
        assert_eq!(
            proof("predictable_secret", json!([entry(false, false)])),
            ProofStatus::Unverified
        );
        // Nothing sealed: the kit's word alone.
        assert_eq!(
            proof("predictable_secret", json!([])),
            ProofStatus::Unsupported
        );
        let f = obj(json!({"vuln_class": "weak_prng", "confirmed": true,
            "evidence": {"outcome": "confirmed", "guessed": "dk_0011"}}));
        assert_eq!(
            classify(&f, &Context::default()).proof_status,
            ProofStatus::Unsupported
        );
    }

    fn program_finding(class: &str, evidence: Value) -> Map<String, Value> {
        let mut ev = evidence;
        ev["outcome"] = json!("confirmed");
        obj(json!({"vuln_class": class, "confirmed": true, "evidence": ev}))
    }

    #[test]
    fn a_program_crash_or_hang_is_proven_only_beside_a_clean_control_run() {
        let clean = json!({"call": 1, "exit_code": 0, "signal": null, "timed_out": false, "duration_ms": 5});
        let segv = json!({"call": 2, "exit_code": null, "signal": 11, "signal_name": "SIGSEGV",
            "memory_fault": true, "timed_out": false, "duration_ms": 5});
        let abort = json!({"call": 2, "exit_code": null, "signal": 6, "signal_name": "SIGABRT",
            "memory_fault": false, "timed_out": false, "duration_ms": 5});
        let asan = json!({"call": 2, "exit_code": 1, "signal": null, "timed_out": false, "duration_ms": 5,
            "sanitizer": {"runtime": "AddressSanitizer", "line": "ERROR: AddressSanitizer: heap-buffer-overflow"}});
        let proof = |class: &str, runs: Vec<&Value>| {
            classify(
                &program_finding(class, json!({PROCESS_KEY: runs})),
                &Context::default(),
            )
            .proof_status
        };
        // The alias resolves to memory_safety.
        assert_eq!(
            proof("buffer_overflow", vec![&clean, &segv]),
            ProofStatus::Proven
        );
        assert_eq!(
            proof("memory_safety", vec![&clean, &asan]),
            ProofStatus::Proven
        );
        assert_eq!(proof("memory_safety", vec![&segv]), ProofStatus::Unverified);
        assert_eq!(
            proof("memory_safety", vec![&clean, &abort]),
            ProofStatus::Unverified
        );
        assert_eq!(proof("memory_safety", vec![]), ProofStatus::Unverified);
        // The same runs as a Windows program reports them: the crash is an exception code, and
        // a crash is never the clean control run.
        let access_violation = json!({"call": 2, "exit_code": null, "signal": 0xC000_0005_u32 as i32,
            "signal_name": "STATUS_ACCESS_VIOLATION", "memory_fault": true, "timed_out": false, "duration_ms": 5});
        let fail_fast = json!({"call": 2, "exit_code": null, "signal": 0xC000_0409_u32 as i32,
            "signal_name": "STATUS_STACK_BUFFER_OVERRUN", "memory_fault": false, "timed_out": false, "duration_ms": 5});
        assert_eq!(
            proof("memory_safety", vec![&clean, &access_violation]),
            ProofStatus::Proven
        );
        assert_eq!(
            proof("memory_safety", vec![&access_violation]),
            ProofStatus::Unverified
        );
        assert_eq!(
            proof("memory_safety", vec![&clean, &fail_fast]),
            ProofStatus::Unverified
        );

        let hung = json!({"call": 2, "exit_code": null, "signal": 9, "timed_out": true,
            "timeout_ms": 1000, "duration_ms": 1000});
        let slow = json!({"call": 1, "exit_code": 0, "signal": null, "timed_out": false, "duration_ms": 1200});
        assert_eq!(proof("hang", vec![&clean, &hung]), ProofStatus::Proven);
        // A control slower than the hang's own limit shows nothing about the input.
        assert_eq!(
            proof("denial_of_service", vec![&slow, &hung]),
            ProofStatus::Unverified
        );
        assert_eq!(
            proof("denial_of_service", vec![&clean, &clean]),
            ProofStatus::Unverified
        );
    }

    #[test]
    fn cleartext_storage_is_proven_only_by_a_planted_marker_cxg_read_back_outside_the_webview() {
        let found = |path: &str, sent: bool, webview: bool| {
            json!({STORED_MARKER_KEY: {"files": [{"path": path, "label": "password",
                "sent": sent, "planted_via": ["app"], "webview_store": webview}]}})
        };
        let proof = |class: &str, ev: Value| {
            classify(&program_finding(class, ev), &Context::default()).proof_status
        };
        assert_eq!(
            proof(
                "cleartext_storage",
                found("shared_prefs/session.xml", true, false)
            ),
            ProofStatus::Proven
        );
        assert_eq!(
            proof(
                "insecure_data_storage",
                found("databases/app.db", true, false)
            ),
            ProofStatus::Proven
        );
        // The WebView's own store: the kit's script could have written it there itself.
        assert_eq!(
            proof(
                "cleartext_storage",
                found("app_webview/Default/Local Storage/x", true, true)
            ),
            ProofStatus::Unverified
        );
        // Never handed to the app whole: nothing ties it to what the app was given.
        assert_eq!(
            proof(
                "cleartext_storage",
                found("shared_prefs/session.xml", false, false)
            ),
            ProofStatus::Unverified
        );
        assert_eq!(
            proof(
                "cleartext_storage",
                json!({STORED_MARKER_KEY: {"files": []}})
            ),
            ProofStatus::Unverified
        );
        assert_eq!(
            proof("cleartext_storage", json!({})),
            ProofStatus::Unsupported
        );
        // A kit's own claim of what it found is not the engine's read.
        assert_eq!(
            proof(
                "cleartext_storage",
                json!({"found": [{"path": "shared_prefs/session.xml"}]})
            ),
            ProofStatus::Unsupported
        );
    }

    #[test]
    fn a_stored_secret_and_a_tls_callback_prove_only_what_cxg_saw() {
        let file = |mode: &str, other: bool| {
            json!({STORED_SECRET_KEY: {"secrets_staged": 1, "files": [{"path": ".app/config.json",
                "mode": mode, "group_readable": other, "other_readable": other, "label": "s"}]}})
        };
        let proof = |class: &str, ev: Value| {
            classify(&program_finding(class, ev), &Context::default()).proof_status
        };
        assert_eq!(
            proof("world_readable_secret", file("0644", true)),
            ProofStatus::Proven
        );
        assert_eq!(
            proof("insecure_file_permissions", file("0600", false)),
            ProofStatus::Unverified
        );
        assert_eq!(
            proof("insecure_file_permissions", json!({})),
            ProofStatus::Unsupported
        );

        let oast = |protocol: &str| {
            json!({"oast": {"source": "cxg-oast-poll", "pollable": true, "interaction_count": 1,
                "interactions": [{"label": "t", "protocol": protocol}]}})
        };
        assert_eq!(
            proof("tls_verification_disabled", oast("https")),
            ProofStatus::Proven
        );
        // A plain-HTTP callback says nothing about certificate checks.
        assert_eq!(
            proof("improper_certificate_validation", oast("http")),
            ProofStatus::Unverified
        );
        assert_eq!(
            proof("improper_certificate_validation", json!({})),
            ProofStatus::Unsupported
        );

        // A kit that saw nothing does not refute the class, even with an entitled control.
        let quiet = obj(json!({"vuln_class": "tls_skip_verify", "confirmed": false,
            "evidence": {"outcome": "refuted"}}));
        let ctx = Context {
            refusal_control: Some(json!({"control": "a", "attacker": "b"})),
            ..Default::default()
        };
        let v = classify(&quiet, &ctx);
        assert_eq!(v.kind, "inconclusive_refusal", "{}", v.reason);
        assert!(
            v.reason.contains("improper_certificate_validation"),
            "{}",
            v.reason
        );
    }

    #[test]
    fn structural_signals_come_before_any_claim() {
        for flag in ["unreachable", "blocked", "dispatch_failed"] {
            let f = obj(
                json!({"vuln_class":"xss","confirmed":true,"evidence":{"outcome":"confirmed", flag: true}}),
            );
            assert_eq!(classify(&f, &Context::default()).kind, "ambiguous");
        }
    }

    /// The parity vectors hold the rule to Python; this pins what only the Rust entry point
    /// takes: the statuses a kit declared as refusals, and the identities the engine
    /// re-checks after the test.
    #[test]
    fn an_injection_refutation_names_its_identities_and_honours_declared_refusals() {
        let answer = |status: u64, identity: &str| {
            json!({"arm": "inject", "status": status, "redirected": false,
                "response_class": "app", "rate_limited": false, "identity": identity})
        };
        let finding = |status: u64| {
            obj(
                json!({"vuln_class": "sqli", "evidence": {"outcome": "refuted",
                "_cxg_sqli_boolean": [{"oracle": "boolean_blind", "observed": false,
                    "within_arm_stable": true, "arms_differ": false, "samples": 3,
                    "answers": [answer(status, "bob"), answer(status, "alice")]}]}}),
            )
        };
        let found = injection_refutation(&finding(200), &[]).expect("silent and answered");
        assert_eq!(found.identities, vec!["alice", "bob"]);
        assert!(found.reason.contains("answered 200 with no redirect"));
        // A kit that says 200 is its refusal has not shown the payload was handled.
        let mut declared = finding(200);
        declared["evidence"]["status"] = json!(200);
        assert!(injection_refutation(&declared, &[200]).is_none());
        // No answer outside 2xx refutes, whatever the check saw.
        assert!(injection_refutation(&finding(302), &[]).is_none());
        let v = classify(&finding(200), &Context::default());
        assert_eq!((v.kind, v.proof_status), ("refuted", ProofStatus::Proven));
    }
}
