//! A kit's exposure identity, checked against the threat model the run was given
//! (`pentest/js_generator.py`'s `drop_unverifiable_exposure_identity`, over the hypotheses
//! `pentest/guardlink.py`'s `parse_sarif` reads from `<codebase>/whitebox/findings.sarif`).
//!
//! A kit stamped with an exposure (`@exposure_file`, `@exposure_line`, `@exposure_asset`,
//! `@exposure_threat`) or a `@threat_id` that no SARIF exposure in this run corroborates has
//! that identity withdrawn before it runs: its findings carry none of it, and the report
//! names the withdrawal under `identity_withdrawn`. A run with no SARIF, or a SARIF with no
//! exposure, withdraws nothing. `tests/identity_parity.rs` holds this to the Python answers.
//!
//! @comment -- "Bravos binds a replay to one GuardLink claim and hands cxg the SARIF snapshot it bound against, so cxg can refuse a kit whose stamp no longer names a live exposure. Without the check a moved or renamed annotation would let evidence be recorded against whatever now sits at the stamped location."

use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;

/// The exposure headers compared field by field.
pub const EXPOSURE_HEADER_KEYS: [&str; 4] = [
    "exposure_file",
    "exposure_line",
    "exposure_asset",
    "exposure_threat",
];

/// Every identity header a withdrawal removes.
const WITHDRAWN_KEYS: [&str; 6] = [
    "exposure_file",
    "exposure_line",
    "exposure_asset",
    "exposure_threat",
    "threat_id",
    "exposure_claim_key",
];

const WITHDRAWAL_CAUSE: &str = "uncorroborated_stamp";
const WITHDRAWAL_REASON: &str = "no hypothesis in this scan corroborates the stamped exposure: the annotation it was generated against has moved, been renamed or been deleted";
const ID_WITHDRAWAL_REASON: &str = "no hypothesis in this scan carries the stamped @threat_id: the exposure it was generated against has been renamed or deleted";

const NON_EXPOSURE_RULES: [&str; 3] = [
    "guardlink/dangling-ref",
    "guardlink/parse-error",
    "guardlink/boundary-claim",
];

/// One exposure the SARIF declares, as far as the identity check reads it.
#[derive(Debug, Clone)]
pub struct Exposure {
    file: String,
    line: Option<i64>,
    asset: Value,
    threat: Value,
    threat_id: Option<String>,
    claim_key: Option<String>,
    finding_id: Option<String>,
}

fn truthy(v: Option<&Value>) -> Option<&Value> {
    v.filter(|v| match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    })
}

fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Null => "None".into(),
        other => other.to_string(),
    }
}

/// `_as_line`: `int(str(value).strip())`, or none.
fn as_line(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => py_int(s),
        _ => None,
    }
}

/// Python's `int()` over a string: surrounding whitespace, a sign, digits with single
/// underscores between them.
fn py_int(s: &str) -> Option<i64> {
    let t = s.trim();
    let (neg, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || !digits.chars().all(|c| c.is_ascii_digit() || c == '_')
    {
        return None;
    }
    let n: i64 = digits.replace('_', "").parse().ok()?;
    Some(if neg { -n } else { n })
}

fn norm_path(v: &str) -> String {
    v.replace('\\', "/").trim().to_string()
}

/// `parse_sarif`'s exposure hypotheses from `<codebase>/whitebox/findings.sarif`: none when
/// the file is absent, an error when it is present and cannot be read.
pub fn load(codebase: &Path) -> Result<Vec<Exposure>, String> {
    let path = codebase.join("whitebox").join("findings.sarif");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    let data: Value = serde_json::from_str(&text)
        .map_err(|e| format!("{} is not valid JSON: {e}", path.display()))?;
    if !data.is_object() {
        return Err(format!("{} is not a SARIF document", path.display()));
    }
    Ok(exposures(&data))
}

/// The exposure hypotheses of a parsed SARIF document.
pub fn exposures(data: &Value) -> Vec<Exposure> {
    let mut out = Vec::new();
    let empty = serde_json::Map::new();
    for run in data["runs"].as_array().into_iter().flatten() {
        for r in run["results"].as_array().into_iter().flatten() {
            let rule = r["ruleId"].as_str().unwrap_or_default();
            if NON_EXPOSURE_RULES.contains(&rule) {
                continue;
            }
            if rule.starts_with("guardlink/")
                && !(rule.starts_with("guardlink/unmitigated")
                    || rule == "guardlink/confirmed-exploitable"
                    || rule == "guardlink/mitigated-exposure")
            {
                continue;
            }
            let props = r["properties"].as_object().unwrap_or(&empty);
            let pf = r["partialFingerprints"].as_object().unwrap_or(&empty);
            let pick = |a: &str, b: &str| {
                truthy(props.get(a))
                    .or_else(|| truthy(props.get(b)))
                    .cloned()
                    .unwrap_or_else(|| json!(""))
            };
            let threat_id = truthy(props.get("threatId"))
                .or_else(|| truthy(pf.get("guardlink/threatId")))
                .map(py_str);
            let loc = &r["locations"][0]["physicalLocation"];
            out.push(Exposure {
                file: truthy(Some(&loc["artifactLocation"]["uri"]))
                    .map(py_str)
                    .unwrap_or_default(),
                line: as_line(&loc["region"]["startLine"]),
                asset: pick("guardlink_asset", "asset"),
                threat: pick("guardlink_threat", "threat"),
                threat_id,
                claim_key: truthy(props.get("claimKey")).map(py_str),
                finding_id: pf
                    .get("bravosFinding/v1")
                    .and_then(Value::as_str)
                    .filter(|id| !id.trim().is_empty())
                    .map(str::to_string),
            });
        }
    }
    out
}

/// `_corroborates`: the exposure agrees with every value the stamp carries.
fn corroborates(stamp: &HashMap<&str, String>, h: &Exposure) -> bool {
    if let Some(file) = stamp.get("exposure_file") {
        if norm_path(file) != norm_path(&h.file) {
            return false;
        }
    }
    if let Some(line) = stamp.get("exposure_line") {
        match py_int(line) {
            Some(n) if Some(n) == h.line => {}
            _ => return false,
        }
    }
    if let Some(asset) = stamp.get("exposure_asset") {
        if h.asset != json!(asset) {
            return false;
        }
    }
    if let Some(threat) = stamp.get("exposure_threat") {
        if h.threat != json!(threat) {
            return false;
        }
    }
    true
}

/// Withdraw every identity the model does not corroborate from `meta` (a kit's headers),
/// returning the `identity_withdrawn` record, or none when the identity stands.
pub fn withdraw(
    meta: &mut HashMap<String, String>,
    template_id: &str,
    template_file: &str,
    model: &[Exposure],
) -> Option<Value> {
    if model.is_empty() {
        return None;
    }
    let id_adjudicable = model.iter().any(|h| h.threat_id.is_some());
    let mut stamp: HashMap<&str, String> = HashMap::new();
    for key in EXPOSURE_HEADER_KEYS {
        if let Some(value) = meta.get(key).map(|v| v.trim()) {
            if !value.is_empty() {
                stamp.insert(key, value.to_string());
            }
        }
    }
    let stamped_id = meta
        .get("threat_id")
        .map(|v| v.trim().to_string())
        .unwrap_or_default();
    let (refused, reason): (Vec<&str>, &str) = if !stamp.is_empty() {
        if model.iter().any(|h| corroborates(&stamp, h)) {
            return None;
        }
        (
            WITHDRAWN_KEYS
                .into_iter()
                .filter(|k| meta.contains_key(*k))
                .collect(),
            WITHDRAWAL_REASON,
        )
    } else if !stamped_id.is_empty() && id_adjudicable {
        if model
            .iter()
            .any(|h| h.threat_id.as_deref() == Some(stamped_id.as_str()))
        {
            return None;
        }
        (vec!["threat_id"], ID_WITHDRAWAL_REASON)
    } else {
        return None;
    };
    let record = json!({
        "template_id": template_id,
        "template_file": template_file,
        "hypothesis_id": null,
        "cause": WITHDRAWAL_CAUSE,
        "withheld_keys": refused,
        "stamp": {
            "file": stamp.get("exposure_file"),
            "line": stamp.get("exposure_line").and_then(|l| py_int(l)),
            "asset": stamp.get("exposure_asset"),
            "threat": stamp.get("exposure_threat"),
            "threat_id": meta.get("threat_id").filter(|v| !v.is_empty()),
        },
        "reason": reason,
    });
    for key in refused {
        meta.remove(key);
    }
    Some(record)
}

/// The finding id of the SARIF result a kit is bound to: by its claim key, else by a stamp
/// naming a file and line. `None` unless every result it is bound to carries the same id,
/// so a kit bound to two findings names neither. `meta` is the kit's headers after
/// [`withdraw`] and [`adopt_bound_claim`].
pub fn bound_finding_id(meta: &HashMap<String, String>, model: &[Exposure]) -> Option<String> {
    let stamp: HashMap<&str, String> = EXPOSURE_HEADER_KEYS
        .into_iter()
        .filter_map(|k| {
            let v = meta.get(k)?.trim();
            (!v.is_empty()).then(|| (k, v.to_string()))
        })
        .collect();
    let one = |bound: Vec<&Exposure>| {
        let id = bound.first()?.finding_id.clone()?;
        bound
            .iter()
            .all(|h| h.finding_id.as_ref() == Some(&id))
            .then_some(id)
    };
    if let Some(claim) = meta.get("exposure_claim_key").map(|v| v.trim()) {
        let claimed: Vec<&Exposure> = model
            .iter()
            .filter(|h| !claim.is_empty() && h.claim_key.as_deref() == Some(claim))
            .collect();
        if !claimed.is_empty() {
            return one(claimed);
        }
    }
    if stamp.contains_key("exposure_file") && stamp.contains_key("exposure_line") {
        return one(model.iter().filter(|h| corroborates(&stamp, h)).collect());
    }
    None
}

/// The cause recorded when a Bravos-bound claim key names no exposure in this run's model.
const BOUND_CLAIM_CAUSE: &str = "uncorroborated_bound_claim";
const BOUND_CLAIM_REASON: &str = "the @bravos_claim_key names no exposure in this scan's threat model, so its findings carry no claim key";

/// Adopt a Bravos-bound claim key (`@bravos_claim_key`, written by `bravos hook replay bind`)
/// as the kit's `exposure_claim_key` when the kit carries no cxg stamp of its own and exactly
/// one SARIF exposure in this run carries that `claimKey`. A key the model does not
/// corroborate is not adopted, and the returned record says so.
///
/// @comment -- "A kit Bravos bound carries @bravos_claim_key, not cxg's @exposure_claim_key, so a direct scan of it wrote claim_key null and guardlink hypothesis confirm --from-scan could not join the finding to its claim. The bound key is adopted only when this run's SARIF corroborates it, so a stale or invented key never reaches the ledger."
pub fn adopt_bound_claim(
    meta: &mut HashMap<String, String>,
    template_id: &str,
    template_file: &str,
    model: &[Exposure],
) -> Option<Value> {
    let present = |k: &str| meta.get(k).is_some_and(|v| !v.trim().is_empty());
    // A run with no SARIF adopts nothing and withdraws nothing, as `withdraw` does.
    if model.is_empty() || present("exposure_claim_key") || !present("bravos_claim_key") {
        return None;
    }
    let bound = meta["bravos_claim_key"].trim().to_string();
    let hits = model
        .iter()
        .filter(|h| h.claim_key.as_deref() == Some(bound.as_str()))
        .count();
    if hits == 1 {
        meta.insert("exposure_claim_key".into(), bound);
        return None;
    }
    Some(json!({
        "template_id": template_id,
        "template_file": template_file,
        "hypothesis_id": null,
        "cause": BOUND_CLAIM_CAUSE,
        "withheld_keys": ["bravos_claim_key"],
        "stamp": {"claim_key": bound},
        "reason": BOUND_CLAIM_REASON,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_int_accepts_what_int_accepts() {
        assert_eq!(py_int(" 42 "), Some(42));
        assert_eq!(py_int("+7"), Some(7));
        assert_eq!(py_int("-3"), Some(-3));
        assert_eq!(py_int("1_000"), Some(1000));
        assert_eq!(py_int("1__0"), None);
        assert_eq!(py_int("4.0"), None);
        assert_eq!(py_int(""), None);
    }

    fn model_with(key: &str) -> Vec<Exposure> {
        exposures(&json!({"runs": [{"results": [{
            "ruleId": "guardlink/unmitigated",
            "properties": {"claimKey": key, "asset": "a", "threat": "#t"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "x.sql"}, "region": {"startLine": 3}}}]
        }]}]}))
    }

    fn meta(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn a_corroborated_bound_claim_becomes_the_exposure_claim_key() {
        let key = format!("{}:0", "a".repeat(64));
        let mut m = meta(&[("bravos_claim_key", key.as_str())]);
        assert!(adopt_bound_claim(&mut m, "k", "k.js", &model_with(&key)).is_none());
        assert_eq!(m.get("exposure_claim_key"), Some(&key));
    }

    #[test]
    fn an_uncorroborated_bound_claim_is_not_adopted() {
        let key = format!("{}:0", "a".repeat(64));
        let other = format!("{}:0", "b".repeat(64));
        let mut m = meta(&[("bravos_claim_key", key.as_str())]);
        let rec = adopt_bound_claim(&mut m, "k", "k.js", &model_with(&other)).unwrap();
        assert_eq!(rec["cause"], BOUND_CLAIM_CAUSE);
        assert!(!m.contains_key("exposure_claim_key"));
        // No SARIF at all adopts nothing and records nothing.
        let mut m = meta(&[("bravos_claim_key", key.as_str())]);
        assert!(adopt_bound_claim(&mut m, "k", "k.js", &[]).is_none());
        assert!(!m.contains_key("exposure_claim_key"));
    }

    #[test]
    fn a_cxg_stamp_is_never_overridden_by_a_bound_claim() {
        let key = format!("{}:0", "a".repeat(64));
        let stamped = format!("{}:1", "c".repeat(64));
        let mut m = meta(&[
            ("bravos_claim_key", key.as_str()),
            ("exposure_claim_key", stamped.as_str()),
        ]);
        assert!(adopt_bound_claim(&mut m, "k", "k.js", &model_with(&key)).is_none());
        assert_eq!(m.get("exposure_claim_key"), Some(&stamped));
    }

    #[test]
    fn a_finding_id_is_named_only_when_the_bound_results_agree() {
        let result = |line: u64, id: Option<&str>| {
            let mut r = json!({
                "ruleId": "sqli", "properties": {"asset": "a", "threat": "#t"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "x.py"},
                    "region": {"startLine": line}}}]
            });
            if let Some(id) = id {
                r["partialFingerprints"] = json!({"bravosFinding/v1": id});
            }
            r
        };
        let model = |results: Vec<Value>| exposures(&json!({"runs": [{"results": results}]}));
        let stamp = meta(&[("exposure_file", "x.py"), ("exposure_line", "3")]);
        let one = model(vec![result(3, Some("bfid1:a")), result(9, Some("bfid1:b"))]);
        assert_eq!(bound_finding_id(&stamp, &one), Some("bfid1:a".into()));
        for unsure in [Some("bfid1:b"), None] {
            let two = model(vec![result(3, Some("bfid1:a")), result(3, unsure)]);
            assert_eq!(bound_finding_id(&stamp, &two), None, "{unsure:?}");
        }
        assert_eq!(bound_finding_id(&meta(&[]), &one), None);
    }
}
