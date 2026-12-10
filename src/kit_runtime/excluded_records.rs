//! A port of `pentest/excluded_records_oracle.py`: does a filtered list still carry records
//! the caller must not see? Three engine-issued, read-only GETs (the subject as the attacker,
//! the attacker's own scoped list, and a reference list read as a different identity) settle
//! a fix that answers 200 with fewer rows, where no refusal exists to observe.
//!
// @comment -- "Only record keys, counts and statuses are recorded; response bodies never are, so the stamp cannot carry another identity's data into the report."

use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashSet};

use super::pyfmt::str_of;
use super::triage::py_repr;

/// `excluded_records_oracle.EVIDENCE_KEY`.
pub const EVIDENCE_KEY: &str = "_cxg_excluded_records";
/// `excluded_records_oracle.ORACLE`.
pub const ORACLE: &str = "excluded_records";
const LIST_CAP: usize = 50;

/// Python `str.strip()`.
fn strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

/// Python `str(x or "")` of a JSON value.
fn text(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) if n.as_f64() == Some(0.0) => String::new(),
        Some(Value::Array(a)) if a.is_empty() => String::new(),
        Some(Value::Object(o)) if o.is_empty() => String::new(),
        Some(other) => str_of(other),
    }
}

/// `(x or {})` for a JSON value: its map when it is a non-empty one.
fn obj(v: Option<&Value>) -> Map<String, Value> {
    match v {
        Some(Value::Object(o)) => o.clone(),
        _ => Map::new(),
    }
}

/// `_field`: a dotted path into one record, as text, or `None`.
pub fn field(record: &Value, dotted: &str) -> Option<String> {
    let mut value = record;
    for part in dotted.split('.') {
        if part.is_empty() {
            return None;
        }
        match value {
            Value::Object(o) if o.contains_key(part) => value = &o[part],
            _ => return None,
        }
    }
    if matches!(
        value,
        Value::Null | Value::Object(_) | Value::Array(_) | Value::Bool(_)
    ) {
        return None;
    }
    let t = strip(&str_of(value)).to_string();
    (!t.is_empty()).then_some(t)
}

/// `parse_records`: `Ok(rows)` or `Err(why the body is not a record list)`.
pub fn parse_records(
    body: &str,
    content_type: &str,
    records: &Map<String, Value>,
    key: &str,
) -> Result<Vec<Value>, String> {
    let mut fmt = strip(&text(records.get("format"))).to_lowercase();
    let media = strip(content_type.split(';').next().unwrap_or("")).to_lowercase();
    if fmt.is_empty() {
        fmt = if media == "text/csv" || media == "application/csv" {
            "csv".into()
        } else {
            "json".into()
        };
    }
    if fmt == "csv" {
        let t = body.trim_start_matches('\u{feff}');
        if strip(t).is_empty() {
            return Err("the body is empty, not a CSV with a header row".into());
        }
        let mut reader = csv::ReaderBuilder::new()
            .has_headers(false)
            .flexible(true)
            .from_reader(t.as_bytes());
        let mut rows = reader.records();
        // Python's reader yields an empty row for a leading blank line, which DictReader
        // takes as an empty header; the csv crate would skip it.
        let header: Vec<String> = match rows.next() {
            Some(Ok(r)) if !t.starts_with(['\n', '\r']) => r.iter().map(str::to_string).collect(),
            _ => Vec::new(),
        };
        if header.is_empty() {
            return Err("the CSV has no header row".into());
        }
        let column = key.split('.').next().unwrap_or("");
        if !column.is_empty() && !header.iter().any(|h| h == column) {
            return Err(format!("the CSV header has no {} column", py_repr(column)));
        }
        let mut out = Vec::new();
        for row in rows {
            let Ok(row) = row else {
                return Err("the body is not a well-formed CSV".into());
            };
            let mut m = Map::new();
            for (h, v) in header.iter().zip(row.iter()) {
                m.insert(h.clone(), json!(v));
            }
            out.push(Value::Object(m));
        }
        return Ok(out);
    }
    if fmt != "json" {
        return Err(format!(
            "records format {} is not supported (use 'json' or 'csv')",
            py_repr(&fmt)
        ));
    }
    let Ok(mut value) = serde_json::from_str::<Value>(body) else {
        return Err("the body is not JSON".into());
    };
    let path = strip(&text(records.get("path"))).to_string();
    if !path.is_empty() {
        for part in path.split('.') {
            match value {
                Value::Object(mut o) if o.contains_key(part) => {
                    value = o.remove(part).unwrap_or(Value::Null)
                }
                _ => {
                    return Err(format!("the JSON has no records at {}", py_repr(&path)));
                }
            }
        }
    }
    let Value::Array(rows) = value else {
        return Err(format!(
            "the JSON is not a list of records{}",
            if path.is_empty() {
                "; name the array with records.path"
            } else {
                ""
            }
        ));
    };
    if !rows.iter().all(Value::is_object) {
        return Err("the JSON records are not all objects".into());
    }
    Ok(rows)
}

fn keys(rows: &[Value], key: &str) -> Result<Vec<String>, String> {
    rows.iter()
        .enumerate()
        .map(|(i, row)| {
            field(row, key).ok_or_else(|| format!("record {i} has no {}", py_repr(key)))
        })
        .collect()
}

fn status(response: &Value) -> i64 {
    match response.get("status") {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        _ => 0,
    }
}

/// `evaluate`: decide from engine-issued responses, each `{status, body_text, headers}` or
/// `{problem}`.
pub fn evaluate(subject: &Value, entitled: &Value, reference: &Value, spec: &Value) -> Value {
    let arm_records = |arm: &str| obj(obj(spec.get(arm)).get("records"));
    let (subject_records, entitled_records, reference_records) = (
        arm_records("subject"),
        arm_records("entitled"),
        arm_records("reference"),
    );
    let key = strip(&text(subject_records.get("key"))).to_string();
    let matched = {
        let m = text(subject_records.get("match"));
        strip(if m.is_empty() { &key } else { &m }).to_string()
    };
    let mut result = json!({"oracle": ORACLE, "verdict": "inconclusive",
        "subject_status": status(subject), "entitled_status": status(entitled),
        "reference_status": status(reference), "subject_key": key, "match_key": matched});
    let inconclusive = |mut result: Value, reason: String| {
        result["reason"] = json!(reason);
        result
    };
    let entitled_key = strip(&text(entitled_records.get("key"))).to_string();
    let reference_key = strip(&text(reference_records.get("key"))).to_string();
    if key.is_empty() || entitled_key.is_empty() || reference_key.is_empty() {
        return inconclusive(
            result,
            "every arm needs records.key naming the field that identifies a record".into(),
        );
    }
    for (arm, response) in [
        ("subject", subject),
        ("entitled", entitled),
        ("reference", reference),
    ] {
        let why = text(response.get("problem"));
        if !why.is_empty() {
            return inconclusive(
                result,
                format!("the {arm} request was not completed: {why}"),
            );
        }
        let st = status(response);
        if !(200..300).contains(&st) {
            let shown = if st == 0 {
                "no status".to_string()
            } else {
                st.to_string()
            };
            return inconclusive(result, format!("the {arm} request returned HTTP {shown}; this oracle evaluates successful record lists only"));
        }
    }
    let mut parsed: Vec<Vec<Value>> = Vec::new();
    for (arm, response, records) in [
        ("subject", subject, &subject_records),
        ("entitled", entitled, &entitled_records),
        ("reference", reference, &reference_records),
    ] {
        let content_type = obj(response.get("headers"))
            .iter()
            .filter(|(k, _)| k.to_lowercase() == "content-type")
            .map(|(_, v)| str_of(v))
            .next_back()
            .unwrap_or_default();
        let body = text(response.get("body_text"));
        match parse_records(&body, &content_type, records, &text(records.get("key"))) {
            Ok(rows) => parsed.push(rows),
            Err(why) => {
                return inconclusive(
                    result,
                    format!("the {arm} response could not be read as records: {why}"),
                )
            }
        }
    }
    let subject_keys = match keys(&parsed[0], &key) {
        Ok(k) => k,
        Err(why) => {
            return inconclusive(
                result,
                format!("the subject response could not be evaluated: {why}"),
            )
        }
    };
    let entitled_keys = match keys(&parsed[1], &entitled_key) {
        Ok(k) => k,
        Err(why) => {
            return inconclusive(
                result,
                format!("the entitled control could not be evaluated: {why}"),
            )
        }
    };
    let reference_values = match keys(&parsed[2], &reference_key) {
        Ok(k) => k,
        Err(why) => {
            return inconclusive(
                result,
                format!("the reference response could not be evaluated: {why}"),
            )
        }
    };
    let cap = |v: &[String]| v.iter().take(LIST_CAP).cloned().collect::<Vec<_>>();
    result["subject_records"] = json!(subject_keys.len());
    result["entitled_records"] = json!(entitled_keys.len());
    result["reference_records"] = json!(reference_values.len());
    result["subject_keys"] = json!(cap(&subject_keys));
    if entitled_keys.is_empty() {
        return inconclusive(result, "the entitled control returned no records, so nothing shows the attacker's own records exist to be returned".into());
    }
    if subject_keys.is_empty() {
        return inconclusive(result, "the subject returned no records; an empty result cannot tell a filter from an endpoint that returns nothing".into());
    }
    let entitled_set: HashSet<&String> = entitled_keys.iter().collect();
    let reference_set: HashSet<&String> = reference_values.iter().collect();
    let outside: Vec<usize> = subject_keys
        .iter()
        .enumerate()
        .filter(|(_, k)| !entitled_set.contains(k))
        .map(|(i, _)| i)
        .collect();
    let leaked: Vec<usize> = outside
        .iter()
        .copied()
        .filter(|i| field(&parsed[0][*i], &matched).is_some_and(|v| reference_set.contains(&v)))
        .collect();
    result["outside_entitled_keys"] = json!(cap(&outside
        .iter()
        .map(|i| subject_keys[*i].clone())
        .collect::<Vec<_>>()));
    if !leaked.is_empty() {
        let values: BTreeSet<String> = leaked
            .iter()
            .filter_map(|i| field(&parsed[0][*i], &matched))
            .collect();
        result["verdict"] = json!("confirmed");
        result["leaked_keys"] = json!(cap(&leaked
            .iter()
            .map(|i| subject_keys[*i].clone())
            .collect::<Vec<_>>()));
        result["leaked_match_values"] =
            json!(values.into_iter().take(LIST_CAP).collect::<Vec<_>>());
        result["reason"] = json!(format!("engine observed {} record(s) outside the attacker's entitled list carrying a {} value the reference identity owns", leaked.len(), py_repr(&matched)));
        return result;
    }
    if !outside.is_empty() {
        return inconclusive(result, format!("{} subject record(s) lie outside the attacker's entitled list but carry no {} value the reference identity owns; they are neither proven foreign nor proven entitled", outside.len(), py_repr(&matched)));
    }
    if reference_set.is_empty() {
        return inconclusive(result, "the reference identity returned no records, so the absence of its records is not evidence of a filter".into());
    }
    result["verdict"] = json!("refuted");
    result["reason"] = json!(format!("engine observed all {} subject record(s) inside the attacker's entitled list and none of the {} value(s) the reference identity owns outside it", subject_keys.len(), reference_set.len()));
    result
}

/// `combine`: one verdict from several calls; any leak confirms, a refutation needs every call.
pub fn combine(records: &[Value]) -> Option<Value> {
    let records: Vec<&Value> = records.iter().filter(|r| r.is_object()).collect();
    if records.is_empty() {
        return None;
    }
    for verdict in ["confirmed", "inconclusive"] {
        if let Some(hit) = records
            .iter()
            .find(|r| r.get("verdict").and_then(Value::as_str) == Some(verdict))
        {
            return Some((*hit).clone());
        }
    }
    records.last().map(|r| (*r).clone())
}
