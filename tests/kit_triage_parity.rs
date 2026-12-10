//! The native kit runtime's triage (src/kit_runtime/triage.rs) must give the answers
//! `pentest/mutator.py` gives. `tests/fixtures/kit-triage/generate.py` wrote the vectors
//! from the Python code; rerun it after changing either side.

use cert_x_gen::kit_runtime::triage::{classify, Context};
use serde_json::{json, Map, Value};

#[test]
fn rust_triage_matches_python_on_every_vector() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/kit-triage/vectors.json"
    ))
    .unwrap();
    let fx: Value = serde_json::from_str(&raw).unwrap();
    let vectors = fx["vectors"].as_array().unwrap();
    assert!(
        vectors.len() > 1000,
        "the fixture shrank: {}",
        vectors.len()
    );
    let mut mismatches = Vec::new();
    let mut unported_proofs = 0;
    let mut ported_proven = 0;
    for v in vectors {
        let ix = |i: usize| v[i].as_u64().unwrap() as usize;
        let mut finding: Map<String, Value> = fx["finding"].as_object().unwrap().clone();
        finding.insert("evidence".into(), fx["evidences"][ix(0)].clone());
        finding.insert("vuln_class".into(), v[1].clone());
        finding.insert("confirmed".into(), v[2].clone());
        let ctx = Context {
            route_access: Some(fx["routes"][ix(6)].clone()).filter(|r| !r.is_null()),
            refusal_control: Some(fx["controls"][ix(3)].clone()).filter(|c| !c.is_null()),
            session_liveness: serde_json::from_value(fx["liveness"][ix(4)].clone()).unwrap(),
            http_interference: serde_json::from_value(fx["interference"][ix(5)].clone()).unwrap(),
            oracle_binding_failure: None,
        };
        let got = classify(&finding, &ctx);
        // A fired engine oracle may relabel the finding: Python leaves the proven class in
        // `vuln_class` and the declared label in `oracle_routed_from`.
        let routed_from = if got.routed_to.is_some() {
            v[1].clone()
        } else {
            Value::Null
        };
        let want = json!([v[7], fx["reasons"][ix(8)], v[9], v[10], v[11], v[12]]);
        let have = json!([
            got.kind,
            got.reason,
            got.reason_kind,
            got.proof_status.as_str(),
            got.routed_to
                .clone()
                .map(Value::from)
                .unwrap_or_else(|| v[1].clone()),
            routed_from
        ]);
        // A proof the native runtime has not ported yet: the verdict must still match,
        // and only the reason differs, naming the oracle that is missing.
        // Where Python has an oracle that saw nothing (unverified), the native runtime ran
        // no oracle at all, so it says unsupported: the kind must still agree.
        let unported = got
            .reason
            .contains("the native kit runtime has no engine oracle")
            && have[0] == want[0]
            && ((have[2] == want[2] && have[3] == want[3]) || want[3] == "unverified");
        // Classes whose proof is ported get no tolerance.
        let ported = [
            "idor",
            "records_api",
            "auth_api",
            "missing_authentication",
            "metrics_endpoint",
            "sqli",
            "sql_injection",
        ]
        .contains(&v[1].as_str().unwrap());
        if want[0] == "confirmed" && want[3] == "proven" && ported {
            ported_proven += 1;
        }
        if unported && !ported {
            unported_proofs += 1;
        } else if have != want {
            mismatches.push(format!(
                "finding {}\n  route {} control {} liveness {} interference {}\n  python {want}\n  rust   {have}",
                Value::Object(finding),
                v[6],
                v[3],
                v[4],
                v[5]
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} vectors differ; first ones:\n{}",
        mismatches.len(),
        vectors.len(),
        mismatches[..mismatches.len().min(6)].join("\n")
    );
    assert!(
        ported_proven > 0,
        "no vector exercises a proof the native runtime has ported"
    );
    // Shrinks as proofs are ported; it must never cover most of the vectors.
    assert!(
        unported_proofs * 4 < vectors.len(),
        "{unported_proofs} vectors only agree because a proof is not ported"
    );
}

#[test]
fn the_overlap_matcher_matches_python() {
    use cert_x_gen::kit_runtime::triage::{identifier_in_body, overlap_identifiers};
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/kit-triage/vectors.json"
    ))
    .unwrap();
    let fx: Value = serde_json::from_str(&raw).unwrap();
    let m = &fx["matcher"];
    let mut checked = 0;
    for row in m["matches"].as_array().unwrap() {
        let ident = m["idents"][row[0].as_u64().unwrap() as usize]
            .as_str()
            .unwrap();
        let body = m["bodies"][row[1].as_u64().unwrap() as usize]
            .as_str()
            .unwrap();
        assert_eq!(
            identifier_in_body(ident, body, None),
            row[2].as_bool().unwrap(),
            "identifier {ident:?} in body {body:?}"
        );
        checked += 1;
    }
    for row in m["digest_matches"].as_array().unwrap() {
        let ident = row[0].as_str().unwrap();
        assert_eq!(
            identifier_in_body(ident, "body", row[1].as_str()),
            row[2].as_bool().unwrap(),
            "digest {ident:?} against {}",
            row[1]
        );
        checked += 1;
    }
    let ids = &fx["identifiers"];
    for (input, output) in ids["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .zip(ids["outputs"].as_array().unwrap())
    {
        let want: Vec<String> = serde_json::from_value(output.clone()).unwrap();
        assert_eq!(overlap_identifiers(Some(input)), want, "input {input}");
        checked += 1;
    }
    assert!(checked > 100, "the matcher fixture shrank: {checked}");
}

#[test]
fn the_missing_authentication_oracle_matches_python() {
    use cert_x_gen::kit_runtime::missing_authn::evaluate;
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/kit-triage/vectors.json"
    ))
    .unwrap();
    let fx: Value = serde_json::from_str(&raw).unwrap();
    let cases = fx["missing_authn"].as_array().unwrap();
    assert!(
        cases.len() > 20,
        "the oracle fixture shrank: {}",
        cases.len()
    );
    for case in cases {
        let got = evaluate(
            &case[0],
            &case[1],
            case[2].as_bool().unwrap(),
            case[3].as_str().unwrap(),
        );
        assert_eq!(
            Value::Object(got),
            case[4],
            "guest {} control {}",
            case[0],
            case[1]
        );
    }
}

/// JSON equality where floats agree to a few ULPs: serde_json's default parser rounds some
/// shortest-repr floats (`1804.0000000000002` reads back as `1804.0`).
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) if x.is_f64() || y.is_f64() => {
            let (x, y) = (x.as_f64().unwrap(), y.as_f64().unwrap());
            (x - y).abs() <= 1e-9 * x.abs().max(y.abs()).max(1.0)
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| same(v, w)))
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(v, w)| same(v, w))
        }
        _ => a == b,
    }
}

#[test]
fn the_sql_injection_oracles_match_python() {
    use cert_x_gen::kit_runtime::sqli_oracle::{
        evaluate_boolean, evaluate_extraction, evaluate_timing,
    };
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/kit-triage/vectors.json"
    ))
    .unwrap();
    let fx: Value = serde_json::from_str(&raw).unwrap();
    let sq = &fx["sqli"];
    let mut checked = 0;
    for row in sq["timing"].as_array().unwrap() {
        let got = evaluate_timing(row[0].as_object().unwrap());
        assert!(same(&got, &row[1]), "timing arms {}: {got}", row[0]);
        checked += 1;
    }
    for row in sq["extract"].as_array().unwrap() {
        let c: Vec<&str> = row[0]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let got = evaluate_extraction(c[0], c[1], c[2], c[3]);
        assert!(same(&got, &row[1]), "extraction case {}: {got}", row[0]);
        checked += 1;
    }
    for row in sq["boolean"].as_array().unwrap() {
        let c = row[0].as_array().unwrap();
        let strs = |v: &Value| -> Vec<String> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|x| match x {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect()
        };
        let got = evaluate_boolean(
            &strs(&c[0]),
            &strs(&c[1]),
            c[2].as_str().unwrap(),
            c[3].as_str().unwrap(),
            &strs(&c[4]),
        );
        assert!(same(&got, &row[1]), "boolean case {}: {got}", row[0]);
        checked += 1;
    }
    assert!(checked >= 20, "only {checked} SQL-injection oracle cases");
}

#[test]
fn oracle_endpoint_binding_matches_python() {
    use cert_x_gen::kit_runtime::oracle_bind::matches_finding;
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/kit-triage/vectors.json"
    ))
    .unwrap();
    let fx: Value = serde_json::from_str(&raw).unwrap();
    let b = &fx["binding"];
    let target = b["target"].as_str().unwrap();
    let mut wrong = Vec::new();
    let rows = b["matches"].as_array().unwrap();
    for row in rows {
        let f = b["findings"][row[0].as_u64().unwrap() as usize]
            .as_object()
            .unwrap();
        let r = b["requests"][row[1].as_u64().unwrap() as usize]
            .as_object()
            .unwrap();
        if matches_finding(target, f, r) != row[2].as_bool().unwrap() {
            wrong.push(format!("finding {f:?} request {r:?} python {}", row[2]));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(rows.len() > 200);
}
