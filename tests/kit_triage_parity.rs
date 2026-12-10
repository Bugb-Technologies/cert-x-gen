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
        };
        let got = classify(&finding, &ctx);
        let want = json!([v[7], fx["reasons"][ix(8)], v[9], v[10]]);
        let have = json!([
            got.kind,
            got.reason,
            got.reason_kind,
            got.proof_status.as_str()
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
