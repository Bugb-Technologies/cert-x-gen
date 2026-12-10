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
        if unported {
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
    // Shrinks as proofs are ported; it must never cover most of the vectors.
    assert!(
        unported_proofs * 4 < vectors.len(),
        "{unported_proofs} vectors only agree because a proof is not ported"
    );
}
