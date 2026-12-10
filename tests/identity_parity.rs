//! The native runtime's exposure identity check, held to the Python answers.
//!
//! `tests/fixtures/identity/generate.py` runs `pentest/guardlink.py`'s `parse_sarif` and
//! `pentest/js_generator.py`'s `drop_unverifiable_exposure_identity` over every pairing of
//! a set of SARIF documents and kit stamps; each case is replayed here through
//! `kit_runtime::identity` and must withdraw the same record and leave the same headers.

use cert_x_gen::kit_runtime::identity;
use serde_json::Value;
use std::collections::HashMap;

#[test]
fn the_native_identity_check_agrees_with_python_on_every_vector() {
    let raw = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/identity/vectors.json"),
    )
    .expect("vectors");
    let doc: Value = serde_json::from_str(&raw).expect("vectors parse");
    let sarifs = doc["sarifs"].as_array().unwrap();
    let stamps = doc["stamps"].as_array().unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 300, "vector set shrank: {}", cases.len());
    let mut withdrawals = 0;
    let mut failures = Vec::new();
    for (i, case) in cases.iter().enumerate() {
        let model = identity::exposures(&sarifs[case["sarif"].as_u64().unwrap() as usize]);
        let mut meta: HashMap<String, String> = stamps[case["stamp"].as_u64().unwrap() as usize]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        let got = identity::withdraw(&mut meta, "kit-a", "kit-a.js", &model);
        let want = case["withdrawn"].as_array().unwrap().first().cloned();
        if want.is_some() {
            withdrawals += 1;
        }
        let after: serde_json::Map<String, Value> = meta
            .into_iter()
            .map(|(k, v)| (k, Value::String(v)))
            .collect();
        if got != want || Value::Object(after.clone()) != case["meta_after"] {
            failures.push(format!(
                "case {i} (sarif {}, stamp {}): want {want:?} / {}, got {got:?} / {}",
                case["sarif"],
                case["stamp"],
                case["meta_after"],
                Value::Object(after)
            ));
        }
    }
    assert!(withdrawals > 0, "no vector withdraws anything");
    assert!(
        failures.is_empty(),
        "{} disagreements:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
