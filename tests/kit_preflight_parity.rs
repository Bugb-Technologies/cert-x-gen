//! The native runtime's supplied-kit gate against `pentest/validator.py` and
//! `pentest/scan_replay.py`, over vectors generated from them
//! (`tests/fixtures/kit-preflight/generate.py`).

use cert_x_gen::kit_runtime::preflight::{refusal, validate};
use serde_json::Value;

/// serde's and Python's JSON parsers word a syntax error differently. Only that tail is
/// allowed to differ, and only after this exact prefix.
const JSON_ERROR: &str = "requires_identities must be a JSON role-to-profile object: ";

fn same(ours: &str, theirs: &str) -> bool {
    ours == theirs
        || ours.split("; ").zip(theirs.split("; ")).all(|(a, b)| {
            a == b
                || (a.starts_with(JSON_ERROR)
                    && b.starts_with(JSON_ERROR)
                    && !b.contains("duplicate identity role"))
        }) && ours.split("; ").count() == theirs.split("; ").count()
}

#[test]
fn the_gate_refuses_what_python_refuses_in_its_words() {
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/kit-preflight/vectors.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() >= 300, "{} cases", cases.len());
    let (mut refused, mut failures) = (0, Vec::new());
    for case in cases {
        let source = case["source"].as_str().unwrap();
        let destructive_ok = case["destructive_ok"].as_bool().unwrap();
        let theirs: Vec<String> = case["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap().to_string())
            .collect();
        let ours = validate(source, destructive_ok);
        if !same(&ours.join("; "), &theirs.join("; ")) {
            failures.push(format!(
                "validate\n{source}\nours:   {ours:?}\ntheirs: {theirs:?}"
            ));
        }
        for (usable, want) in case["refusals"].as_array().unwrap().iter().enumerate() {
            let got = refusal(source, destructive_ok, usable);
            refused += usize::from(got.is_some());
            let agree = match (got.as_deref(), want.as_str()) {
                (Some(a), Some(b)) => same(a, b),
                (None, None) => true,
                _ => false,
            };
            if !agree {
                failures.push(format!(
                    "refusal with {usable} identities\n{source}\nours:   {got:?}\ntheirs: {want}"
                ));
            }
        }
    }
    assert!(refused > 500, "{refused} refusals");
    assert!(
        failures.is_empty(),
        "{} disagreements, first:\n{}",
        failures.len(),
        failures[..failures.len().min(5)].join("\n---\n")
    );
}
