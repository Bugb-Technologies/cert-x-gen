//! The verdict record's Rust side (src/verdict_record.rs) held to the Python answers and to
//! its contract page.
//!
//! `tests/fixtures/verdict-record/generate.py` wrote the vectors from `pentest/verdicts.py`;
//! rerun it after changing either side.

use cert_x_gen::verdict_record::{decide, TriagedRow, Verdict, VerdictRecord};
use serde_json::Value;

fn root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn rust_decide_matches_python_on_every_vector() {
    let raw = std::fs::read_to_string(root().join("tests/fixtures/verdict-record/vectors.json"))
        .expect("vectors");
    let fx: Value = serde_json::from_str(&raw).expect("vectors parse");
    let rows: Vec<TriagedRow> = fx["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(TriagedRow::from_report_row)
        .collect();
    let reasons = fx["reasons"].as_array().unwrap();
    let vectors = fx["vectors"].as_array().unwrap();
    assert!(
        vectors.len() >= 900,
        "the fixture shrank: {}",
        vectors.len()
    );
    let mut mismatches = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for v in vectors {
        let picked: Vec<TriagedRow> = v[3]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| rows[i.as_u64().unwrap() as usize].clone())
            .collect();
        let got = decide(
            v[0].as_str().unwrap(),
            &picked,
            v[1].as_bool().unwrap(),
            v[2].as_str().unwrap(),
        );
        let have = serde_json::json!([
            got.verdict.as_str(),
            got.cause.map(|c| c.as_str()),
            got.reason,
            got.row
        ]);
        let want = serde_json::json!([v[4], v[5], reasons[v[6].as_u64().unwrap() as usize], v[7]]);
        seen.insert(format!("{}/{}", have[0], have[1]));
        if have != want {
            mismatches.push(format!("{v}: rust {have}"));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} vectors differ, first: {:#?}",
        mismatches.len(),
        vectors.len(),
        &mismatches[..mismatches.len().min(5)]
    );
    // Every verdict and every cause is reached, so no branch is left unreplayed.
    assert_eq!(seen.len(), 8, "{seen:?}");
}

#[test]
fn every_example_on_the_contract_page_is_a_valid_record() {
    let page = std::fs::read_to_string(root().join("docs/verdict-record.md")).unwrap();
    let blocks: Vec<&str> = page
        .split("```json\n")
        .skip(1)
        .map(|b| b.split("\n```").next().unwrap())
        .collect();
    assert!(blocks.len() >= 2, "the page lost its examples");
    let mut verdicts = Vec::new();
    for block in blocks {
        let record: VerdictRecord =
            serde_json::from_str(block).unwrap_or_else(|e| panic!("{e}: {block}"));
        assert_eq!(record.validate(), Vec::<String>::new(), "{block}");
        // The page's spelling is the serialised spelling, field for field.
        let again = serde_json::to_value(&record).unwrap();
        let written: Value = serde_json::from_str(block).unwrap();
        assert_eq!(again, written, "{block}");
        verdicts.push(record.verdict);
    }
    assert!(verdicts.contains(&Verdict::Refuted) && verdicts.contains(&Verdict::Inconclusive));
}

#[test]
fn validate_refuses_a_settled_verdict_without_proof_or_evidence() {
    let page = std::fs::read_to_string(root().join("docs/verdict-record.md")).unwrap();
    let block = page
        .split("```json\n")
        .nth(1)
        .unwrap()
        .split("\n```")
        .next()
        .unwrap();
    let refuted: VerdictRecord = serde_json::from_str(block).unwrap();
    assert_eq!(refuted.verdict, Verdict::Refuted);

    let mut unproven = refuted.clone();
    unproven.triage.as_mut().unwrap().proof_status = "unverified".into();
    assert!(unproven
        .validate()
        .iter()
        .any(|e| e.contains("proof_status proven")));

    let mut bare = refuted.clone();
    bare.evidence.exchange_ref = None;
    bare.evidence.requests = None;
    let errors = bare.validate();
    assert!(
        errors.iter().any(|e| e.contains("exchange_ref")),
        "{errors:?}"
    );
    assert!(errors.iter().any(|e| e.contains("requests")), "{errors:?}");

    let mut routed = refuted.clone();
    routed.triage.as_mut().unwrap().routed_from = Some("sql_injection".into());
    assert!(routed.validate().iter().any(|e| e.contains("routed")));

    let mut caused = refuted.clone();
    caused.cause = Some(cert_x_gen::verdict_record::InconclusiveCause::Partial);
    assert!(caused
        .validate()
        .iter()
        .any(|e| e.contains("carries no cause")));

    let mut inconclusive = refuted;
    inconclusive.verdict = Verdict::Inconclusive;
    assert!(inconclusive
        .validate()
        .iter()
        .any(|e| e.contains("needs a known cause")));
}

#[test]
fn validate_refuses_malformed_identities() {
    let page = std::fs::read_to_string(root().join("docs/verdict-record.md")).unwrap();
    let block = page
        .split("```json\n")
        .nth(1)
        .unwrap()
        .split("\n```")
        .next()
        .unwrap();
    let good: VerdictRecord = serde_json::from_str(block).unwrap();
    type Breaker = Box<dyn Fn(&mut VerdictRecord)>;
    let cases: Vec<(&str, Breaker)> = vec![
        ("commit", Box::new(|r| r.commit = Some("4B342E6".into()))),
        (
            "kit_sha256",
            Box::new(|r| r.kit_sha256 = Some("abc".into())),
        ),
        (
            "claim_key",
            Box::new(|r| r.claim_key = Some("033054ec".into())),
        ),
        (
            "target_digest",
            Box::new(|r| r.target_digest = Some("9f2c".into())),
        ),
        (
            "exchange_ref",
            Box::new(|r| r.evidence.exchange_ref = Some("audit.jsonl".into())),
        ),
        ("finding_id", Box::new(|r| r.finding_id = Some(" ".into()))),
        ("schema", Box::new(|r| r.schema = "cxg.verdict/v2".into())),
    ];
    for (field, break_it) in cases {
        let mut r = good.clone();
        break_it(&mut r);
        assert!(
            r.validate().iter().any(|e| e.contains(field)),
            "{field}: {:?}",
            r.validate()
        );
    }
}
