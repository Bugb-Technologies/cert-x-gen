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
    let mut refuted_proven = std::collections::BTreeSet::new();
    let mut held = std::collections::BTreeSet::new();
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
            missing_authn: None,
            excluded_records: None,
            refusal_statuses: Vec::new(),
            kit_assertions: None,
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
        // A proven refutation gets no tolerance in any class: the injection refutation
        // (docs/verdict-record.md) is ported whole, reason text included.
        let refutation = (want[0] == "refuted" && want[3] == "proven")
            || want[1]
                .as_str()
                .is_some_and(|r| r.contains("refutation is inconclusive: the"));
        if refutation && have == want {
            if want[0] == "refuted" {
                refuted_proven.insert(v[1].as_str().unwrap().to_string());
            } else {
                held.insert(v[1].as_str().unwrap().to_string());
            }
        }
        if unported && !ported && !refutation {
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
    for class in ["sql_injection", "command_injection", "ssrf", "xss"] {
        assert!(
            refuted_proven.contains(class),
            "no vector exercises the {class} injection refutation"
        );
    }
    // An echo-only command-injection check, and a silent poll of a listener the target was
    // not shown to reach, are held back with their reason in both runtimes.
    for class in ["command_injection", "ssrf"] {
        assert!(
            held.contains(class),
            "no vector exercises a held {class} refutation"
        );
    }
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

fn fixture() -> Value {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/kit-triage/vectors.json"
    ))
    .unwrap();
    serde_json::from_str(&raw).unwrap()
}

/// Runs one section of `{evidences, vectors}` proof vectors through `classify` and returns
/// how many were proven confirmations.
fn proof_section_matches_python(section: &str, min_vectors: usize) -> usize {
    let fx = fixture();
    let c = &fx[section];
    let vectors = c["vectors"].as_array().unwrap();
    assert!(
        vectors.len() > min_vectors,
        "the fixture shrank: {}",
        vectors.len()
    );
    let mut mismatches = Vec::new();
    let mut proven = 0;
    for v in vectors {
        let mut finding: Map<String, Value> = fx["finding"].as_object().unwrap().clone();
        finding.insert(
            "evidence".into(),
            c["evidences"][v[0].as_u64().unwrap() as usize].clone(),
        );
        finding.insert("vuln_class".into(), v[1].clone());
        finding.insert("confirmed".into(), v[2].clone());
        let got = classify(&finding, &Context::default());
        let want = json!([
            v[3],
            fx["reasons"][v[4].as_u64().unwrap() as usize],
            v[5],
            v[6],
            v[7],
            v[8]
        ]);
        let have = json!([
            got.kind,
            got.reason,
            got.reason_kind,
            got.proof_status.as_str(),
            got.routed_to
                .clone()
                .map(Value::from)
                .unwrap_or_else(|| v[1].clone()),
            if got.routed_to.is_some() {
                v[1].clone()
            } else {
                Value::Null
            }
        ]);
        if want[0] == "confirmed" && want[3] == "proven" {
            proven += 1;
        }
        if have != want {
            mismatches.push(format!(
                "finding {}\n  python {want}\n  rust   {have}",
                Value::Object(finding)
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} differ; first ones:\n{}",
        mismatches.len(),
        vectors.len(),
        mismatches[..mismatches.len().min(6)].join("\n")
    );
    proven
}

#[test]
fn class_oracle_proofs_match_python() {
    let proven = proof_section_matches_python("class_oracle", 500);
    assert!(proven > 20, "only {proven} class-oracle proofs");
}

#[test]
fn race_proofs_match_python() {
    let proven = proof_section_matches_python("race", 100);
    assert!(proven > 5, "only {proven} race proofs");
}

#[test]
fn missing_authn_and_filtered_list_verdicts_match_python() {
    let fx = fixture();
    let c = &fx["context"];
    let vectors = c["vectors"].as_array().unwrap();
    assert!(
        vectors.len() > 5000,
        "the fixture shrank: {}",
        vectors.len()
    );
    let pick = |name: &str, i: &Value| {
        Some(c[name][i.as_u64().unwrap() as usize].clone()).filter(|v| !v.is_null())
    };
    let mut mismatches = Vec::new();
    for v in vectors {
        let mut finding: Map<String, Value> = fx["finding"].as_object().unwrap().clone();
        finding.insert(
            "evidence".into(),
            c["evidences"][v[0].as_u64().unwrap() as usize].clone(),
        );
        finding.insert("vuln_class".into(), v[1].clone());
        finding.insert("confirmed".into(), v[2].clone());
        let ctx = Context {
            refusal_control: Some(fx["controls"][v[3].as_u64().unwrap() as usize].clone())
                .filter(|c| !c.is_null()),
            session_liveness: serde_json::from_value(
                fx["liveness"][v[4].as_u64().unwrap() as usize].clone(),
            )
            .unwrap(),
            missing_authn: pick("missing_authn", &v[5]),
            excluded_records: pick("excluded_records", &v[6]),
            refusal_statuses: Vec::new(),
            oracle_binding_failure: pick("binding_failures", &v[7])
                .map(|f| f.as_str().unwrap().to_string()),
            ..Default::default()
        };
        let got = classify(&finding, &ctx);
        let want = json!([
            v[8],
            fx["reasons"][v[9].as_u64().unwrap() as usize],
            v[10],
            v[11]
        ]);
        let have = json!([
            got.kind,
            got.reason,
            got.reason_kind,
            got.proof_status.as_str()
        ]);
        if have != want {
            mismatches.push(format!(
                "finding {} vector {v}\n  python {want}\n  rust   {have}",
                Value::Object(finding)
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} differ; first ones:\n{}",
        mismatches.len(),
        vectors.len(),
        mismatches[..mismatches.len().min(6)].join("\n")
    );
}

#[test]
fn the_class_oracle_evaluators_match_python() {
    use cert_x_gen::kit_runtime::{class_oracle as co, excluded_records as ero};
    let fx = fixture();
    let cases = fx["class_oracle"]["evaluators"].as_array().unwrap();
    assert!(cases.len() > 80, "the fixture shrank: {}", cases.len());
    let mut wrong = Vec::new();
    for case in cases {
        let a = case[1].as_array().unwrap();
        let s = |i: usize| a[i].as_str().unwrap_or_default();
        let got: Value = match case[0].as_str().unwrap() {
            "marker" => json!({"ok": co::evaluate_marker_echo(s(0), s(1), s(2), s(3), s(4))}),
            "content" => {
                json!({"ok": co::evaluate_content_readback(s(0), s(1), s(2), s(3), s(4), s(5))})
            }
            "redirect" => json!({"ok": co::evaluate_open_redirect(s(0), s(1), &a[2])}),
            "authority" => json!({"ok": {"authority": co::location_authority(s(0))}}),
            "cors" => json!({"ok": co::evaluate_cors(a[0].as_str(), a[1].as_str(), s(2))}),
            "massAssign" => {
                let readback = if a[1] == true { Ok(&a[0]) } else { Err(s(2)) };
                json!({"ok": co::evaluate_mass_assignment(readback, s(3), s(4))})
            }
            "userEnum" => json!({"ok": co::evaluate_user_enumeration(
                s(0), &a[1], s(2), &a[3], s(4), s(5))}),
            "ipHeader" => json!({"ok": co::evaluate_ip_header_bypass(&a[0], &a[1], s(2), s(3))}),
            "bizLogic" => {
                let readback = if a[2] == true { Ok(&a[0]) } else { Err(s(3)) };
                match co::evaluate_business_logic(readback, s(4), &a[1]) {
                    Ok(v) => json!({"ok": v}),
                    Err(_) => json!({"raises": true}),
                }
            }
            "extract" => json!({"ok": {"value": co::extract_field(&a[0], s(1))}}),
            "excluded" => json!({"ok": ero::evaluate(&a[0], &a[1], &a[2], &a[3])}),
            "combine" => {
                let list: Vec<Value> = a[0].as_array().unwrap().clone();
                json!({"ok": {"value": ero::combine(&list).unwrap_or(Value::Null)}})
            }
            other => panic!("unknown evaluator {other}"),
        };
        if !same(&got, &case[2]) {
            wrong.push(format!(
                "{} {}\n  python {}\n  rust   {got}",
                case[0], case[1], case[2]
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn class_oracle_binding_matches_python() {
    use cert_x_gen::kit_runtime::oracle_bind::{binding_failure, matches_finding};
    let fx = fixture();
    let b = &fx["binding_origin"];
    let target = b["target"].as_str().unwrap();
    let observations = b["observations"].as_array().unwrap();
    let finding = |i: &Value| {
        b["findings"][i.as_u64().unwrap() as usize]
            .as_object()
            .unwrap()
            .clone()
    };
    let mut wrong = Vec::new();
    for row in b["matches"].as_array().unwrap() {
        let f = finding(&row[0]);
        let obs = &observations[row[1].as_u64().unwrap() as usize];
        let request = obs["request"].as_object().cloned().unwrap_or_default();
        if matches_finding(target, &f, &request) != row[2].as_bool().unwrap() {
            wrong.push(format!(
                "finding {f:?} request {request:?} python {}",
                row[2]
            ));
        }
    }
    let failures = b["failures"].as_array().unwrap();
    for row in failures {
        let f = finding(&row[0]);
        let seen: Vec<Value> = row[2]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| observations[i.as_u64().unwrap() as usize].clone())
            .collect();
        let got = binding_failure(
            target,
            &f,
            row[1].as_str().unwrap(),
            &seen,
            std::slice::from_ref(&f),
        );
        let have = got.map(Value::from).unwrap_or(Value::Null);
        if have != row[3] {
            wrong.push(format!(
                "finding {f:?} class {} observations {}\n  python {}\n  rust   {have}",
                row[1], row[2], row[3]
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(failures.iter().filter(|r| !r[3].is_null()).count() > 10);
}

#[test]
fn oast_stamp_and_its_verdict_match_python() {
    let fx = fixture();
    let c = &fx["oast"];
    let cases = c["cases"].as_array().unwrap();
    assert!(cases.len() > 100, "the fixture shrank: {}", cases.len());
    let mut mismatches = Vec::new();
    let mut proven = 0;
    for case in cases {
        let mut f = case["finding"].as_object().unwrap().clone();
        let observations = c["observations"][case["observations"].as_u64().unwrap() as usize]
            .as_array()
            .unwrap()
            .clone();
        cert_x_gen::kit_runtime::oast::attach_evidence(&mut f, &observations);
        if Value::Object(f.clone()) != case["attached"] {
            mismatches.push(format!(
                "stamp {}: rust {} python {}",
                case["observations"],
                Value::Object(f.clone()),
                case["attached"]
            ));
            continue;
        }
        let got = classify(&f, &Context::default());
        let want = &case["verdict"];
        let have = json!([
            got.kind,
            fx["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .position(|r| r.as_str() == Some(got.reason.as_str())),
            got.reason_kind,
            got.proof_status.as_str()
        ]);
        if have != *want {
            mismatches.push(format!(
                "verdict {}: rust {have} python {want}",
                Value::Object(f.clone())
            ));
        }
        if want[3] == "proven" {
            proven += 1;
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} differ:\n{}",
        mismatches.len(),
        cases.len(),
        mismatches[..mismatches.len().min(8)].join("\n")
    );
    assert!(proven > 5, "only {proven} OAST proofs");
}
