//! A port of `pentest/sqli_oracle.py`: the three SQL-injection oracles cxg can prove, as
//! pure decisions over measurements the engine took itself. The engine issues and times
//! every request (`Engine::sqli`); these functions only decide, and their records are
//! stamped verbatim onto `_cxg_sqli_timing` / `_cxg_sqli_extract` / `_cxg_sqli_boolean`.
//!
// @comment -- "Pure decisions over engine measurements: a template supplies request shapes, never a latency, a body or a marker, so it cannot fabricate the signal these functions read."

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::triage::py_repr;

/// `sqli_oracle.TIMING_SAMPLES`.
pub const TIMING_SAMPLES: usize = 7;
/// `sqli_oracle.TIMING_DELAY_MS`.
pub const TIMING_DELAY_MS: f64 = 3000.0;
/// `sqli_oracle.TIMING_DELAY_SECONDS`.
pub const TIMING_DELAY_SECONDS: f64 = TIMING_DELAY_MS / 1000.0;
/// `sqli_oracle.TIMING_MIN_SEPARATION_MS`.
pub const TIMING_MIN_SEPARATION_MS: f64 = TIMING_DELAY_MS / 2.0;
const TIMING_INJECT_LOW_PCT: f64 = 10.0;
const TIMING_REF_HIGH_PCT: f64 = 90.0;

/// `sqli_oracle.ARM_BASELINE`.
pub const ARM_BASELINE: &str = "baseline";
/// `sqli_oracle.ARM_CONTROL`.
pub const ARM_CONTROL: &str = "control";
/// `sqli_oracle.ARM_INJECT`.
pub const ARM_INJECT: &str = "inject";
/// `sqli_oracle.TIMING_ARMS`.
pub const TIMING_ARMS: [&str; 3] = [ARM_BASELINE, ARM_CONTROL, ARM_INJECT];

/// `sqli_oracle.EXTRACTION_OPERAND_MIN`.
pub const EXTRACTION_OPERAND_MIN: u64 = 10_000_019;
/// `sqli_oracle.EXTRACTION_OPERAND_MAX`.
pub const EXTRACTION_OPERAND_MAX: u64 = 99_999_989;

/// `sqli_oracle.BOOLEAN_SAMPLES`.
pub const BOOLEAN_SAMPLES: usize = 3;
/// `sqli_oracle.BOOLEAN_COND_TOKEN`.
pub const BOOLEAN_COND_TOKEN: &str = "__CXG_COND__";
/// `sqli_oracle.BOOLEAN_OPERAND_MIN`.
pub const BOOLEAN_OPERAND_MIN: u64 = 10_000_019;
/// `sqli_oracle.BOOLEAN_OPERAND_MAX`.
pub const BOOLEAN_OPERAND_MAX: u64 = 99_999_989;
/// `sqli_oracle.BOOLEAN_ARM_TRUE`.
pub const BOOLEAN_ARM_TRUE: &str = "true";
/// `sqli_oracle.BOOLEAN_ARM_FALSE`.
pub const BOOLEAN_ARM_FALSE: &str = "false";

/// `sqli_oracle.DELAY_TOKEN`.
pub const DELAY_TOKEN: &str = "__CXG_DELAY__";
/// `sqli_oracle.OPERAND_A_TOKEN`.
pub const OPERAND_A_TOKEN: &str = "__CXG_A__";
/// `sqli_oracle.OPERAND_B_TOKEN`.
pub const OPERAND_B_TOKEN: &str = "__CXG_B__";

/// The reserved evidence keys, by the `oracle` tag a record carries.
pub const TIMING_KEY: &str = "_cxg_sqli_timing";
/// `sqli_oracle.EXTRACT_KEY`.
pub const EXTRACT_KEY: &str = "_cxg_sqli_extract";
/// `sqli_oracle.BOOLEAN_KEY`.
pub const BOOLEAN_KEY: &str = "_cxg_sqli_boolean";

/// The evidence key an observation is stamped under, from its `oracle` tag.
pub fn key_for(oracle: &str) -> Option<&'static str> {
    match oracle {
        "time_blind" => Some(TIMING_KEY),
        "error_based_extraction" => Some(EXTRACT_KEY),
        "boolean_blind" => Some(BOOLEAN_KEY),
        _ => None,
    }
}

/// Python's `f"{x:.0f}"`: both round half to even.
fn f0(x: f64) -> String {
    format!("{x:.0}")
}

fn percentile(values: &[f64], pct: f64) -> f64 {
    let mut xs = values.to_vec();
    xs.sort_by(|a, b| a.total_cmp(b));
    if xs.len() == 1 {
        return xs[0];
    }
    let rank = (pct / 100.0) * (xs.len() - 1) as f64;
    let lo = rank as usize;
    let hi = (lo + 1).min(xs.len() - 1);
    let frac = rank - lo as f64;
    xs[lo] + (xs[hi] - xs[lo]) * frac
}

fn median(values: &[f64]) -> f64 {
    let mut xs = values.to_vec();
    xs.sort_by(|a, b| a.total_cmp(b));
    let n = xs.len();
    if n % 2 == 1 {
        xs[n / 2]
    } else {
        (xs[n / 2 - 1] + xs[n / 2]) / 2.0
    }
}

/// `evaluate_timing`: does the injected-delay latency distribution stand clear of both the
/// baseline and the zero-delay control? `arms` holds the samples per arm name.
pub fn evaluate_timing(arms: &Map<String, Value>) -> Value {
    evaluate_timing_with(arms, TIMING_DELAY_MS, TIMING_MIN_SEPARATION_MS)
}

/// `evaluate_timing_with`, as in `sqli_oracle.py`.
pub fn evaluate_timing_with(arms: &Map<String, Value>, delay_ms: f64, min_sep: f64) -> Value {
    let series_of = |arm: &str| -> Vec<f64> {
        arms.get(arm)
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_f64).collect())
            .unwrap_or_default()
    };
    let missing: Vec<&str> = TIMING_ARMS
        .iter()
        .copied()
        .filter(|a| series_of(a).is_empty())
        .collect();
    if !missing.is_empty() {
        return json!({
            "oracle": "time_blind",
            "observed": false,
            "unsupported": true,
            "samples": 0,
            "delay_ms": delay_ms,
            "required_margin_ms": min_sep,
            "reason": format!(
                "the timing oracle did not collect samples for {}; nothing was measured",
                missing.join(", ")
            ),
        });
    }
    let baseline = series_of(ARM_BASELINE);
    let control = series_of(ARM_CONTROL);
    let inject = series_of(ARM_INJECT);
    let (mb, mc, mi) = (median(&baseline), median(&control), median(&inject));
    let gap_baseline = mi - mb;
    let gap_control = mi - mc;
    let inject_low = percentile(&inject, TIMING_INJECT_LOW_PCT);
    let baseline_high = percentile(&baseline, TIMING_REF_HIGH_PCT);
    let control_high = percentile(&control, TIMING_REF_HIGH_PCT);
    let separated = inject_low >= baseline_high && inject_low >= control_high;
    let margin_ok = gap_baseline >= min_sep && gap_control >= min_sep;
    let observed = margin_ok && separated;
    let reason = if observed {
        format!(
            "the injected {}ms-delay arm's median ({}ms) stands clear of baseline ({}ms) and zero-delay control ({}ms) by >= {}ms, and its 10th percentile ({}ms) exceeds both reference 90th percentiles — a distribution-level separation, not a single slow sample",
            f0(delay_ms), f0(mi), f0(mb), f0(mc), f0(min_sep), f0(inject_low)
        )
    } else if !margin_ok {
        format!(
            "the injected arm did not stand >= {}ms clear of both references (gap vs baseline {}ms, vs control {}ms); the attacker-controlled delay did not execute",
            f0(min_sep), f0(gap_baseline), f0(gap_control)
        )
    } else {
        format!(
            "medians separated but the distributions overlap (injected 10th percentile {}ms does not clear baseline 90th {}ms / control 90th {}ms); jitter, not an injected delay",
            f0(inject_low), f0(baseline_high), f0(control_high)
        )
    };
    json!({
        "oracle": "time_blind",
        "observed": observed,
        "samples": inject.len(),
        "delay_ms": delay_ms,
        "required_margin_ms": min_sep,
        "baseline_median_ms": mb,
        "control_median_ms": mc,
        "inject_median_ms": mi,
        "gap_vs_baseline_ms": gap_baseline,
        "gap_vs_control_ms": gap_control,
        "inject_p10_ms": inject_low,
        "baseline_p90_ms": baseline_high,
        "control_p90_ms": control_high,
        "distributions_separated": separated,
        "reason": reason,
    })
}

/// `extraction_marker`: the product of the two operands, which the request never carries.
pub fn extraction_marker(a: u64, b: u64) -> String {
    (u128::from(a) * u128::from(b)).to_string()
}

/// `evaluate_extraction`: was the engine-chosen marker read back under injection, absent
/// from the control, and not a substring of the request sent?
pub fn evaluate_extraction(
    inject_body: &str,
    control_body: &str,
    marker: &str,
    fingerprint: &str,
) -> Value {
    if marker.is_empty() {
        return json!({
            "oracle": "error_based_extraction",
            "observed": false,
            "unsupported": true,
            "marker": "",
            "present_under_injection": false,
            "present_in_control": false,
            "reflected": false,
            "reason": "no extraction marker was supplied; nothing to look for",
        });
    }
    let reflected = fingerprint.contains(marker);
    let present_inject = inject_body.contains(marker);
    let present_control = control_body.contains(marker);
    let observed = present_inject && !present_control && !reflected;
    let m = py_repr(marker);
    let reason = if observed {
        format!("the database-computed marker {m} was read back in the injection response and is absent from the control response; it is not a substring of the request, so this is extraction, not reflection")
    } else if reflected {
        format!("marker {m} is present in the request itself, so a response carrying it proves reflection of input, not SQL execution — not counted")
    } else if present_inject && present_control {
        format!("marker {m} appears in BOTH the injection and the control response, so its presence is not attributable to the injection")
    } else if !present_inject {
        format!("marker {m} was not read back in the injection response; the extraction channel did not return the database-computed value")
    } else {
        format!("marker {m} did not satisfy the extraction oracle")
    };
    json!({
        "oracle": "error_based_extraction",
        "observed": observed,
        "marker": marker,
        "present_under_injection": present_inject,
        "present_in_control": present_control,
        "reflected": reflected,
        "reason": reason,
    })
}

/// `boolean_conditions`: the (tautology, contradiction) the engine substitutes.
pub fn boolean_conditions(n: u64, m: u64) -> (String, String) {
    (format!("{n}={n}"), format!("{n}={m}"))
}

fn content_digest(body: &str) -> String {
    let hex = hex::encode(Sha256::digest(body.as_bytes()));
    hex[..16].to_string()
}

/// `evaluate_boolean`: a stable, reflection-free page-content differential between the
/// tautology arm and the contradiction arm.
pub fn evaluate_boolean(
    true_samples: &[String],
    false_samples: &[String],
    true_condition: &str,
    false_condition: &str,
    operands: &[String],
) -> Value {
    if true_samples.is_empty() || false_samples.is_empty() {
        let missing: Vec<&str> = [
            (BOOLEAN_ARM_TRUE, true_samples.is_empty()),
            (BOOLEAN_ARM_FALSE, false_samples.is_empty()),
        ]
        .iter()
        .filter(|(_, m)| *m)
        .map(|(n, _)| *n)
        .collect();
        return json!({
            "oracle": "boolean_blind",
            "observed": false,
            "unsupported": true,
            "samples": 0,
            "within_arm_stable": false,
            "arms_differ": false,
            "reflected": false,
            "reason": format!(
                "the boolean oracle did not collect samples for the {} arm; nothing was measured",
                missing.join(", ")
            ),
        });
    }
    let samples = true_samples.len().min(false_samples.len());
    let true_stable = true_samples.iter().all(|s| s == &true_samples[0]);
    let false_stable = false_samples.iter().all(|s| s == &false_samples[0]);
    let within_arm_stable = true_stable && false_stable;
    let true_repr = &true_samples[0];
    let false_repr = &false_samples[0];
    let arms_differ = true_repr != false_repr;
    let mut tokens: Vec<&str> = [true_condition, false_condition]
        .into_iter()
        .filter(|t| !t.is_empty())
        .collect();
    tokens.extend(
        operands
            .iter()
            .map(String::as_str)
            .filter(|o| !o.is_empty()),
    );
    let strip = |body: &str| -> String {
        let mut out = body.to_string();
        for tok in &tokens {
            out = out.replace(tok, "");
        }
        out
    };
    let reflected = arms_differ && !tokens.is_empty() && strip(true_repr) == strip(false_repr);
    let observed = within_arm_stable && arms_differ && !reflected;
    let (tlen, flen) = (true_repr.chars().count(), false_repr.chars().count());
    let reason = if observed {
        format!(
            "the true-condition arm ({}, {tlen} bytes) and the false-condition arm ({}, {flen} bytes) each returned the SAME page across {samples} samples and those pages DIFFER after the injected condition and operands are removed — a stable boolean differential driven by the injected predicate, not reflection of input or page jitter",
            content_digest(true_repr),
            content_digest(false_repr)
        )
    } else if !within_arm_stable {
        let varied: Vec<&str> = [
            (BOOLEAN_ARM_TRUE, true_stable),
            (BOOLEAN_ARM_FALSE, false_stable),
        ]
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(n, _)| *n)
        .collect();
        format!(
            "the {} arm's responses varied between samples, so the page is not stable enough to attribute a difference to the injected condition (dynamic content such as a timestamp, CSRF token or nonce)",
            varied.join(", ")
        )
    } else if !arms_differ {
        "the true-condition and false-condition arms returned identical page content, so the injected predicate changed nothing observable in the body (a status-code difference alone is never counted)".to_string()
    } else {
        "the only difference between the arms disappears once the injected condition strings and operands are removed, so the app echoed its (differing) input rather than executing the predicate — reflection, not SQL execution".to_string()
    };
    json!({
        "oracle": "boolean_blind",
        "observed": observed,
        "samples": samples,
        "within_arm_stable": within_arm_stable,
        "true_arm_stable": true_stable,
        "false_arm_stable": false_stable,
        "arms_differ": arms_differ,
        "reflected": reflected,
        "true_digest": content_digest(true_repr),
        "false_digest": content_digest(false_repr),
        "true_len": tlen,
        "false_len": flen,
        "true_condition": true_condition,
        "false_condition": false_condition,
        "reason": reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_marker_is_the_product() {
        assert_eq!(
            extraction_marker(99_999_989, 99_999_989),
            "9999997800000121"
        );
    }

    #[test]
    fn a_clear_delay_separates() {
        let mut arms = Map::new();
        arms.insert("baseline".into(), json!([10, 12, 11, 9, 10, 13, 11]));
        arms.insert("control".into(), json!([11, 12, 10, 9, 10, 12, 11]));
        arms.insert(
            "inject".into(),
            json!([3010, 3012, 3008, 3011, 3009, 3015, 3010]),
        );
        assert_eq!(evaluate_timing(&arms)["observed"], json!(true));
    }
}
