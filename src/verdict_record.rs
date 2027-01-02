//! The verdict record: one entry per security test case per target, saying whether the
//! flaw showed (`confirmed`), did not show (`refuted`), or could not be told
//! (`inconclusive`, with its cause).
//!
//! `docs/verdict-record.md` is the contract. `pentest/verdicts.py` is the Python twin;
//! `tests/fixtures/verdict-record/generate.py` writes vectors from it that
//! `tests/verdict_record.rs` replays here, so the two engines cannot disagree about a
//! verdict. [`crate::verdict_emit`] emits the records.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The `schema` every record carries.
pub const VERDICT_SCHEMA: &str = "cxg.verdict/v1";

/// What one test showed about its flaw on one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// The flaw showed, and the engine's own check proved it.
    Confirmed,
    /// The whole test ran and the flaw did not show: the engine observed the protection
    /// holding on every probe.
    Refuted,
    /// Neither could be shown; `cause` says why.
    Inconclusive,
}

impl Verdict {
    /// The report spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Refuted => "refuted",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// Why a verdict is inconclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InconclusiveCause {
    /// cxg did not run the test (refused before dispatch, skipped).
    NotRun,
    /// The test started and stopped before a result (kit error, failed request, timeout).
    Errored,
    /// The test ran and reported nothing.
    NoResult,
    /// The target refused, but the engine could not show the refusal was the protection.
    Refusal,
    /// Some probes showed the protection holding and the rest did not, or part of the
    /// test did not run.
    Partial,
    /// The test reported something the engine's check did not prove.
    Unproven,
}

impl InconclusiveCause {
    /// The report spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotRun => "not_run",
            Self::Errored => "errored",
            Self::NoResult => "no_result",
            Self::Refusal => "refusal",
            Self::Partial => "partial",
            Self::Unproven => "unproven",
        }
    }
}

/// Reason for a test that ran and reported nothing.
pub const NO_RESULT_REASON: &str = "the test ran and reported nothing; a test that reports nothing has not shown the flaw is absent";
/// Reason for a test whose probes did not all show the protection holding.
pub const PARTIAL_REASON: &str = "some probes of this test showed the protection holding and others did not; a refutation needs every probe to show it";
/// Reason for a test whose refuting probes ran beside a failure.
pub const FAILED_REASON: &str = "part of this test did not run (a request failed or the kit errored); a refutation needs the whole test to run";
/// Reason for a skipped test with no detail.
pub const NOT_RUN_REASON: &str = "cxg did not run this test";
/// Reason for a failed test with no detail.
pub const ERRORED_REASON: &str = "the test stopped before it gave a result";

/// The triage facts of one finding row, as both engines write them into `report.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TriagedRow {
    /// `triage`: confirmed | refuted | inconclusive_refusal | ambiguous.
    pub triage: String,
    /// `proof_status`: proven | unverified | unsupported.
    pub proof_status: String,
    /// `triage_reason`.
    pub reason: String,
    /// `oracle_routed_from`: the declared class, when a fired oracle proved another.
    pub routed_from: Option<String>,
    /// `vuln_class`: the class the engine judged the row by.
    pub vuln_class: Option<String>,
}

impl TriagedRow {
    /// Read the fields `decide` needs from one report row.
    pub fn from_report_row(row: &Value) -> Self {
        let text = |key: &str| {
            row.get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let opt = |key: &str| {
            row.get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        Self {
            triage: text("triage"),
            proof_status: text("proof_status"),
            reason: text("triage_reason"),
            routed_from: opt("oracle_routed_from"),
            vuln_class: opt("vuln_class"),
        }
    }

    fn routed(&self) -> bool {
        self.routed_from.is_some()
    }

    fn settled(&self, kind: &str) -> bool {
        self.triage == kind && self.proof_status == "proven"
    }
}

/// `decide`'s answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// The verdict.
    pub verdict: Verdict,
    /// Set exactly when the verdict is inconclusive.
    pub cause: Option<InconclusiveCause>,
    /// Why, in words.
    pub reason: String,
    /// Index of the row whose triage decided, when one did.
    pub row: Option<usize>,
}

impl Decision {
    fn new(
        verdict: Verdict,
        cause: Option<InconclusiveCause>,
        reason: String,
        row: Option<usize>,
    ) -> Self {
        Self {
            verdict,
            cause,
            reason,
            row,
        }
    }

    fn inconclusive(
        cause: InconclusiveCause,
        reason: impl Into<String>,
        row: Option<usize>,
    ) -> Self {
        Self::new(Verdict::Inconclusive, Some(cause), reason.into(), row)
    }
}

/// The verdict of one test on one target (`verdicts.decide`).
///
/// `execution_status` is the test's `executions[].status`; `rows` are the triaged finding
/// rows the probe engine wrote for this test on this target, in report order; `failed`
/// says the engine recorded a kit error or a failed request for it; `detail` is the
/// execution's reason, used when no row decides.
pub fn decide(execution_status: &str, rows: &[TriagedRow], failed: bool, detail: &str) -> Decision {
    if let Some((i, row)) = rows
        .iter()
        .enumerate()
        .find(|(_, r)| !r.routed() && r.settled("confirmed"))
    {
        return Decision::new(Verdict::Confirmed, None, row.reason.clone(), Some(i));
    }
    if !rows.is_empty() && !failed && rows.iter().all(|r| r.settled("refuted")) {
        return Decision::new(Verdict::Refuted, None, rows[0].reason.clone(), Some(0));
    }
    if !rows.is_empty() {
        let refuted: Vec<usize> = (0..rows.len())
            .filter(|&i| rows[i].settled("refuted"))
            .collect();
        if let Some(&first) = refuted.first() {
            let reason = if failed && refuted.len() == rows.len() {
                FAILED_REASON
            } else {
                PARTIAL_REASON
            };
            return Decision::inconclusive(InconclusiveCause::Partial, reason, Some(first));
        }
        if let Some(i) = rows.iter().position(|r| r.triage == "inconclusive_refusal") {
            return Decision::inconclusive(
                InconclusiveCause::Refusal,
                rows[i].reason.clone(),
                Some(i),
            );
        }
        if let Some(i) = rows.iter().position(TriagedRow::routed) {
            let row = &rows[i];
            return Decision::inconclusive(
                InconclusiveCause::Unproven,
                format!(
                    "the engine proved {} here, not the flaw this test was written for ({})",
                    row.vuln_class.as_deref().unwrap_or("another flaw"),
                    row.routed_from.as_deref().unwrap_or_default()
                ),
                Some(i),
            );
        }
        return Decision::inconclusive(
            InconclusiveCause::Unproven,
            rows[0].reason.clone(),
            Some(0),
        );
    }
    let or = |fallback: &str| {
        if detail.is_empty() {
            fallback.to_string()
        } else {
            detail.to_string()
        }
    };
    match execution_status.trim().to_lowercase().as_str() {
        "skipped" => Decision::inconclusive(InconclusiveCause::NotRun, or(NOT_RUN_REASON), None),
        status if failed || status == "timed-out" => {
            Decision::inconclusive(InconclusiveCause::Errored, or(ERRORED_REASON), None)
        }
        _ => Decision::inconclusive(InconclusiveCause::NoResult, NO_RESULT_REASON, None),
    }
}

/// What a record keeps of the exchanges behind its verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictEvidence {
    /// Requests cxg's audit log recorded for this test on this target; `None` when unknown.
    pub requests: Option<u64>,
    /// `<audit log>#L<first>-L<last>`, relative to the target's probe session directory.
    pub exchange_ref: Option<String>,
    /// What the engine saw, in words.
    pub summary: String,
}

/// The triage of the row that decided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageFacts {
    /// The engine's triage kind.
    pub kind: String,
    /// proven | unverified | unsupported.
    pub proof_status: String,
    /// The engine's reason.
    pub reason: String,
    /// payload | environment | unknown.
    pub reason_kind: String,
    /// The class the engine judged the row by.
    pub vuln_class: Option<String>,
    /// The declared class, when a fired oracle proved another.
    pub routed_from: Option<String>,
}

/// One verdict record (`docs/verdict-record.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictRecord {
    /// Always [`VERDICT_SCHEMA`].
    pub schema: String,
    /// The verdict.
    pub verdict: Verdict,
    /// Set exactly when the verdict is inconclusive.
    pub cause: Option<InconclusiveCause>,
    /// Why, in words.
    pub reason: String,
    /// The test's template id.
    pub template_id: String,
    /// SHA-256 of the kit file as run, 64 lowercase hex.
    pub kit_sha256: Option<String>,
    /// The threat-model exposure the test is bound to, `<64 hex>:<n>`.
    pub claim_key: Option<String>,
    /// The threat-model boundary the test is bound to, `<64 hex>:<n>`.
    pub boundary_claim_key: Option<String>,
    /// The code-scan finding the test was written for, copied verbatim.
    pub finding_id: Option<String>,
    /// The commit tested, 40 lowercase hex.
    pub commit: Option<String>,
    /// The target the test ran against.
    pub target: String,
    /// `sha256:<64 hex>` of what served the target, when known.
    pub target_digest: Option<String>,
    /// The test's `executions[].status`.
    pub execution_status: String,
    /// What the record keeps of the exchanges.
    pub evidence: VerdictEvidence,
    /// The deciding row's triage; `None` when no row decided.
    pub triage: Option<TriageFacts>,
    /// When the test finished.
    pub at: DateTime<Utc>,
    /// The `scan_id` of the document the record sits in.
    pub scan_id: String,
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn is_claim_key(s: &str) -> bool {
    s.split_once(':')
        .is_some_and(|(h, n)| hex(h, 64) && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn exchange_ref(s: &str) -> bool {
    let line = |n: &str| {
        n.strip_prefix('L').is_some_and(|d| {
            !d.is_empty() && !d.starts_with('0') && d.bytes().all(|b| b.is_ascii_digit())
        })
    };
    let Some((file, lines)) = s.split_once('#') else {
        return false;
    };
    !file.is_empty()
        && !file.contains(char::is_whitespace)
        && match lines.split_once('-') {
            Some((a, b)) => line(a) && line(b),
            None => line(lines),
        }
}

impl VerdictRecord {
    /// Every way the record breaks `docs/verdict-record.md`; empty when it keeps it.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let mut check = |ok: bool, message: String| {
            if !ok {
                errors.push(message);
            }
        };
        check(
            self.schema == VERDICT_SCHEMA,
            format!("schema is not {VERDICT_SCHEMA}"),
        );
        for (key, value) in [
            ("reason", &self.reason),
            ("template_id", &self.template_id),
            ("target", &self.target),
            ("execution_status", &self.execution_status),
            ("scan_id", &self.scan_id),
        ] {
            check(!value.trim().is_empty(), format!("{key} is empty"));
        }
        let shaped = |value: &Option<String>, ok: fn(&str) -> bool| value.as_deref().is_none_or(ok);
        check(
            shaped(&self.kit_sha256, |s| hex(s, 64)),
            format!("kit_sha256 is malformed: {:?}", self.kit_sha256),
        );
        check(
            shaped(&self.claim_key, is_claim_key),
            format!("claim_key is malformed: {:?}", self.claim_key),
        );
        check(
            shaped(&self.boundary_claim_key, is_claim_key),
            format!(
                "boundary_claim_key is malformed: {:?}",
                self.boundary_claim_key
            ),
        );
        check(
            shaped(&self.commit, |s| hex(s, 40)),
            format!("commit is malformed: {:?}", self.commit),
        );
        check(
            shaped(&self.target_digest, |s| {
                s.strip_prefix("sha256:").is_some_and(|h| hex(h, 64))
            }),
            format!("target_digest is malformed: {:?}", self.target_digest),
        );
        check(
            shaped(&self.finding_id, |s| !s.trim().is_empty()),
            "finding_id is empty".into(),
        );
        check(
            shaped(&self.evidence.exchange_ref, exchange_ref),
            format!(
                "evidence.exchange_ref is malformed: {:?}",
                self.evidence.exchange_ref
            ),
        );
        check(
            !self.evidence.summary.trim().is_empty(),
            "evidence.summary is empty".into(),
        );
        match self.verdict {
            Verdict::Inconclusive => check(
                self.cause.is_some(),
                "an inconclusive verdict needs a known cause".into(),
            ),
            verdict => {
                let name = verdict.as_str();
                check(
                    self.cause.is_none(),
                    format!("a {name} verdict carries no cause"),
                );
                check(
                    self.triage
                        .as_ref()
                        .is_some_and(|t| t.kind == name && t.proof_status == "proven"),
                    format!("a {name} verdict needs triage kind {name} with proof_status proven"),
                );
                check(
                    self.triage.as_ref().is_none_or(|t| t.routed_from.as_deref().unwrap_or("").is_empty()),
                    format!("a {name} verdict cannot rest on a finding the engine routed to another class"),
                );
                check(
                    self.evidence.exchange_ref.is_some(),
                    format!("a {name} verdict keeps evidence.exchange_ref"),
                );
                check(
                    self.evidence.requests.is_some(),
                    format!("a {name} verdict keeps evidence.requests"),
                );
            }
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(triage: &str, proof: &str) -> TriagedRow {
        TriagedRow {
            triage: triage.into(),
            proof_status: proof.into(),
            reason: format!("{triage}/{proof}"),
            routed_from: None,
            vuln_class: Some("idor".into()),
        }
    }

    #[test]
    fn a_confirmation_needs_the_engines_proof() {
        assert_eq!(
            decide("confirmed", &[row("confirmed", "proven")], false, "").verdict,
            Verdict::Confirmed
        );
        for proof in ["unverified", "unsupported"] {
            let d = decide("confirmed", &[row("confirmed", proof)], false, "");
            assert_eq!(
                (d.verdict, d.cause),
                (Verdict::Inconclusive, Some(InconclusiveCause::Unproven))
            );
        }
    }

    #[test]
    fn a_refutation_needs_every_probe_and_the_whole_test() {
        let held = row("refuted", "proven");
        assert_eq!(
            decide("refuted", &[held.clone(), held.clone()], false, "").verdict,
            Verdict::Refuted
        );
        let mixed = decide(
            "refuted",
            &[held.clone(), row("ambiguous", "unverified")],
            false,
            "",
        );
        assert_eq!(mixed.cause, Some(InconclusiveCause::Partial));
        assert_eq!(mixed.reason, PARTIAL_REASON);
        let failed = decide("refuted", &[held], true, "");
        assert_eq!(
            (failed.cause, failed.reason.as_str()),
            (Some(InconclusiveCause::Partial), FAILED_REASON)
        );
    }

    #[test]
    fn silence_is_never_a_refutation() {
        let d = decide("refuted", &[], false, "engine verified mitigation/control");
        assert_eq!(
            (d.verdict, d.cause),
            (Verdict::Inconclusive, Some(InconclusiveCause::NoResult))
        );
    }
}
