//! Fills the verdict records of one scan (`docs/verdict-record.md`) from what a probe engine
//! left behind: its `report.json` and `audit.jsonl`, the test file as it ran, and the run's
//! SARIF. The native runtime and the Python engine write the same ledgers, and this is the
//! one place that reads them into records, so the two cannot map a test differently.
//! `crate::verdict_record` holds the record and the mapping.

use crate::kit_runtime::{identity, kit::Kit, program::sha256_hex};
use crate::verdict_record::{
    decide, is_claim_key, InconclusiveCause, TriageFacts, TriagedRow, Verdict, VerdictEvidence,
    VerdictRecord, VERDICT_SCHEMA,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

const AUDIT_LOG: &str = "audit.jsonl";
/// The longest error text a record repeats.
const REASON_MAX: usize = 300;
const NO_REPORT_REASON: &str = "the probe engine stopped before it ran this test; see errors[]";
const UNAUDITED_REASON: &str =
    "the audit log holds no line for this test, so its result cannot be kept as proof";
const HARD_KILL_REASON: &str = "the run stopped before this test gave a result";
/// The four lists of `report.json` that hold triaged finding rows.
const LEDGERS: [&str; 4] = [
    "confirmed_findings",
    "mitigation_verifications",
    "inconclusive_refusal",
    "ambiguous",
];

/// What the whole run knows that a record needs: the threat model a test is bound to and
/// the commit under test.
#[derive(Debug)]
pub struct Binding {
    exposures: Vec<identity::Exposure>,
    /// A SARIF is there and cannot be read, so no binding can be checked.
    unreadable: bool,
    commit: Option<String>,
}

impl Binding {
    /// `commit` is the operator's; without it the SARIF's `revisionId` is used, when every
    /// run that names one names the same commit.
    pub fn load(codebase: &Path, commit: Option<&str>) -> Self {
        let path = codebase.join("whitebox").join("findings.sarif");
        let sarif = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .filter(Value::is_object);
        Self {
            exposures: sarif.as_ref().map(identity::exposures).unwrap_or_default(),
            unreadable: sarif.is_none() && path.exists(),
            commit: commit
                .map(str::to_string)
                .or_else(|| sarif.as_ref().and_then(revision)),
        }
    }
}

/// A 40-hex commit, lowercased.
pub fn commit_sha(value: &str) -> Option<String> {
    (value.len() == 40 && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase())
}

fn revision(sarif: &Value) -> Option<String> {
    let named: BTreeSet<String> = array(&sarif["runs"])
        .flat_map(|run| array(&run["versionControlProvenance"]))
        .filter_map(|v| v["revisionId"].as_str())
        .map(str::to_ascii_lowercase)
        .collect();
    match named.len() {
        1 => named.first().and_then(|sha| commit_sha(sha)),
        _ => None,
    }
}

fn array(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

/// What one probe session (one target) left on disk.
#[derive(Debug)]
pub struct Session {
    report: Value,
    /// One entry per line, so an index is a line number less one. `None` when unreadable.
    audit: Option<Vec<Value>>,
}

impl Session {
    /// A session from its report and the text of its audit log.
    pub fn new(report: Value, audit: Option<&str>) -> Self {
        Self {
            report,
            audit: audit.map(|text| {
                text.lines()
                    .map(|line| serde_json::from_str(line).unwrap_or(Value::Null))
                    .collect()
            }),
        }
    }
}

/// One security test case on one target, as the scan's ledger has it.
#[derive(Debug)]
pub struct Test<'a> {
    /// `executions[].template_id`.
    pub template_id: &'a str,
    /// `executions[].target`.
    pub target: &'a str,
    /// The test file as it ran (the staged copy, or the source when nothing was staged).
    pub kit: &'a Path,
    /// `executions[].status`.
    pub execution_status: &'a str,
    /// Why cxg refused the test, when it did.
    pub refusal: Option<&'a str>,
    /// Another test in this run has the same id, so rows cannot be told apart.
    pub duplicated: bool,
}

/// The first line of an error, bounded. An error can carry a request log or a process's
/// output on the lines below, and a record holds neither.
fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .unwrap_or_default()
        .chars()
        .take(REASON_MAX)
        .collect()
}

/// The verdict record of `test`. `session` is `None` when no engine ran for the target.
pub fn record(
    binding: &Binding,
    session: Option<&Session>,
    test: &Test<'_>,
    scan_id: &str,
) -> VerdictRecord {
    let null = Value::Null;
    let report = session.map_or(&null, |s| &s.report);
    let kit = Kit::parse(test.kit).ok();
    let mut meta = kit.as_ref().map(|k| k.meta.clone()).unwrap_or_default();

    // The engine's own row for this test, which also names the id it wrote its rows under.
    let on_this_file = |row: &&Value| row["path"].as_str().map(Path::new) == Some(test.kit);
    let execution = array(&report["probe_executions"]).find(on_this_file);
    let engine_id = execution
        .and_then(|row| row["template"].as_str())
        .map(str::to_string)
        .or_else(|| kit.as_ref().map(Kit::id))
        .unwrap_or_else(|| test.template_id.to_string());
    let ours = |row: &Value| {
        ["template_id", "template", "hypothesis_id"]
            .iter()
            .find_map(|key| row[*key].as_str())
            .is_some_and(|id| id == engine_id || id == test.template_id)
    };

    let file = test
        .kit
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if identity::withdraw(&mut meta, &engine_id, &file, &binding.exposures).is_none() {
        identity::adopt_bound_claim(&mut meta, &engine_id, &file, &binding.exposures);
    }
    let header = |key: &str| {
        meta.get(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let claim = |key: &str| header(key).filter(|k| !binding.unreadable && is_claim_key(k));

    let found: Vec<&Value> = LEDGERS
        .iter()
        .flat_map(|ledger| array(&report[*ledger]))
        .filter(|row| ours(row))
        .collect();
    let rows: Vec<TriagedRow> = found
        .iter()
        .map(|r| TriagedRow::from_report_row(r))
        .collect();

    // Why part of the test did not run, if any of it did not.
    let mut failures: Vec<String> = ["template_errors", "request_failures"]
        .iter()
        .flat_map(|key| array(&report[*key]))
        .filter(|row| ours(row) || on_this_file(row))
        .filter_map(|row| row["reason"].as_str())
        .map(first_line)
        .collect();
    let stopped = report["hard_killed"] == true
        && execution.is_none_or(|row| array(&report["probe_executions"]).last() == Some(row));
    if stopped && test.refusal.is_none() {
        failures.push(HARD_KILL_REASON.into());
    }
    let incomplete = execution.is_some_and(|row| row["status"] == "incomplete");
    if incomplete {
        failures.extend(
            execution
                .and_then(|row| row["reason"].as_str())
                .map(first_line),
        );
    }
    let failed = !failures.is_empty() || incomplete || test.duplicated;
    let detail = match test.refusal {
        // A refusal is one line. More is a dead engine's output, which can carry anything.
        Some(reason) if test.execution_status == "skipped" => {
            let reason = reason.trim_end();
            if reason.contains('\n') {
                NO_REPORT_REASON.into()
            } else {
                format!("probe refused: {}", first_line(reason))
            }
        }
        _ => {
            failures.dedup();
            failures.join("; ")
        }
    };
    let decision = decide(test.execution_status, &rows, failed, &detail);

    // The audit lines of this test's requests and findings.
    let audit = session.and_then(|s| s.audit.as_ref());
    let lines: Vec<(usize, &Value)> = audit
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, row)| ours(row))
        .collect();
    let exchanged: Vec<usize> = lines
        .iter()
        .filter(|(_, row)| row["method"] != "TEMPLATE_START")
        .map(|(i, _)| i + 1)
        .collect();
    let exchange_ref = match (exchanged.first(), exchanged.last()) {
        (Some(first), Some(last)) => Some(format!("{AUDIT_LOG}#L{first}-L{last}")),
        _ => None,
    };
    // What reached the target: a request, a run of a program, or a call into an app.
    let sent = |row: &Value| {
        matches!(
            row["_event"].as_str(),
            Some(
                "request" | "cli_run" | "app_launch" | "app_evaluate" | "app_probe" | "app_storage"
            )
        ) && row["method"] != "TEMPLATE_START"
    };
    let requests = match audit {
        Some(_) => Some(lines.iter().filter(|(_, row)| sent(row)).count() as u64),
        None => (test.execution_status == "skipped").then_some(0),
    };
    let at = lines
        .iter()
        .filter_map(|(_, row)| row["ts"].as_f64())
        .fold(None, |latest: Option<f64>, ts| {
            Some(latest.map_or(ts, |l| l.max(ts)))
        })
        .and_then(|ts| DateTime::from_timestamp_micros((ts * 1e6) as i64))
        .unwrap_or_else(Utc::now);

    let said = |text: &str| {
        if text.trim().is_empty() {
            "the engine gave no reason".to_string()
        } else {
            text.to_string()
        }
    };
    let triage = decision.row.map(|i| TriageFacts {
        kind: rows[i].triage.clone(),
        proof_status: rows[i].proof_status.clone(),
        reason: said(&rows[i].reason),
        reason_kind: found[i]["reason_kind"]
            .as_str()
            .unwrap_or("unknown")
            .to_string(),
        vuln_class: rows[i].vuln_class.clone(),
        routed_from: rows[i].routed_from.clone(),
    });
    let (mut verdict, mut cause, mut reason) =
        (decision.verdict, decision.cause, said(&decision.reason));
    // A confirmation or refutation is only as good as the exchanges it can point at.
    if verdict != Verdict::Inconclusive && (exchange_ref.is_none() || requests.is_none()) {
        verdict = Verdict::Inconclusive;
        cause = Some(InconclusiveCause::Errored);
        reason = UNAUDITED_REASON.into();
    }

    VerdictRecord {
        schema: VERDICT_SCHEMA.into(),
        verdict,
        cause,
        reason: reason.clone(),
        template_id: test.template_id.to_string(),
        kit_sha256: std::fs::read(test.kit).ok().map(|b| sha256_hex(&b)),
        claim_key: claim("exposure_claim_key"),
        boundary_claim_key: claim("boundary_claim_key"),
        finding_id: header("bravos_finding_id")
            .or_else(|| identity::bound_finding_id(&meta, &binding.exposures)),
        commit: binding.commit.clone(),
        target: test.target.to_string(),
        target_digest: None,
        execution_status: test.execution_status.to_string(),
        evidence: VerdictEvidence {
            requests,
            exchange_ref,
            summary: reason,
        },
        triage,
        at,
        scan_id: scan_id.to_string(),
    }
}

/// Add `record`, keeping one per `(template_id, target)`: of two, the less certain of a
/// clean target wins (confirmed over inconclusive over refuted).
pub fn push(records: &mut Vec<VerdictRecord>, record: VerdictRecord) {
    let rank = |r: &VerdictRecord| match r.verdict {
        Verdict::Confirmed => 2,
        Verdict::Inconclusive => 1,
        Verdict::Refuted => 0,
    };
    match records
        .iter_mut()
        .find(|r| r.template_id == record.template_id && r.target == record.target)
    {
        Some(held) if rank(&record) > rank(held) => *held = record,
        Some(_) => {}
        None => records.push(record),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(reason: &str) -> VerdictRecord {
        let dir = tempfile::tempdir().unwrap();
        record(
            &Binding::load(dir.path(), None),
            None,
            &Test {
                template_id: "k",
                target: "http://127.0.0.1:1",
                kit: &dir.path().join("k.js"),
                execution_status: "skipped",
                refusal: Some(reason),
                duplicated: false,
            },
            "scan",
        )
    }

    #[test]
    fn a_dead_engines_output_never_reaches_a_record() {
        let record =
            refused("Traceback (most recent call last):\n  authorization: Bearer s3cret\n");
        assert_eq!(record.validate(), Vec::<String>::new());
        assert_eq!(record.reason, NO_REPORT_REASON);
        assert!(!serde_json::to_string(&record).unwrap().contains("s3cret"));
        assert_eq!(
            refused("needs 2 auth profiles, got 1\n").reason,
            "probe refused: needs 2 auth profiles, got 1"
        );
    }

    #[test]
    fn the_commit_is_the_operators_else_the_one_the_sarif_names() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("whitebox")).unwrap();
        let named = |ids: &[&str]| {
            let runs: Vec<Value> = ids
                .iter()
                .map(|id| serde_json::json!({"versionControlProvenance": [{"revisionId": id}]}))
                .collect();
            std::fs::write(
                dir.path().join("whitebox/findings.sarif"),
                serde_json::json!({ "runs": runs }).to_string(),
            )
            .unwrap();
            Binding::load(dir.path(), None).commit
        };
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        assert_eq!(named(&[&a.to_uppercase()]), Some(a.clone()));
        assert_eq!(named(&[&a, &b]), None, "two commits name neither");
        assert_eq!(named(&["main"]), None);
        assert_eq!(named(&[]), None);
        named(&[&a]);
        assert_eq!(Binding::load(dir.path(), Some(&b)).commit, Some(b));
    }
}
