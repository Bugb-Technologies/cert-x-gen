"""Write vectors.json: every input shape `verdicts.decide` distinguishes, with its answer.

`tests/verdict_record.rs` replays them through `src/verdict_record.rs`, and
`pentest/tests/test_verdict_record.py` checks this file is what the Python code writes
today. Rerun after changing either side:

    python3 -I tests/fixtures/verdict-record/generate.py
"""
import itertools
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "pentest"))

from verdicts import decide  # noqa: E402

STATUSES = ["confirmed", "refuted", "errored", "skipped", "timed-out", "inconclusive"]
DETAILS = ["", "probe refused: needs 2 auth profiles"]
KINDS = ["confirmed", "refuted", "inconclusive_refusal", "ambiguous"]
PROOFS = ["proven", "unverified", "unsupported"]


def palette():
    rows = []
    for kind, proof in itertools.product(KINDS, PROOFS):
        rows.append({"triage": kind, "proof_status": proof,
                     "triage_reason": f"{kind} reason ({proof})",
                     "oracle_routed_from": None, "vuln_class": "idor"})
    # Only a confirmation is ever routed: the engine relabels a finding when a fired
    # oracle proved a class other than the declared one.
    for proof in PROOFS:
        rows.append({"triage": "confirmed", "proof_status": proof,
                     "triage_reason": f"routed reason ({proof})",
                     "oracle_routed_from": "sql_injection", "vuln_class": "xss"})
    return rows


def build():
    rows = palette()
    sets = [(i,) for i in range(len(rows))] + list(
        itertools.product(range(len(rows)), repeat=2))
    # The execution status and its detail decide only when no row does, so every status
    # is crossed with the empty set, and two statuses with the rest to show they do not
    # change a decision a row made.
    cases = [(s, f, d, ()) for s, f, d in itertools.product(STATUSES, (False, True), DETAILS)]
    cases += [(s, f, "", p) for s, f, p in itertools.product(
        ("refuted", "errored"), (False, True), sets)]
    reasons, vectors = [], []
    for status, failed, detail, picked in cases:
        d = decide(status, [rows[i] for i in picked], failed=failed, detail=detail)
        if d.reason not in reasons:
            reasons.append(d.reason)
        vectors.append([status, failed, detail, list(picked), d.verdict.value,
                        d.cause.value if d.cause else None, reasons.index(d.reason), d.row])
    return {"rows": rows, "reasons": reasons, "vectors": vectors}


def render():
    return json.dumps(build(), indent=None, separators=(",", ":")).replace("],[", "],\n[") + "\n"


if __name__ == "__main__":
    (HERE / "vectors.json").write_text(render())
