# The verdict record (`cxg.verdict/v1`)

A verdict record says what one security test case showed about its flaw on one target:

| `verdict` | Meaning |
|---|---|
| `confirmed` | The flaw showed, and the engine's own check proved it. |
| `refuted` | The whole test ran and the flaw did not show. On every probe the engine saw the protection holding. |
| `inconclusive` | Neither could be shown. `cause` says why. |

This page is the contract. The record belongs to cxg's own output: it is for anyone who
reads cxg's results, for example GuardLink's scan ingest, a CI gate or a dashboard. It is
fixed at v1 and may only gain fields. Removing or renaming a field, or changing what a value
means, needs a new schema (`cxg.verdict/v2`) written beside this one.

The types are `src/verdict_record.rs` (Rust) and `pentest/verdicts.py` (Python). Both
implement the mapping below as `decide`, and both check a record against this page as
`validate` / `validate_record`.

`bravos-cxg scan` writes the records as the top-level `verdicts[]` array of its JSON output,
for both engines. One assembler (`src/verdict_emit.rs`) reads what either engine left in
`report.json` and `audit.jsonl`. The csv, markdown, sarif and html outputs do not carry them.
Pass `--commit <sha>` (40 hex digits) to name the commit under test.

## Which tests get a record

Each security test case the probe engine runs (a kit run by `scan --templates`, on the
native runtime or the Python engine) gets **one record per target**, whatever its outcome.
That includes a test cxg refused to run, and one `--passive` or `--safe`
left out. Within one document, `template_id` and `target` identify a record.

A detection template that runs outside the probe engine gets no record. Its result is the
template's own claim, and nothing checks it independently (see "When `confirmed` is
allowed"). It keeps its `executions[]` row and its `findings[]`.

## The record

```json
{
  "schema": "cxg.verdict/v1",
  "verdict": "refuted",
  "cause": null,
  "reason": "engine observed the same request succeed as alice and be refused as bob",
  "template_id": "orders-idor-get",
  "kit_sha256": "9f2c4e0b7a1d3c5e8f6a2b4d0c1e3f5a7b9d2c4e6f8a0b1c3d5e7f9a2b4c6d8e",
  "claim_key": "033054ec09734a263e1e9b76c4168f19d05ed395f5cce0339b748a57fcae4a0a:0",
  "boundary_claim_key": null,
  "finding_id": null,
  "commit": "4b342e6a1c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f",
  "target": "http://127.0.0.1:8080",
  "target_digest": null,
  "execution_status": "refuted",
  "evidence": {
    "requests": 4,
    "exchange_ref": "audit.jsonl#L12-L19",
    "summary": "engine observed the same request succeed as alice and be refused as bob"
  },
  "triage": {
    "kind": "refuted",
    "proof_status": "proven",
    "reason": "engine observed the same request succeed as alice and be refused as bob",
    "reason_kind": "payload",
    "vuln_class": "idor",
    "routed_from": null
  },
  "at": "2027-01-20T14:02:00Z",
  "scan_id": "5d0f3a52-8a61-4d3e-9b1c-2f4e6a8c0d1e"
}
```

| Field | Value |
|---|---|
| `schema` | Always `cxg.verdict/v1`. |
| `verdict` | `confirmed`, `refuted` or `inconclusive`. |
| `cause` | `null` for `confirmed` and `refuted`. For `inconclusive`, one of the causes below, never `null`. |
| `reason` | Why, in cxg's words. Never empty. Technical text for a reader of the report, not screen copy: a screen builds its words from `verdict` and `cause`. |
| `template_id` | The test's template id. |
| `kit_sha256` | SHA-256 of the kit file as it ran, 64 lowercase hex digits. `null` only when cxg could not read the file. |
| `claim_key` | The threat-model exposure the test is bound to (`<64 hex>:<n>`), after cxg's identity check (`identity_withdrawn` in `report.json`). `null` when the test carries none or cxg withdrew it. It is the test's own key, so a routed finding (below) never changes it. |
| `boundary_claim_key` | The same for a threat-model boundary the test was written from. GuardLink's scan ingest joins on `claim_key` only. |
| `finding_id` | The stable id of the code-scan finding the test was written for, from the kit's finding-id header (`@bravos_finding_id`) or the SARIF result the kit is bound to (its `partialFingerprints["bravosFinding/v1"]`). cxg copies it verbatim and never parses it. `null` when there is none. |
| `commit` | The commit the target was built from, 40 lowercase hex digits: `--commit`, else the `revisionId` of `<codebase>/whitebox/findings.sarif`. `null` when cxg was not told. A verdict is about this commit only and says nothing about any other. |
| `target` | The target the test ran against, as given to cxg. |
| `target_digest` | `sha256:<64 hex>` of what served the target, for example an image digest. `null` means unknown, never "none": cxg has no source for it yet. |
| `execution_status` | The same test's `executions[].status`, so the two can be read side by side. They can differ; see the mapping. |
| `evidence` | What the record keeps of the exchanges; see "Evidence". |
| `triage` | The triage of the finding row that decided, copied from `report.json`: `kind`, `proof_status`, `reason`, `reason_kind`, `vuln_class`, `routed_from` (that row's `oracle_routed_from`). `null` when no row decided. |
| `at` | When the test finished, RFC 3339 in UTC with a `Z` suffix. |
| `scan_id` | The `scan_id` of the document the record sits in, so a record always leads back to its run. |

## The mapping

The probe engine triages every finding a test reports. It writes one row per finding into
the session's `report.json`, in one of four lists by the row's `triage` kind:

| `triage` kind | List in `report.json` | `proof_status` it can carry |
|---|---|---|
| `confirmed` | `confirmed_findings` | `proven` |
| `refuted` | `mitigation_verifications` | `proven` |
| `inconclusive_refusal` | `inconclusive_refusal` | any |
| `ambiguous` | `ambiguous` | any |

`decide` takes the test's `executions[].status`, the test's rows in report order, whether the
engine recorded a kit error or a failed request for the test (`failed`), and the execution's
reason. The first rule that applies wins:

1. **`confirmed`** when some row has `triage` `confirmed` **and** `proof_status` `proven`, and
   the engine did not route that row to another class. The first such row decides.
2. **`refuted`** when there is at least one row, **every** row has `triage` `refuted` **and**
   `proof_status` `proven`, and nothing in the test `failed`. The first row decides.
3. **`inconclusive`, `partial`** when some row is a proven refutation but rule 2 did not
   hold: other probes did not show the protection, or part of the test failed.
4. **`inconclusive`, `refusal`** when some row is `inconclusive_refusal`: the target refused,
   and the engine could not show the refusal was the protection. A missing control, a
   session that was not proven live, or HTTP interference all land here.
5. **`inconclusive`, `unproven`** when the test reported rows and none of the rules above
   applies. This includes a confirmation the engine did not prove (`unverified`, or
   `unsupported` because cxg has no check for the class), and a row the engine routed to
   another class (below).
6. With **no rows**:
   - execution status `skipped`: **`inconclusive`, `not_run`**, with the execution's
     reason (refused before dispatch, not enough auth profiles, and so on);
   - `failed`, or execution status `timed-out`: **`inconclusive`, `errored`**, with the
     execution's reason;
   - otherwise: **`inconclusive`, `no_result`**. The test ran and reported nothing, and a test
     that reports nothing has not shown the flaw is absent.

Once rows exist, the execution status does not change the verdict. So `executions[].status`
and `verdict` differ in these cases, all on purpose:

| `executions[].status` | `verdict` | Why |
|---|---|---|
| `refuted` | `inconclusive` (`partial`) | `executions[]` counts a test refuted when any row was. A verdict needs every row, and the whole test. |
| `errored` | `inconclusive` (`refusal`, `unproven`, `no_result`) | The probe engine reports every unsettled outcome as `errored`. The verdict's cause tells them apart. |
| `confirmed` | `inconclusive` (`unproven`) | Only for a routed confirmation: the engine proved a flaw, but not the one the test was written for. |

An execution status this page does not name (a later `inconclusive`, for example) follows the
same rules: with rows the rows decide, and without them it gives `no_result`.

### Routed findings

A kit declares the class it tests. When one of the engine's own checks fires for a
different class at the same endpoint, triage confirms that other class and records the
declared one in `oracle_routed_from`. The engine also withdraws the row's identity
(`claim_key` and the rest move to `original_claim`). That row is a real confirmed finding
and stays in `confirmed_findings` and `findings[]`. **It does not confirm the test's own
flaw**, so it never makes the verdict `confirmed`. Its probe tested something else, so it
also stops the test from being `refuted`. On its own it gives `inconclusive`, `unproven`, with
a reason that names both classes. Beside a proven refutation it gives `partial` (rule 3).

## When `confirmed` is allowed

A kit's own word never confirms. A `confirmed: true` flag or an `outcome: "confirmed"` in
its evidence is only a claim. Triage then runs a separate check of its own for the declared
class, over what cxg itself sent and received. `proof_status` records how that went:

| `proof_status` | Meaning | Allows `confirmed`? |
|---|---|---|
| `proven` | The engine observed a signal that fits the class. | Yes |
| `unverified` | The probe ran, but the engine saw no such signal. | No |
| `unsupported` | cxg has no check for the class. | No |

Only `proven` allows `confirmed`. The same holds for `refuted`: a refutation stands only when
the engine observed the protection itself, not when the target merely refused. Examples are
the same request served to an entitled identity and refused to the attacker, a filtered list
that no longer carries another identity's records, or the kit's stated control checked
against cxg's own traffic. `decide` checks `proof_status` as well as the triage kind, so the
verdict does not rest on one field alone.

### What cxg can refute today

Each way the engine observes a protection is an access-control observation: a paired
control, an anonymous read, a filtered list or a kit's stated control. So today only an
access-control test (a cross-identity read, missing authentication, a filtered list) can be
`refuted`. An injection-class test (SQL injection, XSS, SSRF, command injection and the rest)
on a fixed target gives `inconclusive`, with cause `refusal` or `unproven`. Not seeing the
flaw is not the same as the engine seeing a protection. A program-target class (a crash, a
hang, memory safety) is never refuted by its kit either. If triage gains a new way to prove a
protection, it reaches the record through `proof_status`, and this contract does not change.

## Evidence

Every record keeps:

- `evidence.summary`: what the engine saw, in words. For `confirmed` and `refuted` it is the
  deciding row's reason. For `inconclusive` it is `reason`.
- `evidence.requests`: how many requests cxg's audit log recorded for this test on this
  target, or `null` when the count is unknown. For a program or an app target, each run or
  call cxg made counts as a request.
- `evidence.exchange_ref`: `<audit log>#L<first>-L<last>`, the lines of this test's
  requests and findings in the audit log. The path is relative to the target's probe session
  directory, which the JSON output lists under `probe_results.sessions[]`. It is `null`
  when the audit log holds no line for this test, as for a test cxg did not run.

**A `confirmed` or `refuted` record must carry `exchange_ref` and `requests`.** Those audit
lines are the proof. For a refutation they are the negative evidence: the entitled request
that succeeded and the attacker's request that was refused, or the oracle's reads. Together
with `triage`, `kit_sha256`, `commit`, `target` and `at`, they let someone run the same test
again on the next commit and compare.

The record itself never holds a request or response body, a header, a cookie, a token or a
password. Those stay in the audit log in the session directory, under the controls that
already apply there. A consumer that needs the exchange follows `exchange_ref`.

## Causes of an inconclusive verdict

| `cause` | The test | What would settle it |
|---|---|---|
| `not_run` | was not run by cxg | Whatever `reason` names: a missing auth profile, a scope refusal, a kit that failed its checks. |
| `errored` | started and stopped before a result | Fix the error in `reason` and run it again. |
| `no_result` | ran and reported nothing | A kit that reports what it saw, including a refusal. |
| `refusal` | was refused, and the refusal was not shown to be the protection | An entitled identity the same request succeeds for, or a session proven live. |
| `partial` | showed the protection on some probes only, or did not run in full | Every probe showing it, in a run with no failures. |
| `unproven` | reported something the engine could not prove | An engine check for the class, or a kit that produces the signal the check reads. |

## An inconclusive record

```json
{
  "schema": "cxg.verdict/v1",
  "verdict": "inconclusive",
  "cause": "not_run",
  "reason": "probe refused: needs 2 auth profiles, got 1",
  "template_id": "orders-idor-get",
  "kit_sha256": "9f2c4e0b7a1d3c5e8f6a2b4d0c1e3f5a7b9d2c4e6f8a0b1c3d5e7f9a2b4c6d8e",
  "claim_key": "033054ec09734a263e1e9b76c4168f19d05ed395f5cce0339b748a57fcae4a0a:0",
  "boundary_claim_key": null,
  "finding_id": null,
  "commit": null,
  "target": "http://127.0.0.1:8080",
  "target_digest": null,
  "execution_status": "skipped",
  "evidence": {
    "requests": 0,
    "exchange_ref": null,
    "summary": "probe refused: needs 2 auth profiles, got 1"
  },
  "triage": null,
  "at": "2027-01-20T14:02:00Z",
  "scan_id": "5d0f3a52-8a61-4d3e-9b1c-2f4e6a8c0d1e"
}
```

## Keeping the two engines in step

`tests/fixtures/verdict-record/generate.py` runs the Python `decide` over every input shape it
distinguishes and writes `vectors.json`. `tests/verdict_record.rs` replays them through the
Rust `decide`, and `pentest/tests/test_verdict_record.py` fails when the file is not what the
Python code writes today. Both suites also check every JSON example on this page against
`validate`. After changing the mapping on either side, rerun:

```sh
python3 -I tests/fixtures/verdict-record/generate.py
```
