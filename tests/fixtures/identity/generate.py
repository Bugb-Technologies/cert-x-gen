"""Parity vectors for the native runtime's exposure identity check (src/kit_runtime/identity.rs).

Each case is one SARIF document read by pentest/guardlink.py parse_sarif and one kit's headers
put to pentest/js_generator.py drop_unverifiable_exposure_identity. Regenerate after changing
either:

    python3 tests/fixtures/identity/generate.py
"""
import json, os, sys, tempfile
from pathlib import Path
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "pentest"))
from guardlink import parse_sarif  # noqa: E402
from js_generator import drop_unverifiable_exposure_identity  # noqa: E402


def result(rule="guardlink/unmitigated-exposure", uri="src/app.py", line=10, props=None, pf=None,
           locations=True):
    r = {"ruleId": rule, "properties": {"asset": "#api", "threat": "#sqli"} if props is None else props}
    if pf is not None:
        r["partialFingerprints"] = pf
    if locations:
        r["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                                "region": {"startLine": line}}}]
    return r


def doc(*results):
    return {"version": "2.1.0", "runs": [{"results": list(results)}]}


SARIFS = [
    {"runs": []},
    doc(result(props={"asset": "#api", "threat": "#sqli", "threatId": "T1"})),
    doc(result()),
    doc(result(pf={"guardlink/threatId": "T1"})),
    doc(result(rule="guardlink/boundary-claim", props={"threatId": "T1"}),
        result(rule="guardlink/parse-error"), result(rule="guardlink/dangling-ref"),
        result(rule="guardlink/agent-reach", props={"asset": "#api", "threat": "#sqli", "threatId": "T1"})),
    doc(result(rule="bravos-exposes-x", props={"guardlink_asset": "#api", "guardlink_threat": "#sqli"})),
    doc(result(rule="guardlink/mitigated-exposure"), result(rule="guardlink/confirmed-exploitable", line=20)),
    doc(result(line="10")),
    doc(result(line=10.0)),
    doc(result(uri="src\\app.py")),
    doc(result(uri=" src/app.py ")),
    doc(result(props={"asset": "", "threat": "", "threatId": ""})),
    doc(result(props={"asset": "#api", "threat": "#sqli", "threatId": 7})),
    doc(result(props={"asset": "#api", "threat": "#xss", "threatId": "T2"}),
        result(uri="src/other.py", line=3, props={"asset": "#db", "threat": "#sqli", "threatId": "T1"})),
    doc(result(props=None, locations=False) | {"properties": {}}),
    doc(result(rule="guardlink/unmitigated-critical", line=True)),
    doc(result(props={"asset": "#api", "guardlink_asset": "#gl", "threat": "#sqli"})),
    doc(result(props={"asset": ["#api"], "threat": "#sqli"})),
]

STAMPS = [
    {},
    {"exposure_file": "src/app.py", "exposure_line": "10", "exposure_asset": "#api",
     "exposure_threat": "#sqli", "threat_id": "T1", "exposure_claim_key": "ck"},
    {"exposure_file": "src/app.py"},
    {"exposure_file": "src\\app.py", "exposure_line": "10"},
    {"exposure_line": "10"},
    {"exposure_line": "+10"},
    {"exposure_line": "1_0"},
    {"exposure_line": "x", "exposure_asset": "#api"},
    {"exposure_asset": "#api", "exposure_claim_key": "ck"},
    {"exposure_asset": "#gl"},
    {"exposure_threat": "#xss", "threat_id": "T1"},
    {"exposure_file": "src/other.py", "exposure_threat": "#sqli"},
    {"threat_id": "T1"},
    {"threat_id": "T9", "exposure_claim_key": "ck"},
    {"threat_id": "7"},
    {"exposure_file": "", "threat_id": "T1"},
    {"exposure_claim_key": "ck"},
    {"exposure_line": "3", "exposure_file": "src/other.py", "exposure_asset": "#db"},
]


def main():
    cases = []
    with tempfile.TemporaryDirectory() as tmp:
        for si, sarif in enumerate(SARIFS):
            path = Path(tmp) / f"s{si}.sarif"
            path.write_text(json.dumps(sarif))
            for ki, stamp in enumerate(STAMPS):
                hyps = parse_sarif(path)
                tpl = SimpleNamespace(meta=dict(stamp, id="kit-a"), id="kit-a",
                                      path=Path("/staged/kit-a.js"))
                withdrawn = drop_unverifiable_exposure_identity([tpl], hyps)
                cases.append({"sarif": si, "stamp": ki, "withdrawn": withdrawn,
                              "meta_after": {k: v for k, v in tpl.meta.items() if k != "id"}})
    out = {"sarifs": SARIFS, "stamps": STAMPS, "cases": cases}
    dest = Path(__file__).with_name("vectors.json")
    dest.write_text(json.dumps(out, indent=1) + "\n")
    print(f"{len(cases)} cases, {sum(1 for c in cases if c['withdrawn'])} withdrawals -> {dest}")


if __name__ == "__main__":
    main()
