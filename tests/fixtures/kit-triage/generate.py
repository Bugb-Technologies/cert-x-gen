"""Write vectors.json: findings and contexts run through pentest/mutator.classify.

Run from the repository root: python3 tests/fixtures/kit-triage/generate.py
The Rust port (src/kit_runtime/triage.rs) is held to these answers by
tests/kit_triage_parity.rs. Rerun after changing mutator.py."""
import copy, itertools, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "pentest"))
import mutator  # noqa: E402

evidences = [
    {}, {"outcome": "refuted", "status": 403}, {"outcome": "refuted", "status": 200},
    {"outcome": "confirmed", "status": 200}, {"outcome": "unevaluated"}, {"status": 401},
    {"status": 404}, {"status": 500}, {"unreachable": True}, {"blocked": True, "blocked_reason": "scope"},
    {"grpc_status": 7}, {"grpc_status": 14}, {"grpc_status": 0}, {"transport_error": "reset"},
    {"outcome": "Refuted ", "benign_status": 403}, {"dispatch_failed": True},
    {"note": "re-run with an unprivileged account"},
]
classes = ["idor", "sqli", "unknown", "missing_authentication"]
controls = [None, {"control": "alice", "attacker": "bob", "control_status": 200, "attacker_status": 403,
                   "method": "GET", "url": "http://t/x", "request_key": "k"}]
liveness = [[], ["bob"]]
interference = [[], [{"url": "http://t/x", "status": 429, "response_class": "app",
                      "response_reason": "", "rate_limited": True}]]
routes = [None, {"level": "public", "basis": "explicit_public"}, {"level": "authenticated", "basis": "graph"}]

vectors = []
reasons: list = []


def reason_index(text):
    if text not in reasons:
        reasons.append(text)
    return reasons.index(text)

for (ei, ev), vc, confirmed, (ci, ctl), (li, live), (ii, intf), (ri, route) in itertools.product(
        enumerate(evidences), classes, [False, True], enumerate(controls), enumerate(liveness),
        enumerate(interference), enumerate(routes)):
    if intf and (ctl or live or route):
        continue  # interference short-circuits everything after it
    finding = {"id": "f", "vuln_class": vc, "confirmed": confirmed, "endpoint": "GET /x",
               "description": "d", "evidence": copy.deepcopy(ev)}
    v = mutator.classify(finding, route_access=route, refusal_control=ctl,
                         session_liveness=live, http_interference=intf)
    # [evidence, vuln_class, confirmed, control, liveness, interference, route] indices, then
    # [kind, reason index, reason_kind, proof_status]
    vectors.append([ei, vc, confirmed, ci, li, ii, ri,
                    v.kind, reason_index(v.reason), v.reason_kind, str(v.proof_status)])

rev = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
out = {"source": "pentest/mutator.py classify", "generated_at_commit": rev,
       "finding": {"id": "f", "endpoint": "GET /x", "description": "d"},
       "evidences": evidences, "controls": controls, "liveness": liveness,
       "interference": interference, "routes": routes, "reasons": reasons, "vectors": vectors}
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json"), "w") as fh:
    json.dump(out, fh, separators=(",", ":"), sort_keys=True)
print(len(vectors), "vectors")
