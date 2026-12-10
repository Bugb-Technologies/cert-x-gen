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
# The cross-identity overlap proof reads the engine's own stamps: who was routed, and which
# claimed identifiers each routed identity's received bodies held.
A = {"profile": "alice", "label": "", "tier": 1, "index": 0}
B = {"profile": "bob", "label": "", "tier": 0, "index": 1}
SEEN_BOTH = {"by_identity": {"alice": ["order-7781"], "bob": ["order-7781"]}}
evidences += [
    {"outcome": "confirmed", "cross_identity_overlap": ["order-7781"], "_cxg_actors": [A],
     "_cxg_overlap_observed": SEEN_BOTH},
    {"outcome": "confirmed", "_cxg_actors": [A, B]},
    {"outcome": "confirmed", "cross_identity_overlap": ["order-7781"], "_cxg_actors": [A, B],
     "_cxg_overlap_observed": SEEN_BOTH},
    {"cross_identity_overlap": ["order-7781", "x"], "_cxg_actors": [A, B, A],
     "_cxg_overlap_observed": SEEN_BOTH},
    {"outcome": "confirmed", "cross_identity_overlap": ["order-7781"], "_cxg_actors": [A, B],
     "_cxg_overlap_observed": {"by_identity": {"alice": ["order-7781"]}}},
    {"outcome": "confirmed", "raw": {"cross_identity_overlap": {"order-7781": "victim's"}},
     "_cxg_actors": [A, B], "_cxg_overlap_observed": SEEN_BOTH},
    {"outcome": "confirmed", "cross_identity_overlap": ["order-7781"], "_cxg_actors": [A, B],
     "_cxg_overlap_observed": {"by_identity": {"alice": ["order-7781"], "carol": ["order-7781"]}}},
    {"outcome": "confirmed", "cross_identity_overlap": "order-7781", "_cxg_actors": [A, B],
     "_cxg_overlap_observed": SEEN_BOTH},
    {"outcome": "confirmed", "cross_identity_overlap": [7031, True, None, " o'k "],
     "_cxg_actors": [A, B],
     "_cxg_overlap_observed": {"by_identity": {"alice": ["7031", "o'k"], "bob": ["o'k"]}}},
    # The missing-authentication record the engine stamps from its own guest/control pair.
    {"outcome": "confirmed", "_cxg_missing_authn": {"verdict": "confirmed", "reason": "engine saw it"}},
    {"outcome": "confirmed", "_cxg_missing_authn": {"verdict": "refuted", "reason": "401"}},
    {"_cxg_missing_authn": {"verdict": "confirmed", "reason": "r"}, "status": 200},
    # auth_api's second arm: a credential cxg decoded for a different identity.
    {"outcome": "confirmed", "cross_identity_overlap": ["email:carol@example.com"],
     "_cxg_actors": [B], "_cxg_overlap_observed": {"by_identity": {"bob": ["email:carol@example.com"]}},
     "_cxg_credential_ids": {"bob": ["bob@example.com"], "carol": ["carol@example.com"]}},
    {"outcome": "confirmed", "cross_identity_overlap": ["bob@example.com"],
     "_cxg_actors": [B], "_cxg_overlap_observed": {"by_identity": {"bob": ["bob@example.com"]}},
     "_cxg_credential_ids": {"bob": ["bob@example.com"]}},
    {"outcome": "confirmed", "cross_identity_overlap": ["order-7781"], "_cxg_actors": []},
]
# The SQL-injection oracles' own records, as the engine stamps them.
import sqli_oracle as so  # noqa: E402
FAST = [10, 12, 11, 9, 10, 13, 11]
SLOW = [3010, 3012, 3008, 3011, 3009, 3015, 3010]
TIMING_OK = so.evaluate_timing({"baseline": FAST, "control": FAST, "inject": SLOW})
TIMING_NO = so.evaluate_timing({"baseline": FAST, "control": FAST, "inject": FAST})
EXTRACT_OK = so.evaluate_extraction("x 42 y", "x y", marker="42", request_fingerprint="GET /a?q=6*7")
EXTRACT_REFLECTED = so.evaluate_extraction("42", "", marker="42", request_fingerprint="GET /a?q=42")
BOOL_OK = so.evaluate_boolean(["rows: 3"] * 3, ["rows: 0"] * 3, true_condition="5=5",
                              false_condition="5=6", operands=(5, 6))
UNSUPPORTED = {"oracle": "time_blind", "observed": False, "unsupported": True,
               "reason": "the timing oracle could not sample the inject arm: scope"}
evidences += [
    {"outcome": "confirmed", "_cxg_sqli_timing": [TIMING_OK]},
    {"outcome": "confirmed", "_cxg_sqli_timing": TIMING_NO},
    {"outcome": "confirmed", "_cxg_sqli_extract": [EXTRACT_OK]},
    {"outcome": "confirmed", "_cxg_sqli_extract": [EXTRACT_REFLECTED]},
    {"outcome": "confirmed", "_cxg_sqli_boolean": [BOOL_OK]},
    {"outcome": "confirmed", "_cxg_sqli_timing": [UNSUPPORTED],
     "_cxg_sqli_boolean": [{"oracle": "boolean_blind", "unsupported": True}]},
    {"outcome": "confirmed", "_cxg_sqli_timing": [UNSUPPORTED, TIMING_NO]},
    {"outcome": "confirmed", "oast": {"source": "cxg-oast-poll", "interaction_count": 2}},
    {"_cxg_sqli_boolean": [dict(BOOL_OK, samples=1)], "status": 200},
]
classes = ["idor", "records_api", "auth_api", "sqli", "unknown", "missing_authentication",
           "metrics_endpoint", "sql_injection"]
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
                    v.kind, reason_index(v.reason), v.reason_kind, str(v.proof_status),
                    finding.get("vuln_class"), finding.get("oracle_routed_from")])

# The missing-authentication oracle, compared directly.
import missing_authn_oracle as mao  # noqa: E402
J = {"content-type": "application/json"}
def r(status, body="", headers=None, **kw):
    return {"status": status, "body_text": body, "headers": headers if headers is not None else J, **kw}
DATA = '{"data": {"items": [{"id": 1, "name": "x"}]}}'
METRICS = "# HELP up x\n# TYPE up gauge\nup 1\nhttp_requests_total{code=\"200\"} 1027 1395066363000\n"
oracle_cases = [
    (r(200, DATA), r(200, DATA), False, "http://t/api/x"),
    (r(401, ""), r(200, DATA), False, "http://t/api/x"),
    (r(403, "{}"), r(200, DATA), False, "http://t/api/x"),
    (r(302, "", {"location": "/login?next=/api/x"}), r(200, DATA), False, "http://t/api/x"),
    (r(302, "", {"Location": "https://evil.test/login"}), r(200, DATA), False, "http://t/api/x"),
    (r(302, "", {"location": "http://u:p@t/login"}), r(200, DATA), False, "http://t/api/x"),
    (r(200, '{"data": {"items": []}}'), r(200, DATA), False, "http://t/api/x"),
    (r(200, DATA), r(200, '{"error": "nope"}'), False, "http://t/api/x"),
    (r(200, '{"message": "Please log in"}'), r(200, '{"message": "Please log in"}'), False, "http://t/x"),
    (r(200, '{"status": 401, "x": 1}'), r(200, '{"status": 401, "x": 1}'), False, "http://t/x"),
    (r(200, '{"pageProps": {"a": 1}}'), r(200, '{"pageProps": {"a": 1}}'), False, "http://t/x"),
    (r(200, '{"results": [1, 2]}'), r(200, '{"results": [1, 2]}'), False, "http://t/x"),
    (r(200, '{"a": {"b": null}}'), r(200, '{"a": {"b": null}}'), False, "http://t/x"),
    (r(200, '[{"k": "v"}]', {"content-type": "application/vnd.api+json"}),
     r(200, '[{"k": "v"}]', {"content-type": "application/vnd.api+json"}), False, "http://t/x"),
    (r(200, '{"k": "v"}', {"content-type": "application/problem+json"}),
     r(200, '{"k": "v"}', {"content-type": "application/problem+json"}), False, "http://t/x"),
    (r(200, DATA, {"content-type": "text/html"}), r(200, DATA), False, "http://t/x"),
    (r(429, ""), r(200, DATA), False, "http://t/x"),
    (r(200, DATA), r(503, DATA), False, "http://t/x"),
    (r(200, DATA, rate_limited=True), r(200, DATA), False, "http://t/x"),
    (r(200, DATA, response_class="edge"), r(200, DATA), False, "http://t/x"),
    ({"blocked": True}, r(200, DATA), False, "http://t/x"),
    ({"error": "reset"}, r(200, DATA), False, "http://t/x"),
    (r(200, '{"data": {"items": [{"id": 2}]}}'), r(200, DATA), False, "http://t/x"),
    (r(200, METRICS, {"content-type": "text/plain; version=0.0.4"}),
     r(200, METRICS, {"content-type": "text/plain; version=0.0.4"}), True, "http://t/metrics"),
    (r(200, "# HELP only\n", {"content-type": "text/plain"}),
     r(200, "# HELP only\n", {"content-type": "text/plain"}), True, "http://t/metrics"),
    (r(200, METRICS, {"content-type": "application/json"}),
     r(200, METRICS, {"content-type": "application/json"}), True, "http://t/metrics"),
    (r(True, DATA), r(200, DATA), False, "http://t/x"),
    (r(200, '{"ok": false, "v": 1}'), r(200, '{"ok": false, "v": 1}'), False, "http://t/x"),
    (r(200, '{"data": {"records": [{"z": 0}]}}'), r(200, '{"data": {"records": [{"z": 0}]}}'), False, "http://t/x"),
]
oracle_vectors = [[g, c, m, u, mao.evaluate(g, c, metrics=m, resource_url=u)]
                  for g, c, m, u in oracle_cases]

# The identifier matcher the engine stamps with, compared directly.
order = '{"orders": [{"id": "order-7781", "owner": "bob"}], "n": 7031, "path": "acme\\/x"}'
bodies = [order, "plain text order-7781 here", "bobby@example.com", '"order-7781"',
          '{"machine_id": "a"}', "x" * 3 + " ann ual", "", "[1.0, 2]"]
idents = ["order-7781", "bob", "id:order-7781", "email:bob", "7031", "id:7031", "acme/x",
          "machine_id", "ann", "xxx", "1.0", "sha256:" + "a" * 64, "A" * 64, "sha256:zz", "o"]
matches = [[i, b, mutator.identifier_in_body(ident, body)]
           for i, ident in enumerate(idents) for b, body in enumerate(bodies)]
digest_matches = [[ident, sha, mutator.identifier_in_body(ident, "body", body_sha256=sha)]
                  for ident in ["a" * 64, "A" * 64, "sha256:" + "a" * 64, "order-7781"]
                  for sha in [None, "a" * 64, "b" * 64]]
identifier_inputs = [None, "order-7781", ["a", " a ", "", 7, 7.0, 2.5, True, None, {"x": 1}],
                     {" k2": 2, "k1": 1}, [], 3]
identifier_outputs = [mutator.overlap_identifiers(x) for x in identifier_inputs]

# The SQL-injection oracles' decisions, compared directly.
timing_cases = [
    {"baseline": FAST, "control": FAST, "inject": SLOW},
    {"baseline": FAST, "control": FAST, "inject": FAST},
    {"baseline": FAST, "control": SLOW, "inject": SLOW},
    {"baseline": FAST, "control": FAST, "inject": [10, 3000, 3000, 3000, 3000, 3000, 3000]},
    {"baseline": [1, 2], "control": [1.5, 2.5], "inject": [1600, 1601.5, 1602]},
    {"baseline": [], "control": FAST, "inject": SLOW},
    {"baseline": [5], "control": [5], "inject": [1505]},
    {"baseline": [0.5, 1.5, 2.5, 3.5], "control": [0, 0], "inject": [1502.5, 1503.5]},
]
timing_vectors = [[a, so.evaluate_timing(a)] for a in timing_cases]
extract_cases = [("x 42 y", "x y", "42", "GET /a?q=6*7"), ("42", "", "42", "GET /a?q=42"),
                 ("42", "42", "42", ""), ("nothing", "", "42", ""), ("a", "b", "", ""),
                 ("it's 7", "", "it's", "")]
extract_vectors = [[c, so.evaluate_extraction(c[0], c[1], marker=c[2], request_fingerprint=c[3])]
                   for c in extract_cases]
boolean_cases = [
    (["rows: 3"] * 3, ["rows: 0"] * 3, "5=5", "5=6", [5, 6]),
    (["q=5=5"] * 3, ["q=5=6"] * 3, "5=5", "5=6", [5, 6]),
    (["a", "a", "b"], ["c"] * 3, "5=5", "5=6", [5, 6]),
    (["same"] * 3, ["same"] * 3, "5=5", "5=6", [5, 6]),
    ([], ["x"], "5=5", "5=6", [5, 6]),
    (["é ok"] * 2, ["x"] * 3, "", "", []),
    (["a"], ["b", "c"], "1=1", "1=2", [1, 2]),
]
boolean_vectors = [[list(c), so.evaluate_boolean(c[0], c[1], true_condition=c[2],
                                                 false_condition=c[3], operands=c[4])]
                   for c in boolean_cases]

# Which finding an engine oracle measurement binds to, compared directly.
import js_engine  # noqa: E402
eng = object.__new__(js_engine.JsEngine)
eng.target = "http://t:8080"
bind_findings = [
    {"endpoint": "GET /search"}, {"endpoint": "/search"}, {"endpoint": "POST /search"},
    {"endpoint": "/search", "method": "get"}, {"endpoint": "/api/order/{id}"},
    {"endpoint": "/api/order/:id"}, {"endpoint": "/api/order/<int:id>"},
    {"endpoint": "/search?q=x"}, {"endpoint": "/search?q=a+b&z"}, {"endpoint": "search"},
    {"endpoint": "http://t:8080/search"}, {"endpoint": "http://other/search"},
    {"endpoint": "/caf%C3%A9"}, {"endpoint": "/bad%C3"}, {"endpoint": ""},
    {"endpoint": "GET  /search"}, {"endpoint": "get /search"}, {"endpoint": "/a/b"},
]
bind_requests = [
    {"method": "GET", "url": "http://t:8080/search?q=1%27%20AND%20SLEEP(3.0)",
     "spec_url": "http://t:8080/search?q=1%27%20AND%20SLEEP(__CXG_DELAY__)"},
    {"method": "GET", "url": "http://t:8080/search?q=x", "spec_url": "http://t:8080/search?q=x"},
    {"method": "GET", "url": "http://t:8080/search?q=a%20b&z", "spec_url": ""},
    {"method": "POST", "url": "http://t:8080/search", "spec_url": "http://t:8080/search"},
    {"method": "GET", "url": "http://T:8080/api/order/7", "spec_url": "http://t:8080/api/order/7"},
    {"method": "GET", "url": "http://t:8080/api/order/", "spec_url": "http://t:8080/api/order/"},
    {"method": "GET", "url": "http://t:8080/caf%C3%A9", "spec_url": None},
    {"method": "GET", "url": "http://t:8080/café"},
    {"method": "GET", "url": "http://t:8080/bad%C3"},
    {"method": "GET", "url": "http://t:8080/a/b"},
    {"method": "GET", "url": "http://t:8080/a%2Fb"},
    {"method": "GET", "url": ""},
    {"method": "GET", "url": "https://t:8080/search"},
]
bind_vectors = [[fi, ri, eng._oracle_matches_finding(f, r)]
                for fi, f in enumerate(bind_findings) for ri, r in enumerate(bind_requests)]

rev = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
out = {"source": "pentest/mutator.py classify", "generated_at_commit": rev,
       "finding": {"id": "f", "endpoint": "GET /x", "description": "d"},
       "evidences": evidences, "controls": controls, "liveness": liveness,
       "interference": interference, "routes": routes, "reasons": reasons, "vectors": vectors,
       "matcher": {"idents": idents, "bodies": bodies, "matches": matches,
                   "digest_matches": digest_matches},
       "identifiers": {"inputs": identifier_inputs, "outputs": identifier_outputs},
       "missing_authn": oracle_vectors,
       "binding": {"target": eng.target, "findings": bind_findings,
                   "requests": bind_requests, "matches": bind_vectors},
       "sqli": {"timing": timing_vectors, "extract": extract_vectors,
                "boolean": boolean_vectors}}
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json"), "w") as fh:
    json.dump(out, fh, separators=(",", ":"), sort_keys=True)
print(len(vectors), "vectors")
