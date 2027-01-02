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
# The injection refutation (docs/verdict-record.md, "Refuting an injection test"): engine
# records of a check that was armed, answered normally and silent, and each way one of
# those three can fail.
import class_oracles as co  # noqa: E402


def ans(status=200, arm="inject", **kw):
    return {"arm": arm, "status": status, "redirected": False, "response_class": "app",
            "rate_limited": False, "identity": "alice", **kw}


OK2 = [ans(arm="inject"), ans(arm="control")]
BOOL_SILENT = dict(so.evaluate_boolean(["rows: 0"] * 3, ["rows: 0"] * 3, true_condition="5=5",
                                       false_condition="5=6", operands=(5, 6)), answers=OK2)
TIMING_SILENT = dict(TIMING_NO, answers=[ans(arm=a) for a in ("baseline", "control", "inject")])
EXTRACT_SILENT = dict(so.evaluate_extraction("x y", "x y", marker="42",
                                             request_fingerprint="GET /a?q=6*7"), answers=OK2)
MARKER_SILENT = dict(co.evaluate_marker_echo("hello", "hello", marker="391", oracle="command_echo",
                                             request_fingerprint="GET /r?c=17*23"), answers=OK2)
CONTENT_SILENT = dict(co.evaluate_content_readback("no", "no", signature=r"root:.*?:0:0:",
                                                   file="/etc/passwd", label="unix-passwd",
                                                   request_fingerprint=""), answers=OK2)
POLL = {"label": "ssrf-1", "canary": "listener", "waited_s": 3.0, "interactions": 0, "error": "",
        "control": {"label": "cxgctl-1", "sent": True, "received": True},
        "delivered": [ans(arm="delivery")], "reached": True}


def oast(*checks, **kw):
    return {"source": "cxg-oast-poll", "pollable": True, "labels_polled": ["ssrf-1"],
            "polls": len(checks), "interaction_count": 0, "interactions": [],
            "poll_checks": list(checks), **kw}


# The command-injection delay oracle: the SQL timing decision under its own key.
DELAY_SILENT = dict(TIMING_NO, oracle="command_delay",
                    answers=[ans(arm=a) for a in ("baseline", "control", "inject")])
DELAY_FIRED = dict(so.evaluate_timing({"baseline": FAST, "control": FAST, "inject": SLOW}),
                   oracle="command_delay",
                   answers=[ans(arm=a) for a in ("baseline", "control", "inject")])
XSS_SILENT = {"executed": False, "via": "", "marker": "cxgx1234567890", "engine_marker": True,
              "marker_in_response": True, "verbatim_in_response": False, "carriers": 1,
              "answers": [ans()], "request": {"url": "http://t/x?q=y", "method": "GET"}}
evidences += [
    {"outcome": "refuted", "_cxg_sqli_boolean": [BOOL_SILENT]},
    {"_cxg_sqli_timing": [TIMING_SILENT], "_cxg_sqli_extract": [EXTRACT_SILENT]},
    {"outcome": "refuted", "_cxg_sqli_boolean": [dict(BOOL_SILENT, answers=[ans(403), ans(403)])]},
    {"outcome": "refuted", "_cxg_sqli_boolean": [dict(BOOL_SILENT, answers=[ans(), ans(500)])]},
    {"outcome": "refuted", "_cxg_sqli_boolean": [dict(BOOL_SILENT, answers=[ans(), ans(redirected=True)])]},
    {"outcome": "refuted", "_cxg_sqli_boolean": [dict(BOOL_SILENT, answers=[ans(), ans(response_class="edge")])]},
    {"outcome": "refuted", "_cxg_sqli_boolean": [dict(BOOL_SILENT, answers=[])]},
    {"outcome": "refuted", "_cxg_sqli_boolean": [BOOL_SILENT], "_cxg_sqli_timing": [UNSUPPORTED]},
    {"outcome": "refuted", "_cxg_sqli_boolean": [dict(BOOL_SILENT, within_arm_stable=False)]},
    {"outcome": "refuted", "_cxg_sqli_timing": [dict(TIMING_SILENT, inject_median_ms=4000)]},
    {"outcome": "refuted", "status": 403, "_cxg_sqli_boolean": [BOOL_SILENT]},
    {"outcome": "unevaluated", "_cxg_sqli_boolean": [BOOL_SILENT]},
    {"outcome": "refuted", "_cxg_marker_oracle": [MARKER_SILENT]},
    {"outcome": "refuted", "_cxg_marker_oracle": [MARKER_SILENT], "_cxg_delay_oracle": [DELAY_SILENT]},
    {"outcome": "refuted", "_cxg_marker_oracle": [MARKER_SILENT], "_cxg_delay_oracle": [DELAY_FIRED]},
    {"outcome": "refuted", "_cxg_marker_oracle": [MARKER_SILENT],
     "_cxg_delay_oracle": [dict(DELAY_SILENT, answers=[ans(), ans(403)])]},
    {"outcome": "refuted", "_cxg_delay_oracle": [DELAY_SILENT]},
    {"outcome": "refuted", "_cxg_marker_oracle": [MARKER_SILENT], "oast": oast(POLL)},
    {"outcome": "refuted", "_cxg_marker_oracle": [MARKER_SILENT],
     "oast": oast(dict(POLL, reached=False))},
    {"outcome": "refuted", "_cxg_marker_oracle": [dict(MARKER_SILENT, oracle="ssti_eval")]},
    {"outcome": "refuted", "_cxg_marker_oracle": [dict(MARKER_SILENT, present_under_injection=True)]},
    {"outcome": "refuted", "_cxg_marker_oracle": [MARKER_SILENT],
     "oast": oast(dict(POLL, canary="interactsh"))},
    {"outcome": "refuted", "oast": oast(POLL), "_cxg_content_oracle": [CONTENT_SILENT]},
    {"outcome": "refuted", "oast": oast(POLL)},
    {"outcome": "refuted", "oast": oast(dict(POLL, control={"received": False}))},
    {"outcome": "refuted", "oast": oast(dict(POLL, waited_s=1.0))},
    {"outcome": "refuted", "oast": oast(dict(POLL, delivered=[]))},
    {"outcome": "refuted", "oast": oast(dict(POLL, reached=False))},
    {"outcome": "refuted", "oast": oast({k: v for k, v in POLL.items() if k != "reached"})},
    {"outcome": "refuted", "_cxg_sqli_boolean": [BOOL_SILENT], "oast": oast(dict(POLL, reached=False))},
    {"outcome": "refuted", "oast": oast(POLL, interaction_count=1)},
    {"outcome": "refuted", "oast": oast(POLL, polls=2)},
    {"outcome": "refuted", "_cxg_content_oracle": [CONTENT_SILENT]},
    {"outcome": "refuted", "_cxg_xss_oracle": [XSS_SILENT]},
    {"outcome": "refuted", "_cxg_xss_oracle": [dict(XSS_SILENT, verbatim_in_response=True)]},
    {"outcome": "refuted", "_cxg_xss_oracle": [dict(XSS_SILENT, engine_marker=False)]},
    {"outcome": "refuted", "_cxg_xss_oracle": [XSS_SILENT, {"executed": True, "via": "dialog",
                                                           "marker": "cxgx1234567890"}]},
]
classes = ["idor", "records_api", "auth_api", "sqli", "unknown", "missing_authentication",
           "metrics_endpoint", "sql_injection", "command_injection", "ssrf", "xss"]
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


# The class oracles (cxg.oracle): records built by class_oracles itself, read by triage.
import class_oracles as co  # noqa: E402
import excluded_records_oracle as ero  # noqa: E402
M_OK = co.evaluate_marker_echo("x 6 y", "x y", marker="6", oracle="ssti_eval")
M_CMD = co.evaluate_marker_echo("x 6 y", "x y", marker="6", oracle="command_echo")
M_NO = co.evaluate_marker_echo("x y", "x y", marker="6", oracle="ssti_eval")
C_OK = co.evaluate_content_readback("root:x:0:0:root:/root:/bin/bash", "", signature=r"root:.*:0:0:",
                                    file="/etc/passwd", label="passwd")
C_NO = co.evaluate_content_readback("nothing", "", signature=r"root:.*:0:0:",
                                    file="/etc/passwd", label="passwd")
R_OK = co.evaluate_open_redirect("https://cxg1.redirect.example/x", expected_host="cxg1.redirect.example",
                                 status=302)
R_NO = co.evaluate_open_redirect("/home", expected_host="cxg1.redirect.example", status=302)
CORS_OK = co.evaluate_cors("https://a.attacker.example", "true", attacker_origin="https://a.attacker.example")
CORS_NO = co.evaluate_cors("*", None, attacker_origin="https://a.attacker.example")
MA_OK = co.evaluate_mass_assignment("cxg-ma-1", expected_value="cxg-ma-1", field="role")
MA_NO = co.evaluate_mass_assignment("user", expected_value="cxg-ma-1", field="role")
UE_OK = co.evaluate_user_enumeration("bad password for ann", 401, "no such user", 401,
                                     present_account="ann", absent_account="cxg-absent-1")
UE_NO = co.evaluate_user_enumeration("invalid login", 401, "invalid login", 401,
                                     present_account="ann", absent_account="cxg-absent-1")
IP_OK = co.evaluate_ip_header_bypass(403, 200, header="X-Forwarded-For", spoof_value="127.0.0.1")
IP_NO = co.evaluate_ip_header_bypass(403, 403, header="X-Forwarded-For", spoof_value="127.0.0.1")
BL_OK = co.evaluate_business_logic(-5, field="balance", invariant={"min": 0})
BL_NO = co.evaluate_business_logic(5, field="balance", invariant={"min": 0})
UNSUP = {"oracle": "cors", "observed": False, "unsupported": True, "reason": "scope refused"}
class_evidences = [
    {"outcome": "confirmed", "_cxg_marker_oracle": [M_OK]},
    {"outcome": "confirmed", "_cxg_marker_oracle": [M_CMD]},
    {"outcome": "confirmed", "_cxg_marker_oracle": [M_NO]},
    {"outcome": "confirmed", "_cxg_marker_oracle": M_OK},
    {"outcome": "confirmed", "_cxg_content_oracle": [C_OK]},
    {"outcome": "confirmed", "_cxg_content_oracle": [C_NO, C_OK]},
    {"outcome": "confirmed", "_cxg_content_oracle": [C_NO]},
    {"outcome": "confirmed", "_cxg_redirect_oracle": [R_OK]},
    {"outcome": "confirmed", "_cxg_redirect_oracle": [R_NO]},
    {"outcome": "confirmed", "_cxg_cors_oracle": [CORS_OK]},
    {"outcome": "confirmed", "_cxg_cors_oracle": [CORS_NO]},
    {"outcome": "confirmed", "_cxg_cors_oracle": [UNSUP]},
    {"outcome": "confirmed", "_cxg_cors_oracle": [UNSUP, dict(UNSUP, reason="transport reset")]},
    {"outcome": "confirmed", "_cxg_massassign_oracle": [MA_OK]},
    {"outcome": "confirmed", "_cxg_massassign_oracle": [MA_NO]},
    {"outcome": "confirmed", "_cxg_userenum_oracle": [UE_OK]},
    {"outcome": "confirmed", "_cxg_userenum_oracle": [UE_NO]},
    {"outcome": "confirmed", "_cxg_iphdr_oracle": [IP_OK]},
    {"outcome": "confirmed", "_cxg_iphdr_oracle": [IP_NO]},
    {"outcome": "confirmed", "_cxg_bizlogic_oracle": [BL_OK]},
    {"outcome": "confirmed", "_cxg_bizlogic_oracle": [BL_NO]},
    {"outcome": "confirmed", "oast": {"source": "cxg-oast-poll", "interaction_count": 1}},
    {"outcome": "confirmed"},
    {"status": 200},
    {"outcome": "refuted", "status": 403, "_cxg_redirect_oracle": [R_NO]},
    {"outcome": "confirmed", "_cxg_marker_oracle": [M_OK], "_cxg_redirect_oracle": [R_OK]},
]
class_classes = ["ssti", "command_injection", "ssrf", "xxe", "path_traversal", "open_redirect",
                 "cors_misconfiguration", "mass_assignment", "user_enumeration",
                 "ip_header_bypass", "business_logic", "idor"]
class_vectors = []
for (ei, ev), vc, confirmed in itertools.product(enumerate(class_evidences), class_classes,
                                                 [False, True]):
    finding = {"id": "f", "vuln_class": vc, "confirmed": confirmed, "endpoint": "GET /x",
               "description": "d", "evidence": copy.deepcopy(ev)}
    v = mutator.classify(finding)
    class_vectors.append([ei, vc, confirmed, v.kind, reason_index(v.reason), v.reason_kind,
                          str(v.proof_status), finding.get("vuln_class"),
                          finding.get("oracle_routed_from")])

# The engine's missing-authentication and filtered-list verdicts, passed to classify.
ctx_evidences = [evidences[i] for i in (0, 1, 2, 3, 5)] + [evidences[19]]
authn_records = [None, {"verdict": "confirmed", "reason": "guest read it"},
                 {"verdict": "refuted", "reason": "guest refused"},
                 {"verdict": "inconclusive", "reason": "edge answered"}]
excluded_records = [None,
                    {"oracle": "excluded_records", "verdict": "confirmed", "reason": "leak"},
                    {"oracle": "excluded_records", "verdict": "refuted", "reason": "filtered"},
                    {"oracle": "excluded_records", "verdict": "inconclusive", "reason": "empty"},
                    {"oracle": "excluded_records", "verdict": "refuted"}]
failures = [None, "oracle endpoint binding failed: elsewhere"]
ctx_classes = ["idor", "broken_access_control", "missing_authentication", "sqli", "auth_api"]
ctx_vectors = []
for (ei, ev), vc, confirmed, (ci, ctl), (li, live), (ai, am), (xi, ex), (fi, fail) in \
        itertools.product(enumerate(ctx_evidences), ctx_classes, [False, True],
                          enumerate(controls), enumerate(liveness), enumerate(authn_records),
                          enumerate(excluded_records), enumerate(failures)):
    finding = {"id": "f", "vuln_class": vc, "confirmed": confirmed, "endpoint": "GET /x",
               "description": "d", "evidence": copy.deepcopy(ev)}
    v = mutator.classify(finding, refusal_control=ctl, session_liveness=live,
                         missing_authn=am, excluded_records=ex, oracle_binding_failure=fail)
    ctx_vectors.append([ei, vc, confirmed, ci, li, ai, xi, fi, v.kind, reason_index(v.reason),
                        v.reason_kind, str(v.proof_status)])


def outcome(fn, *a, **kw):
    try:
        return {"ok": fn(*a, **kw)}
    except Exception:  # noqa: BLE001 - parity records only THAT it raised
        return {"raises": True}


# The class-oracle evaluators, compared directly: [name, arguments, outcome].
evaluators = []
def ev_case(name, fn, args, **kw):
    evaluators.append([name, args, outcome(fn, **kw)])
for inj, ctl, marker, fp in [("x 6 y", "x y", "6", ""), ("6", "6", "6", ""), ("6", "", "6", "GET /?q=6"),
                             ("none", "", "6", ""), ("a", "b", "", ""), ("it's 7", "", "it's", "")]:
    ev_case("marker", lambda **k: co.evaluate_marker_echo(inj, ctl, marker=marker, oracle="ssti_eval",
                                                          request_fingerprint=fp),
            [inj, ctl, marker, "ssti_eval", fp])
for inj, ctl, sig, fp in [("root:x:0:0:root", "", r"root:.*:0:0:", ""),
                          ("root:x:0:0:root", "root:x:0:0:root", r"root:.*:0:0:", ""),
                          ("[fonts]", "", r"\[fonts\]", "GET /?f=[fonts]"),
                          ("nothing", "", r"root:.*:0:0:", "")]:
    # A signature that does not compile is not a case: the signatures are the engine's own
    # constants (CONTENT_CANARIES), and the two regex engines word the error differently.
    ev_case("content", lambda **k: co.evaluate_content_readback(inj, ctl, signature=sig, file="/etc/passwd",
                                                                label="passwd", request_fingerprint=fp),
            [inj, ctl, sig, "/etc/passwd", "passwd", fp])
for loc, host, status in [("https://cxg1.redirect.example/x", "cxg1.redirect.example", 302),
                          ("//CXG1.redirect.example", "cxg1.redirect.example", 301),
                          ("/home", "cxg1.redirect.example", 302), ("", "h.example", None),
                          ("https://user@evil.example:8443/p", "evil.example", 302),
                          ("https:/\\evil.example", "evil.example", 302),
                          (" https://other.example ", "evil.example", 302)]:
    ev_case("redirect", lambda **k: co.evaluate_open_redirect(loc, expected_host=host, status=status),
            [loc, host, status])
    ev_case("authority", lambda **k: {"authority": co._location_authority(loc)}, [loc])
for acao, acac in [("https://a.attacker.example", "true"), ("https://a.attacker.example", None),
                   ("*", "true"), (None, None), ("null", "true"), ("https://a.attacker.example", " TRUE ")]:
    ev_case("cors", lambda **k: co.evaluate_cors(acao, acac, attacker_origin="https://a.attacker.example"),
            [acao, acac, "https://a.attacker.example"])
for value, ok, detail in [("cxg-ma-1", True, ""), ("user", True, ""), (None, True, ""),
                          (None, False, "reset"), (None, False, ""), (7, True, "")]:
    ev_case("massAssign", lambda **k: co.evaluate_mass_assignment(value, expected_value="cxg-ma-1", field="role",
                                                                  readback_ok=ok, readback_detail=detail),
            [value, ok, detail, "cxg-ma-1", "role"])
for pb, ps, ab, as_ in [("bad password for ann", 401, "no such user", 401),
                        ("invalid login", 401, "invalid login", 401),
                        ("welcome ann", 200, "welcome cxg-absent-1", 200),
                        ("x", 401, "x", 404), ("", None, "", None), ("x" * 10, 200, "x" * 30, 200)]:
    ev_case("userEnum", lambda **k: co.evaluate_user_enumeration(pb, ps, ab, as_, present_account="ann",
                                                                 absent_account="cxg-absent-1"),
            [pb, ps, ab, as_, "ann", "cxg-absent-1"])
for b, sp in [(403, 200), (403, 403), (429, 204), (200, 200), (401, 302), (None, 200), (500, 200), (403, "200")]:
    ev_case("ipHeader", lambda **k: co.evaluate_ip_header_bypass(b, sp, header="X-Real-IP", spoof_value="127.0.0.1"),
            [b, sp, "X-Real-IP", "127.0.0.1"])
for value, inv, ok, detail in [(-5, {"min": 0}, True, ""), (5, {"min": 0}, True, ""),
                               (11, {"max": 10}, True, ""), ("3.5", {"max": 10, "min": 1}, True, ""),
                               ("abc", {"max": 10}, True, ""), (None, {"max": 10}, True, ""),
                               (5, {}, True, ""), (5, None, True, ""), (None, {"min": 0}, False, "reset"),
                               ("paid", {"equals": "paid"}, True, ""), ("open", {"equals": "paid"}, True, ""),
                               ("paid", {"not_equals": "paid"}, True, ""), (1, {"max": "x"}, True, ""),
                               (True, {"max": 0}, True, ""), (1e20, {"max": 1e19}, True, ""),
                               (0.1, {"min": 0.25}, True, ""), ("1_000", {"max": 10}, True, "")]:
    ev_case("bizLogic", lambda **k: co.evaluate_business_logic(value, field="balance", invariant=inv,
                                                               readback_ok=ok, readback_detail=detail),
            [value, inv, ok, detail, "balance"])
for obj, path in [({"a": {"b": [1, {"c": 2}]}}, "a.b.1.c"), ({"a": [1, 2]}, "a.-1"), ({"a": 1}, "a.b"),
                  (None, "a"), ({"a": {"": 1}}, "a..b"), ([5, 6], "1"), ({"a": [1]}, "a.5")]:
    ev_case("extract", lambda **k: {"value": js_engine.JsEngine._extract_field(obj, path)}, [obj, path])

J_LIST = {"content-type": "application/json"}
def resp(body, status=200, headers=J_LIST):
    return {"status": status, "body_text": body, "headers": headers}
SPEC = {"subject": {"records": {"key": "id", "match": "owner"}},
        "entitled": {"records": {"key": "id"}}, "reference": {"records": {"key": "owner"}}}
SPEC_PATH = {"subject": {"records": {"key": "id", "path": "data.items"}},
             "entitled": {"records": {"key": "id", "path": "data.items"}},
             "reference": {"records": {"key": "id", "path": "data.items"}}}
ALL = '[{"id":"n1","owner":"alice"},{"id":"n2","owner":"bob"}]'
BOB = '[{"id":"n2","owner":"bob"}]'
ALICE = '[{"id":"n1","owner":"alice"}]'
excluded_cases = [
    (resp(ALL), resp(BOB), resp(ALICE), SPEC),
    (resp(BOB), resp(BOB), resp(ALICE), SPEC),
    (resp(BOB), resp(BOB), resp("[]"), SPEC),
    (resp(ALL), resp("[]"), resp(ALICE), SPEC),
    (resp("[]"), resp(BOB), resp(ALICE), SPEC),
    (resp('[{"id":"n3","owner":"carol"}]'), resp(BOB), resp(ALICE), SPEC),
    (resp(ALL, 403), resp(BOB), resp(ALICE), SPEC),
    ({"problem": "bob at http://t/x: reset"}, resp(BOB), resp(ALICE), SPEC),
    (resp("not json"), resp(BOB), resp(ALICE), SPEC),
    (resp('{"x": 1}'), resp(BOB), resp(ALICE), SPEC),
    (resp('[{"owner":"alice"}]'), resp(BOB), resp(ALICE), SPEC),
    (resp(ALL), resp(BOB), resp(ALICE), {"subject": {"records": {}}}),
    (resp("id,owner\nn1,alice\nn2,bob\n", headers={"content-type": "text/csv"}),
     resp("id,owner\nn2,bob\n", headers={"content-type": "text/csv"}),
     resp("id,owner\nn1,alice\n", headers={"content-type": "text/csv"}), SPEC),
    (resp('{"data":{"items":[{"id":1},{"id":2}]}}'), resp('{"data":{"items":[{"id":2}]}}'),
     resp('{"data":{"items":[{"id":1}]}}'), SPEC_PATH),
    (resp('{"data":{"items":[{"id":2}]}}'), resp('{"data":{"items":[{"id":2}]}}'),
     resp('{"data":{}}'), SPEC_PATH),
    (resp(ALL), resp(BOB), resp(ALICE), dict(SPEC, subject={"records": {"key": "id", "match": "owner",
                                                                       "format": "xml"}})),
]
for c in excluded_cases:
    ev_case("excluded", lambda **k: ero.evaluate(c[0], c[1], c[2], spec=c[3]), list(c))
ER = [{"verdict": "refuted", "reason": "a"}, {"verdict": "inconclusive", "reason": "b"},
      {"verdict": "confirmed", "reason": "c"}, "x", None]
for combo in [[], [ER[0]], [ER[0], ER[1]], [ER[1], ER[2], ER[0]], [ER[3], ER[4]], [ER[0], ER[0]]]:
    ev_case("combine", lambda **k: {"value": ero.combine(combo)}, [combo])

# Which class-oracle observation binds, and why one did not.
eng_o = object.__new__(js_engine.JsEngine)
eng_o.target = "http://t:8080/app"
def obs(key, record, method, url, resolution=None):
    request = {"method": method, "url": url, "spec_url": url}
    if resolution:
        request["resolution"] = resolution
    return {"reserved_key": key, "record": record, "request": request}
SQLI_OBS = dict(TIMING_OK, request={"method": "GET", "url": "http://t:8080/app/search", "spec_url": ""})
origin_observations = [
    obs("_cxg_marker_oracle", M_OK, "GET", "http://t:8080/app/render"),
    obs("_cxg_marker_oracle", M_CMD, "GET", "http://t:8080/app/render"),
    obs("_cxg_redirect_oracle", R_OK, "GET", "http://t:8080/app/next"),
    obs("_cxg_excluded_records", {"verdict": "refuted"}, "GET", "http://t:8080/api/notes",
        "service_origin"),
    obs("_cxg_excluded_records", {"verdict": "refuted"}, "GET", "http://t:8080/app/api/notes"),
    SQLI_OBS,
]
origin_findings = [{"endpoint": "GET /render"}, {"endpoint": "/next"}, {"endpoint": "GET /api/notes"},
                   {"endpoint": "/search"}, {"endpoint": "GET /elsewhere", "method": "GET"},
                   {"endpoint": "api/notes"}]
origin_matches = [[fi, oi, eng_o._oracle_matches_finding(f, o.get("request") or {})]
                  for fi, f in enumerate(origin_findings) for oi, o in enumerate(origin_observations)]
origin_failures = []
for fi, f in enumerate(origin_findings):
    for vc in ["ssti", "command_injection", "open_redirect", "sql_injection", "idor", "cors"]:
        for subset in [[0], [1], [0, 1], [2], [5], [3, 4], list(range(len(origin_observations)))]:
            seen = [origin_observations[i] for i in subset]
            origin_failures.append([fi, vc, subset,
                                    eng_o._oracle_binding_failure(f, vc, seen, [f])])

# The race / TOCTOU proof: engine-observed batches and the engine's readback.
def robs(method, path, statuses, batch=1):
    return [{"method": method, "path": path, "status": st, "batch": batch} for st in statuses]
RB = {"status": 200, "field": "balance", "value": -5, "batch": 1, "method": "GET", "path": "/b"}
race_evidences = [
    {"outcome": "confirmed", "_cxg_race_obs": robs("POST", "/redeem", [200, 200, 200, 409]),
     "race_invariant": {"expected_max_successes": 1}},
    {"outcome": "confirmed", "_cxg_race_obs": robs("POST", "/redeem", [200, 409, 409, 409]),
     "race_invariant": {"expected_max_successes": 1}},
    {"outcome": "confirmed", "_cxg_race_obs": robs("GET", "/redeem", [200, 200, 200])
     , "race_invariant": {"expected_max_successes": 1}},
    {"outcome": "confirmed", "_cxg_race_obs": robs("POST", "/redeem", [200, 200])},
    {"outcome": "confirmed", "_cxg_race_obs": robs("POST", "/redeem", [200, 200]),
     "race_invariant": {"expected_max_successes": "1"}},
    {"outcome": "confirmed", "_cxg_race_obs": robs("POST", "/redeem", [200, 200]),
     "race_invariant": {"expected_max_successes": "one"}},
    {"outcome": "confirmed", "_cxg_race_obs": robs("POST", "/redeem", [200, 200]),
     "race_invariant": {"expected_max_successes": 1.9}},
    {"outcome": "confirmed", "_cxg_race_obs":
        robs("GET", "/x", [200] * 5) + robs("delete", "/y", [204, 204], batch=2)
        + robs("POST", "/z", [200, 200, 200], batch=3),
     "race_invariant": {"expected_max_successes": 2}},
    {"outcome": "confirmed", "_cxg_race_obs":
        robs("POST", "/z", [200], batch=1) + robs("POST", "/z", [200], batch=2),
     "race_invariant": {"expected_max_successes": 1}},
    {"outcome": "confirmed", "_cxg_race_obs": []},
    {"outcome": "confirmed", "race_invariant": {"expected_max_successes": 0}},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, invariant_max=None, invariant_min=0)]},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, value=5, invariant_max=None, invariant_min=0)]},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, value=12.5, invariant_max=10, invariant_min=None)]},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, value="3", invariant_max=10, invariant_min=0)]},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, value=None, invariant_max=10, invariant_min=0)]},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, value="lots", invariant_max=10, invariant_min=None)]},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, invariant_max=None, invariant_min=None)]},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, blocked=True, reason="scope: outside", invariant_max=1, invariant_min=None)]},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, error="timed out", field="", invariant_max=1, invariant_min=None)]},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, value=0.000012, invariant_max=None, invariant_min=0.0001)]},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, value=-5, invariant_max=None, invariant_min=0),
                                                     dict(RB, value=7, invariant_max=None, invariant_min=0)],
     "_cxg_race_obs": robs("POST", "/redeem", [200, 200]), "race_invariant": {"expected_max_successes": 1}},
    {"outcome": "confirmed", "_cxg_race_readback": ["junk"],
     "_cxg_race_obs": robs("POST", "/redeem", [200, 200]), "race_invariant": {"expected_max_successes": 1}},
    {"outcome": "confirmed", "_cxg_race_readback": [],
     "_cxg_race_obs": robs("PUT", "/redeem", [200, 201, "204", None]), "race_invariant": {"expected_max_successes": 2}},
    {"outcome": "confirmed", "_cxg_race_readback": [dict(RB, value=True, invariant_max=0, invariant_min=None)]},
    {"outcome": "confirmed"},
    {"status": 200},
]
race_vectors = []
for (ei, ev), vc, confirmed in itertools.product(enumerate(race_evidences),
                                                 ["race_condition", " Race_Condition ", "idor"],
                                                 [False, True]):
    finding = {"id": "f", "vuln_class": vc, "confirmed": confirmed, "endpoint": "GET /x",
               "description": "d", "evidence": copy.deepcopy(ev)}
    v = mutator.classify(finding)
    race_vectors.append([ei, vc, confirmed, v.kind, reason_index(v.reason), v.reason_kind,
                         str(v.proof_status), finding.get("vuln_class"),
                         finding.get("oracle_routed_from")])

# The OAST stamp: JsEngine._attach_oast_evidence over the engine's poll and redirect records,
# then the stamped finding through classify.
def ipoll(label, interactions=(), pollable=True, error="", timeout_s=8.0):
    return {"label": label, "timeout_s": timeout_s, "template_id": "t", "identity": "alice",
            "pollable": pollable, "interactions": [dict(i) for i in interactions], "error": error,
            **({"duration_ms": 12.5} if pollable else {})}
HIT = {"protocol": "http", "label": "ssrf-1", "remote_addr": "10.0.0.9",
       "timestamp": "2026-12-10T00:00:00Z", "raw": "GET /ssrf-1 HTTP/1.1\r\n"}
DNS = dict(HIT, protocol="dns", label="xxe-2", raw="DNS query 'xxe-2.h'")
REDIR = {"label": "r-1", "redirect_url": "http://10.0.0.5:9/r-1/_redirect/abc",
         "location": "http://169.254.169.254/", "status": 307, "kind": "redirect",
         "pollable": True, "template_id": "t", "identity": "alice", "interactions": []}
oast_observation_sets = [
    [], [ipoll("ssrf-1", [HIT])], [ipoll("ssrf-1")], [ipoll("ssrf-1", pollable=False)],
    [ipoll("ssrf-1", error="TimeoutError: x")],
    [ipoll("ssrf-1", [HIT]), ipoll("xxe-2", [DNS])],
    [ipoll("ssrf-1"), ipoll("xxe-2", [DNS], timeout_s=2.25)],
    [REDIR], [REDIR, ipoll("r-1", [dict(HIT, label="r-1")])], [REDIR, ipoll("other")],
    [ipoll("a", timeout_s=0.05), ipoll("b", timeout_s=30.0)],
    [ipoll("ssrf-1", [HIT, HIT]), ipoll("ssrf-1", error="E: 1"), ipoll("ssrf-1", error="E: 1")],
    [ipoll("ssrf-1", [HIT], pollable=False)],
]
FORGED = {"source": "cxg-oast-poll", "interaction_count": 3}
oast_findings = [
    {"vuln_class": "ssrf", "confirmed": True, "evidence": {"outcome": "confirmed"},
     "payload": "http://10.0.0.5:9/ssrf-1"},
    {"vuln_class": "ssrf", "confirmed": True, "evidence": {"outcome": "confirmed", "oast": FORGED}},
    {"vuln_class": "xxe", "confirmed": True, "evidence": {"outcome": "confirmed"},
     "description": "planted XXE-2 in the doc"},
    {"vuln_class": "ssrf", "confirmed": False, "evidence": None},
    {"vuln_class": "ssrf", "confirmed": False, "evidence": "callback seen"},
    {"vuln_class": "ssrf", "confirmed": False, "evidence": []},
    {"vuln_class": "ssrf", "confirmed": True, "evidence": {"outcome": "confirmed",
     "oast": "my note"}},
    {"vuln_class": "ssrf", "confirmed": True, "evidence": {"outcome": "confirmed",
     "oast": {"label": "ssrf-1", "mine": 1}}},
    {"vuln_class": "rce", "confirmed": True, "evidence": {"outcome": "confirmed",
     "oast_interactions": ["template copy"]}, "payload": "curl r-1"},
    {"vuln_class": "open_redirect", "confirmed": False, "evidence": {"oast": None}},
]
oast_cases = []
for fi, obs_i in itertools.product(range(len(oast_findings)), range(len(oast_observation_sets))):
    f = dict(copy.deepcopy(oast_findings[fi]), id="f", endpoint="GET /x")
    f.setdefault("description", "d")
    before = copy.deepcopy(f)
    js_engine.JsEngine._attach_oast_evidence(None, f, copy.deepcopy(oast_observation_sets[obs_i]))
    attached = copy.deepcopy(f)
    v = mutator.classify(f)
    oast_cases.append({"finding": before, "observations": obs_i, "attached": attached,
                       "verdict": [v.kind, reason_index(v.reason), v.reason_kind,
                                   str(v.proof_status)]})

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
                "boolean": boolean_vectors},
       "class_oracle": {"evidences": class_evidences, "vectors": class_vectors,
                        "evaluators": evaluators},
       "race": {"evidences": race_evidences, "vectors": race_vectors},
       "oast": {"observations": oast_observation_sets, "cases": oast_cases},
       "context": {"evidences": ctx_evidences, "missing_authn": authn_records,
                   "excluded_records": excluded_records, "binding_failures": failures,
                   "vectors": ctx_vectors},
       "binding_origin": {"target": eng_o.target, "observations": origin_observations,
                          "findings": origin_findings, "matches": origin_matches,
                          "failures": origin_failures}}
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json"), "w") as fh:
    json.dump(out, fh, separators=(",", ":"), sort_keys=True)
print(len(vectors), "vectors,", len(class_vectors), "class,", len(ctx_vectors), "context,",
      len(evaluators), "evaluator cases")
