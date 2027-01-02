"""Parity vectors for the native runtime's scope guard (src/kit_runtime/scope_guard.rs).

Each load case is a scope file read by pentest/scope.py ScopeConfig.load; each guard case is a
sequence of checks put to ScopeGuard over one config. Regenerate after changing either:

    python3 tests/fixtures/scope-guard/generate.py
"""
import itertools, json, os, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "pentest"))
from scope import ScopeConfig, ScopeGuard, ScopeFileError, HardKillSignal  # noqa: E402

FIELDS = ["url_allowlist", "url_blocklist", "method_allowlist", "destructive_patterns",
          "destructive_ok", "max_requests_per_endpoint", "max_requests_total",
          "five_xx_streak_threshold", "request_interval_seconds", "authorization_attestation",
          "host_allowlist", "max_socket_connections", "brute_force_min_attempts"]

FILES = [
    None, "", "# only a comment\n", "[GET, POST]\n", "just a string\n", "42\n", "1.5\n",
    "true\n", "a: [unclosed\n", "method_allowlist: [GET]\n", "method_allowlist: []\n",
    "method_allowlist: GET\n", "method_allowlist: [GET, '']\n", "method_allowlist: [GET, 1]\n",
    "method_allowlist: [get, delete]\nmax_requests_total: 5\n",
    "max_requests_total: 500\nmax_requests_per_endpoint: 3\n",
    "destructive_ok: true\n", "destructive_ok: false\n", "destructive_ok: yes\n",
    "host_allowlist: [api.example.com, ' Other.Example ']\n",
    "url_blocklist: ['/admin']\nurl_allowlist: ['^https?://t\\\\.example/']\n",
    "authorization_attestation: Authorized staging test\n",
    "five_xx_streak_threshold: 3\nrequest_interval_seconds: 0\n",
    "max_socket_connections: 2\nbrute_force_min_attempts: 40\n",
    "unknown_key: 1\nmax_requests_total: 9\n", "on: 1\nmax_requests_total: 9\n",
    "url_allow_list: [x]\n", "max_requests_total: 9\ndisposable_host_grants: []\n",
    "bounds: &b {max_requests_total: 5}\n", "<<: {max_requests_total: 5}\nmethod_allowlist: [GET]\n",
    "1: x\nmax_requests_total: 7\n", "target: http://elsewhere.example\n",
    "url_blocklist: []\nhost_allowlist: []\n", "url_blocklist:\nhost_allowlist:\n",
    "host_allowlist:\n", "url_allowlist: ['(unclosed']\n", "destructive_patterns: [1]\n",
]


def config_of(cfg):
    return {k: getattr(cfg, k) for k in FIELDS} | {
        "method_allowlist_explicit": cfg._method_allowlist_explicit}


def load_cases():
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        for i, body in enumerate(FILES):
            for destructive_ok in (False, True):
                path = None
                if body is not None:
                    path = os.path.join(tmp, f"scope-{i}.yaml")
                    with open(path, "w") as f:
                        f.write(body)
                case = {"file": body, "destructive_ok": destructive_ok}
                try:
                    cfg = ScopeConfig.load(path, destructive_ok)
                    case["config"] = config_of(cfg)
                    try:
                        ScopeGuard(cfg)
                    except Exception as e:  # the run cannot start: native refuses it at load
                        del case["config"]
                        case["unbuildable"] = f"{type(e).__name__}: {e}"
                except ScopeFileError as e:
                    case["refusal"] = str(e).replace(str(path), "<PATH>")
                out.append(case)
        try:
            ScopeConfig.load(os.path.join(tmp, "missing.yaml"))
        except ScopeFileError as e:
            out.append({"file": "<missing>", "destructive_ok": False,
                        "refusal": str(e).replace(os.path.join(tmp, "missing.yaml"), "<PATH>")})
    return out


TARGET = "http://t.example:8080/app"
CONFIGS = [
    {},
    {"destructive_ok": True},
    {"method_allowlist": ["GET"]},
    {"method_allowlist": ["get", "DELETE"], "destructive_ok": False},
    {"max_requests_total": 3},
    {"max_requests_per_endpoint": 2},
    {"url_blocklist": [r"/admin", r"secret=\d+"]},
    {"url_allowlist": [r"^/api/", r"^https?://t\.example(:\d+)?/public"]},
    {"host_allowlist": ["API.example.com"]},
    {"destructive_patterns": [r"/danger"]},
    {"five_xx_streak_threshold": 3},
    {"max_socket_connections": 2},
    {"target": ""},
    {"target": "t.example"},
]
URLS = [
    "http://t.example:8080/app/api/users/1", "http://t.example:8080/app/api/users/2",
    "http://t.example/api/users/550e8400-e29b-41d4-a716-446655440000",
    "https://T.EXAMPLE/public/x?y=1", "http://t.example/admin/panel",
    "http://t.example/x?secret=123", "http://t.example/wipe", "http://t.example/Delete-All/now",
    "http://t.example/api/purge?x=1", "http://t.example/danger", "http://other.example/x",
    "http://api.example.com/v1", "http://evil.t.example/x", "http://t.example.evil/x",
    "ftp://t.example/x", "javascript:alert(1)", "http:///nohost", "http://t.example:0/x",
    "http://t.example:99999/x", "http://user:pw@t.example/x", "/api/relative",
    "http://[::1]/x", "http://t.example/factory_reset",
]
METHODS = ["GET", "POST", "DELETE", "PUT", "PATCH", "head", "TRACE"]


def guard_cases():
    out = []
    for c in CONFIGS:
        cfg = ScopeConfig(**{k: v for k, v in c.items() if k != "target"})
        cfg._method_allowlist_explicit = "method_allowlist" in c
        cfg.target = c.get("target", TARGET)
        g = ScopeGuard(cfg)
        ops = []
        for method, url in itertools.product(METHODS, URLS):
            ok, reason = g.check_url(method, url)
            ops.append({"op": "url", "method": method, "url": url, "ok": ok, "reason": reason})
        for url in ["/api/a", "/x/../wipe", "http://t.example/q?secret=1"]:
            ok, reason = g.check_request("GET", url)
            ops.append({"op": "request", "method": "GET", "url": url, "ok": ok, "reason": reason})
        for host, port in [("t.example", 443), ("T.Example", 80), ("other.example", 80),
                           ("api.example.com", 1), ("t.example", 0), ("t.example", 443)]:
            ok, reason = g.check_socket(host, port)
            ops.append({"op": "socket", "host": host, "port": port, "ok": ok, "reason": reason})
        for status in [500, 502, 200, 500, 503, 504, 599, 500, 500, 500, 500, 500, 500]:
            try:
                g.record_response(status)
                ops.append({"op": "status", "status": status, "ok": True, "reason": ""})
            except HardKillSignal as e:
                ops.append({"op": "status", "status": status, "ok": False, "reason": str(e)})
        stats = g.stats()
        out.append({"config": c, "target": cfg.target, "ops": ops,
                    "total_requests": stats["total_requests"],
                    "distinct_endpoints": stats["distinct_endpoints"]})
    return out


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "vectors.json"), "w") as f:
        json.dump({"load": load_cases(), "guard": guard_cases()}, f, indent=1, sort_keys=True)
