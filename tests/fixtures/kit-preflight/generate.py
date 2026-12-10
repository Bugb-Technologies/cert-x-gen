"""Parity vectors for the native runtime's supplied-kit gate (src/kit_runtime/preflight.rs).

Each case is a kit source run through pentest/validator.py validate() and the refusal rule in
pentest/scan_replay.py prepare(). Regenerate after changing either:

    python3 tests/fixtures/kit-preflight/generate.py
"""
import glob, itertools, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "pentest"))
from validator import validate  # noqa: E402
from js_generator import _ATTACH_STAMP_RX, ATTACH_SCHEME  # noqa: E402
from js_engine import JsTemplate  # noqa: E402
from pathlib import Path  # noqa: E402

HEAD = "// @id: k\n// @vuln_class: idor\n// @attach_scheme: path\n"
def kit(body, head=HEAD):
    return head + "async function cxgProbe(cxg) {\n" + body + "\n  return [];\n}\n"

bodies = [
    "", "await cxg.fetch('/a');", "await fetch('/a');", "const f = fetch; f('/a');",
    "await window.fetch('/a');", "const r = {fetch: 1};", "const r = {'fetch': 1};",
    "const r = {[\"fetch\"]: 1};", "const {fetch} = cxg; await fetch('/a');",
    "const {fetch: g} = cxg;", "const {fetch: g} = globalThis;", "const {fetch} = window;",
    "if ({a} == x) {}", "const c = cxg\n  await c.fetch('/x');", "const c = cxg;\nawait c.fetchAs(0, '/x');",
    "const c = cxg ; c['fetch']('/x');", "const c = cxgx; c.fetch('/x');",
    "const c = window.__cxg; await c.fetch('/x');", "await cxg['fetch']('/x');",
    "new XMLHttpRequest();", "new WebSocket('ws://x');", "new EventSource('/s');",
    "navigator.sendBeacon('/b');", "await import('node:http');", "await import ('x');",
    "document.createElement('script');", "document['createElement']('SCRIPT');",
    "document.createElement('div');", "document.write('<b>');", "document['writeln']('x');",
    "el.innerHTML = x;", "el.innerHTML == x;", "el.outerHTML = '';", "f.srcdoc = s;",
    "el.insertAdjacentHTML('a', b);", "r.createContextualFragment(s);",
    "const s = 'fetch(1) WebSocket XMLHttpRequest';", "// fetch('/a')\n/* new WebSocket */",
    "const t = `import(${x})`;", "const k = obj['fetch'];", "x[`WebSocket`] = 1;",
    "ipcRenderer.invoke('a');", "window.ipcRenderer . send('a');", "require('electron').ipcRenderer.sendSync('a');",
    "await cxg.ipc.invoke('a');",
    "await cxg.fetch({method: 'POST'});", "await cxg.fetch('/a', {method: 'POST'});",
    "await cxg.fetch('/a', 'POST');", "await cxg.fetch('/a', null);", "await cxg.fetch('/a', undefined);",
    "await cxg.fetch('/a', [1]);", "await cxg.fetch();", "await cxg.fetch('/a', {}, 3);",
    "await cxg.fetch(path);", "await cxg.fetch(path, opts);", "await cxg.fetch('');",
    "await cxg.fetch('  ');", "await cxg.fetch(`/a/${x}`);", "await cxg.fetch(42);",
    "await cxg.fetchAs(0, '/a');", "await cxg.fetchAs(-1, '/a');", "await cxg.fetchAs(1.5, '/a');",
    "await cxg.fetchAs(1.0, '/a');", "await cxg.fetchAs('0', '/a');", "await cxg.fetchAs(i, '/a');",
    "await cxg.fetchAs(0);", "await cxg.fetchAs(0, '/a', {}, 1);", "await cxg.fetchAs(true, '/a');",
    "await cxg.raw('/a', {maxRedirects: 0});", "await cxg.rawAs(0, {path: '/a'});",
    "await cxg . fetch ( '/a' , { headers : {a: f(1, 2)} } );", "await cxg.fetch('/a', {a: [1, (2)]}) ;",
    "await cxg.fetch('/a', {a: 1} + x);", "await cxg.fetch(('/a'));",
    "await cxg.fetch('/admin/delete-all');", "await cxg.fetch('/api/WIPE');", "const p = \"/x/purge/y\";",
    "await cxg.fetch('/drop_db');", "await cxg.fetch('/dropdatabase');", "await cxg.fetch('/reset-all');",
    "await cxg.fetch('/factory_reset');", "await cxg.fetch('/factoryreset/now');", "const d = '/deleteall'",
    "for (const i of [1,2]) { await cxg.fetch('/a'); }",
    "const s = 'éé'; await fetch(s);", "/* ☃ */ await cxg.fetch('/é');",
]
heads = [
    HEAD,
    "// @vuln_class: idor\n// @attach_scheme: path\n",
    "// @id: k\n",
    "// @ID: k\n// @Vuln_Class: xss\n// @attach_scheme: path\n",
    "// @id: k\n// @vuln_class: idor\n// @attach_scheme: basename\n",
    "// @id: k\n// @vuln_class: idor\n//   @attach_scheme:   path   \n",
    "  // @id: k\n// @vuln_class: idor\n// @attach_scheme: path\n",
    HEAD + "// @provides: \n",
    HEAD + "// @provides: a_b, c\n",
    HEAD + "// @provides: Bad-Name, ok\n",
    HEAD + "// @requires_artifact: ,,\n",
    HEAD + "// @requires_artifact: " + "x" * 70 + "\n",
    HEAD + "// @requires_auth_count: 0\n",
    HEAD + "// @requires_auth_count: 2\n",
    HEAD + "// @requires_auth_count: -1\n",
    HEAD + "// @requires_auth_count: two\n",
    HEAD + "// @requires_auth_count: +3\n",
    HEAD + "// @requires_auth_count: 1_0\n",
    HEAD + "// @requires_auth_count: 7\n",
    HEAD + "// @requires_identities: {\"owner\": \"alice\", \"attacker\": \"bob\"}\n",
    HEAD + "// @requires_identities: {\"guest\": \"anonymous\", \"entitled\": \"alice\"}\n// @requires_auth_count: 1\n",
    HEAD + "// @requires_identities: {\"guest\": \"anonymous\"}\n// @requires_auth_count: 1\n",
    HEAD + "// @requires_identities: {}\n",
    HEAD + "// @requires_identities: {\"a\": \"x\", \"a\": \"y\"}\n",
    HEAD + "// @requires_identities: {\"Owner\": \"alice\"}\n",
    HEAD + "// @requires_identities: {\"o-wner\": \"alice\"}\n",
    HEAD + "// @requires_identities: {\"o\": \" alice\"}\n",
    HEAD + "// @requires_identities: {\"o\": \"\"}\n",
    HEAD + "// @requires_identities: {\"o\": 1}\n",
    HEAD + "// @requires_identities: {\"o\": \"a\", \"p\": \"a\"}\n",
    HEAD + "// @requires_identities: [\"a\"]\n",
    HEAD + "// @requires_identities: {\"o\": \"a\"}\n// @requires_auth_count: x\n",
    HEAD + "// @requires_identities: {\"it's\": \"a\"}\n",
    HEAD + "// @requires_capability: dom, http_raw\n",
    HEAD + "// @id: second\n",
]
sources = []
for b in bodies:
    sources.append(kit(b))
for h in heads:
    sources.append(kit("await cxg.fetch('/a');", head=h))
for h, b in itertools.product(heads[:6], bodies[:12]):
    sources.append(kit(b, head=h))
sources.append("// @id: k\n// @vuln_class: idor\n// @attach_scheme: path\nfunction cxgProbe(cxg) {}\n")
sources.append("// @id: k\n// @vuln_class: idor\n// @attach_scheme: path\nasync   function  cxgProbe (cxg) {}\r\n")
for path in sorted(glob.glob(os.path.join(ROOT, "pentest", "tests", "fixtures", "**", "*.js"), recursive=True)
                   + glob.glob(os.path.join(ROOT, "tests", "fixtures", "**", "*.js"), recursive=True)):
    try:
        sources.append(open(path, encoding="utf-8").read())
    except (OSError, UnicodeError):
        pass

def refusal(src, destructive_ok, usable):
    v = validate(src, destructive_ok=destructive_ok)
    if not v.ok:
        return "; ".join(v.errors)
    m = _ATTACH_STAMP_RX.search(src)
    if not (m and m.group(1) == ATTACH_SCHEME):
        return "missing current // @attach_scheme: path header; review and stamp this supplied probe before replay"
    need = JsTemplate(path=Path("kit.js"), source=src, meta=v.meta).requires_auth_count
    if need > usable:
        return (f"requires {need} captured authenticated identities; "
                f"{usable} usable identities were supplied with --auth")
    return None

cases = []
for src in dict.fromkeys(sources):
    for destructive_ok in (False, True):
        cases.append({"source": src, "destructive_ok": destructive_ok,
                      "errors": validate(src, destructive_ok=destructive_ok).errors,
                      "refusals": [refusal(src, destructive_ok, n) for n in range(4)]})

rev = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json"), "w") as fh:
    json.dump({"source": "pentest/validator.py validate, pentest/scan_replay.py prepare",
               "generated_at_commit": rev, "cases": cases}, fh, separators=(",", ":"), sort_keys=True)
print(len(cases), "cases")
