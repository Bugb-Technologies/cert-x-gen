# Template contract (v1)

This document defines how `bravos-cxg scan` runs a template, in any of the 12 languages.
`bravos-cxg capabilities --json` reports the same contract at run time. A caller should read
that report rather than parse `bravos-cxg scan --help`. Its `contract_version` is `1`.

## What cxg gives a template

A template runs as its own process: an interpreter runs it, or a compiler builds it
first. YAML templates are the exception and run inside cxg. cxg passes the target
in environment variables:

| Variable | Meaning |
|---|---|
| `CERT_X_GEN_MODE` | Always `engine` |
| `CERT_X_GEN_TARGET_HOST` | Host, or for a `cli://` target the absolute path of the binary |
| `CERT_X_GEN_TARGET_PORT` | Port, for network targets |
| `CERT_X_GEN_TARGET_KIND` | `http`, `https`, `tcp`, … or `cli` |
| `CERT_X_GEN_ARGV` | JSON array of arguments for a `cli://` target (`--arg`) |
| `CERT_X_GEN_STDIN_FILE` | File to feed the target on stdin (`--stdin-file`) |
| `CERT_X_GEN_INPUT_DIR` | Corpus directory (`--input`) |
| `CERT_X_GEN_TARGET_ENV` | JSON object of extra target environment (`--target-env`) |
| `CERT_X_GEN_TARGET_INSTRUMENTATION` | Sanitizers detected in the target build, comma-separated |
| `CERT_X_GEN_ADD_PORTS` / `CERT_X_GEN_OVERRIDE_PORTS` | Port overrides from the scan |
| `CERT_X_GEN_CONTEXT` | JSON object of `--context` values the template declared |
| `CERT_X_GEN_IDENTITIES` | JSON object of credentials, one entry per role (see Identities) |
| `CERT_X_GEN_PROXY` | The run's scope route, also set as `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (see Scope route) |

The template must use only these to reach the target. A template stays runnable on
its own: set the variables yourself and run it.

## What a template declares

Headers go in the file's leading comments as `@field: value`, in that language's
comment syntax (`#`, `//`, `/* * */`). YAML uses top-level keys instead.

- Required: `@id`, `@name`, `@author`, `@severity`, `@description`.
- Optional, unchanged from earlier releases: `@tags`, `@cwe`, `@cvss`, `@references`,
  `@confidence`, `@version`, `@context_vars`, `@vuln_class`, `@hypothesis_tags`,
  `@batch_group`, `@auto_probe`, `@allow_nonzero_exit`, `@oracles`, `@target_kinds`.
- **New in v1: `@runtime`.** These are programs the template needs on `PATH` on top
  of its language's own interpreter or compiler, for example
  `# @runtime: adb, chromium`. A name containing `/` is checked as a path. Names are
  case-sensitive.
- **New in v1: `@requires_identities`.** A JSON object mapping each role the template
  tests as to a saved profile, for example
  `# @requires_identities: {"attacker": "alice", "victim": "bob", "guest": "anonymous"}`.
  See Identities.
- **`@refusal_statuses`** (JavaScript kits, additive to v1). Extra 4xx statuses the
  kit's guard refuses with, beyond 401/403, for example `// @refusal_statuses: 402`.
  The engine still needs an entitled control that succeeded on the same request before
  it calls a refusal refuted. Listed under `template_headers` in `capabilities --json`.
- **`evidence.assertions`** (JavaScript kits, additive to v1). A kit can state what its
  own requests returned, and the engine checks every statement against the traffic it
  sent. Each `cxg.fetch`/`fetchAs`/`raw`/`rawAs` result carries a `request_id`; an
  assertion is `{role: "control" | "attack", request: <request_id>, status: <n or [n]>,
  body_contains?, body_lacks?, refusal_says?, proves_session?}`, and the finding's `evidence.outcome`
  says what they prove. **Refuted** needs every attack refused (4xx or a declared
  `@refusal_statuses`) and paired with a control a credentialed identity was served (2xx)
  with the same method on the same origin — so an input guard reads as "the same user's
  clean request is served, the hostile one is refused", which a same-request control
  cannot express. **Confirmed** needs the attacker served (2xx) a body marker that a
  different, at least as entitled, identity's control was also served. Any statement the
  traffic does not bear out, a request the kit did not send, or a redirected, edge or rate-
  limited response leaves the finding inconclusive with the reason. A control served, or a
  refusal carrying a stated marker with `proves_session: true`, proves that session live.
  Bodies are read for the marker only and never copied into the report. Listed as
  `kit_evidence` in `capabilities --json`.
- **`refusal_says`** on an attack assertion (JavaScript kits, additive to v1). An MCP tool
  that refuses answers HTTP 200 with `isError: true`, so no status says its guard held.
  Quote the guard's own words instead, at least 4 characters of them, for example
  `{role: "attack", request: other.request_id, status: 200, refusal_says: "Note not found"}`.
  A broken test, a missing record and a dead session give the same answer, so a 2xx counts
  as refused only when the engine saw all of this:
  - The attack's body holds one JSON-RPC answer (JSON or an event stream), and it is an MCP
    tool error or a JSON-RPC `error` other than -32700, -32600 and -32603, which say the
    call or the server broke. The stated words are in that error and not in the request.
  - After the attack, a different, at least as entitled, identity was served the identical
    call, with a `body_contains` marker that is not in the request and not in the attack's
    answer. The JSON-RPC `id` and the `Mcp-Session-Id` header may differ; nothing else may.
    Send this control after the attack even when the kit also sent it before.
  - The attacker was served a call of its own on the same URL, with a `body_contains`
    marker. An `anonymous` attacker needs none.

  Anything else is inconclusive with the reason. A guard on the arguments themselves (a
  hostile path or query sent by one user) has no identical call that is served, so its
  fix is still "could not test" when the tool answers 200. A 2xx answer that is a JSON-RPC
  error never counts as a served control. Listed as `assertions.refusal_says` under
  `kit_evidence` in `capabilities --json`.

## What a template prints

Write a JSON object to stdout:

```json
{"findings": [{"title": "…", "severity": "high", "description": "…",
               "evidence": {"request": "…", "response": "…"}}],
 "metadata": {"status": "refuted", "detail": "why"}}
```

`metadata.status` is optional. When it is absent, cxg infers the status: any finding
means `confirmed` and none means `refuted`. A template that could not exercise the
target should say so (`skipped` or `errored`) and not let cxg read silence as a
refutation.

## Verdicts

Every template, run against every target, gets one row in the report's `executions`
ledger:

| Status | Meaning |
|---|---|
| `confirmed` | The template ran and found the defect |
| `refuted` | The template ran, exercised the target, and found no defect |
| `skipped` | It could not test: wrong target kind, missing runtime, unusable build |
| `errored` | It could not test: the template or its setup failed |
| `timed-out` | It could not test: it exceeded its time budget |

Only `confirmed` and `refuted` are verdicts about the target. The other three mean
**could not test**, and `capabilities` lists them under `could_not_test`. An empty
findings list is not proof of safety unless the row says `refuted`.

## Runtimes

Before a template runs, cxg checks that its runtime is installed: the language's own
programs plus anything in `@runtime`. If one is missing, the row is `skipped` with
`detail` set to `runtime-unavailable(<missing>)`, for example
`runtime-unavailable(adb)` or `runtime-unavailable(gcc|clang)`, and the template is
not run. cxg looks the programs up on `PATH` and never runs a declared name.

| Language | Needs |
|---|---|
| YAML | nothing (built in) |
| Python | `python3` |
| JavaScript | `node` |
| Shell | `/bin/bash` |
| Go | `go` |
| Rust | `rustc` |
| Ruby, Perl, PHP | `ruby`, `perl`, `php` |
| Java | `javac` and `java` |
| C | `gcc` or `clang` |
| C++ | `g++` or `clang++` |

`bravos-cxg capabilities` shows which of these are installed on this machine, with their
versions.

## Identities

A template names roles, never secrets. `bravos-cxg auth` keeps the credentials:

```sh
bravos-cxg auth add --profile alice --target https://uat.example.com --bearer-env ALICE_TOKEN
bravos-cxg auth add --profile svc --target http://127.0.0.1:8080 --header 'X-Api-Key: …'
bravos-cxg auth add --profile alice --target dns://ns1.example.com --dns-key alice-key --dns-key-secret-env ALICE_TSIG
bravos-cxg auth add --profile alice --target cli:///path/to/DesktopApp --user-data-dir ~/app-alice
bravos-cxg auth add --profile alice --target ssh://box.example.com --ssh-user alice --ssh-key ~/keys/alice_ed25519
bravos-cxg auth add --profile alice --target http://127.0.0.1:8545 --wallet-key ~/keys/alice.hex
bravos-cxg auth import --profile bob --target https://uat.example.com --storage-state bob.json
bravos-cxg auth list            # names, targets, header names, fingerprints; never a value
bravos-cxg auth verify --profile alice --path /api/me   # exit 0 alive, 1 refused, 2 could not check
bravos-cxg auth remove --profile svc
```

Profiles live in `~/.cert-x-gen/auth` (or under `CERT_X_GEN_HOME`, or `--auth-dir`), in
the same files `bravos-cxg pentest auth` writes, owner-only. `import` takes a Playwright
`storage_state` exported from any browser session, so SSO and MFA logins are captured
once, elsewhere, and replayed here with no browser.

A scan uses only the profiles the operator passes for that run:

```sh
bravos-cxg scan --scope https://uat.example.com --template-dir kits --auth alice,bob
```

Each template then gets `CERT_X_GEN_IDENTITIES`:

```json
{"attacker": {"profile": "alice", "fingerprint": "sha256:…", "anonymous": false,
              "headers": {"Authorization": "Bearer …", "Cookie": "sid=…"},
              "cookies": [{"name": "sid", "value": "…"}]},
 "guest":    {"profile": "anonymous", "fingerprint": null, "anonymous": true,
              "headers": {}, "cookies": []}}
```

- `headers` is ready to send: saved headers plus a `Cookie` header holding the saved
  cookies that apply to the target (domain, path, `Secure`, not expired).
- With `@requires_identities`, the template gets exactly its roles. `anonymous` means
  no credentials. A profile that was not passed with `--auth`, or does not load, makes
  the row `skipped` with `identity-unavailable(<role>=<profile>: <why>)`: could not
  test, never an unauthenticated run reported as a result. A malformed declaration is
  `identities-invalid(…)`.
- Without the header, the template gets every `--auth` profile keyed by profile name,
  and no variable at all when the run passed none.
- YAML templates run inside cxg, so they cannot read the variable: a YAML template
  given one identity sends that identity's headers on its own requests. Given two or
  more, it is `skipped` with `identities-unsupported(…)`; write a multi-role test in a
  code language.
- The row's `detail` ends with `identities: <role>=<profile>(<fingerprint>), …` so a
  report shows who each test ran as, without a credential in it.

## Scope route

A scan with network targets starts a scope route: a proxy on `127.0.0.1` that holds the
run to the hosts declared for it. The declared hosts are the scan's targets plus any
`--egress-allow HOST`. cxg does not decide where you may test; whatever host you declare,
local, UAT or production, is allowed, on any port.

Every template gets the route as `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (and the
lower-case spellings) and `CERT_X_GEN_PROXY`, with `NO_PROXY` empty so a loopback target
goes through it too. Node gets `NODE_USE_ENV_PROXY=1`, and Java, which reads no proxy
variables, gets the same through `JAVA_TOOL_OPTIONS`. YAML templates use it inside cxg.

- A request to an undeclared host is answered by the route with `403` and the header
  `X-Cxg-Scope: refused`. That covers a redirect to another host: the client's next
  request names it. That reply is the route's, not the target's: read it as "could not
  test". YAML templates already do.
- A declared host that cannot be reached gets no answer, exactly as without the route.
- Each declared name is resolved once, when the scan starts, and the route connects only
  to those addresses, so a name that later resolves elsewhere still reaches them.
- The report's `egress` block lists the declared hosts and their addresses, the hosts
  that went through (with request counts) and what was refused and why.

It is a route, not a sandbox. It covers clients that honour proxy settings: Python
`urllib`/`requests`, curl and libcurl (C, C++, PHP), Ruby `Net::HTTP`, Node `fetch` on
Node 24 or later, Rust `reqwest`, Java `HttpURLConnection`/`HttpClient` with default
settings, and YAML. A template that opens its own sockets, or a client told to ignore
proxies, goes around it, and Go's `net/http` never proxies loopback addresses. Perl's
LWP uses it after `$ua->env_proxy`. When `--proxy`, or `network.proxy` in the bravos-cxg
config, is set, the route is off, every template is given that proxy through the same
variables, and the report says so.


## JS kits on a program target

A JS kit (`async function cxgProbe(cxg)`) can test a local program instead of a web
target: scan it as `cli:///path/to/binary` and the native kit runtime runs it through
`cxg.cli.run`, reads what it left behind through `cxg.file.read`, and gives it a
TLS canary and staged replies through `cxg.oast`. cxg proves a crash, a hang, a
world-readable stored secret and a client that trusts any certificate from what it
watched the program do. The primitives, the proof rules and an example are in
`pentest/docs/TEMPLATES.md` § `cxg.cli` and `cxg.file`.

`bravos-cxg capabilities --json` reports what the kit runtime offers under
`kit_runtime`: the capabilities it honours, the `cxg.*` namespaces it implements, the
target kinds a kit may run against, the classes proven from a program target, and the
placeholder a kit sees in place of a value it asked cxg to seal (`sealed_placeholder`,
proving the `sealed_classes`; `pentest/docs/TEMPLATES.md` § `cxg.sealed`), and the
classes a one-time marker cxg mints can prove (`marker_classes`: a model that followed
planted text; `pentest/docs/TEMPLATES.md` § `cxg.marker`).

A kit can be written in any language bravos-cxg runs except YAML: a template whose
source names `CERT_X_GEN_KIT_ENDPOINT` is a kit, and asks cxg for each request over a
loopback endpoint cxg runs for that one template (`kit_runtime.endpoint` in
`capabilities --json`; `pentest/docs/TEMPLATES.md` § Kits in other languages). It is
judged by the same rules as a JS kit. Run on its own it has no endpoint, and what it
prints is its own word, never proof.

The program runs with a clean environment in a home cxg made for the kit. It is not
given the scope route: a program that opens its own connections is not held to the
declared hosts, so run program targets only on a machine you control.
