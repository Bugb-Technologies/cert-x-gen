# Template contract (v1)

This document defines how `cxg scan` runs a template, in any of the 12 languages.
`cxg capabilities --json` reports the same contract at run time. A caller should read
that report rather than parse `cxg scan --help`. Its `contract_version` is `1`.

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

`cxg capabilities` shows which of these are installed on this machine, with their
versions.

## Identities

A template names roles, never secrets. `cxg auth` keeps the credentials:

```sh
cxg auth add --profile alice --target https://uat.example.com --bearer-env ALICE_TOKEN
cxg auth add --profile svc --target http://127.0.0.1:8080 --header 'X-Api-Key: …'
cxg auth import --profile bob --target https://uat.example.com --storage-state bob.json
cxg auth list            # names, targets, header names, fingerprints; never a value
cxg auth verify --profile alice --path /api/me   # exit 0 alive, 1 refused, 2 could not check
cxg auth remove --profile svc
```

Profiles live in `~/.cert-x-gen/auth` (or under `CERT_X_GEN_HOME`, or `--auth-dir`), in
the same files `cxg pentest auth` writes, owner-only. `import` takes a Playwright
`storage_state` exported from any browser session, so SSO and MFA logins are captured
once, elsewhere, and replayed here with no browser.

A scan uses only the profiles the operator passes for that run:

```sh
cxg scan --scope https://uat.example.com --template-dir kits --auth alice,bob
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
