# What `scan` does, row by row

Every kind of test and target `bravos-cxg scan` supports, each against a local flawed target
and a local fixed one: what is expected, what is seen, and the test that runs the row.

"Seen" is what the named test asserts. A row a CI job cannot run says why, and what was seen
when it was run by hand.

In the tables: **confirmed** and **refuted** are the verdict record's words
(see [verdict-record.md](verdict-record.md)); **not run** and **errored** are the causes of an
`inconclusive` record. "Detection" is a detection template's finding.

```sh
cargo test --test scan_matrix
```

A command line `scan` cannot read (an unknown flag, value or output format) is refused with
exit 4 and the reason on stderr, and nothing is written. Exit 2 means a confirmed finding or a
`--fail-on` status. A bare `host` or `host:port` in `--scope` is read as `https://`.

## Target kinds

A kit runs in the native kit runtime unless an option or a capability it needs sends it to the
Python engine; `scan` says which on stderr.

| Kind of target | Flawed | Fixed | Seen | Run by |
|---|---|---|---|---|
| Web address, native engine | confirmed, exit 2 | refuted, exit 0 | as expected | `scan_matrix`, `kit_runtime_native` |
| Web address, Python engine | confirmed, exit 2 | refuted, exit 0 | as expected | `scan_matrix`, `auto_probe_scan` |
| Web page in a browser (DOM) | confirmed | refuted | as expected | `auto_probe_scan` |
| WebSocket | proven | not proven | as expected | `kit_runtime_native` |
| Event stream (SSE) | proven | not proven | as expected | `kit_runtime_native` |
| gRPC | proven | not proven | as expected | `kit_runtime_native` |
| Raw TCP and UDP | proven | not proven | as expected | `kit_runtime_native` |
| DNS | proven | not proven | as expected | `kit_runtime_native` |
| Out-of-band callback | proven | not proven | as expected | `kit_runtime_native` |
| Race between requests | proven | not proven | as expected | `kit_runtime_native` |
| MCP server | proven | refuted | as expected | `kit_runtime_native` |
| LLM application | proven | not proven | as expected | `kit_runtime_llm` |
| Chain (signed transaction) | proven | not proven | as expected | `kit_runtime_chain` |
| SSH (needs OpenSSH) | proven | not proven | as expected | `kit_runtime_ssh` |
| Command-line program (`cli://`), kit | proven | not proven | as expected | `kit_runtime_native` |
| Command-line program, detection template | confirmed | refuted | as expected | `probe_contract` |
| Attached desktop app (`cxg.app`, Chromium; needs Chrome) | proven | not proven | as expected on Linux | `kit_runtime_app` |
| Attached desktop app (`cxg.app`, WebKitGTK) | proven | not proven | **not in CI:** needs the WebKitGTK development packages | `kit_runtime_tauri` |
| Android app | proven | not proven | **not in CI:** needs `adb` and a device or emulator; not run for this table | `kit_runtime_android` |
| Electron app (`--target-type electron`) | configuration flaws confirmed | nothing confirmed or refuted | **not in CI:** needs `npm install` in the fixtures and a display; by hand on macOS, as expected | `pentest/tests/test_e2e_electron.py` |
| Electron app, IPC file read by one identity | `inconclusive`, unproven | `inconclusive`, refusal; never refuted | **cannot confirm** (see "Open"); as expected | `test_ipc_file_read_is_held.py`; `test_e2e_electron.py` (not in CI, as above) |
| Host checks (`--host-scan-path`, Electron) | planted token found | no token found | **not in CI**, as above; by hand on macOS, as expected | `pentest/tests/test_e2e_electron.py`, `test_host_probes.py` |
| Configuration checks (Electron source) | found | not found | as expected | `pentest/tests/test_config_probes.py` |

Host and configuration checks are not kits, so they write findings and no verdict record. They
run only when the scan also selects a kit.

## Kits, identities and reports

| Row | Expected | Seen | Run by |
|---|---|---|---|
| Kit without `--commit` | record with no commit | as expected | `scan_matrix` |
| Kit with `--commit` | record carries it | as expected | `kit_runtime_native` |
| Commit taken from the SARIF file | record carries it | as expected | `kit_runtime_native` |
| Finding id, from the SARIF file or `@bravos_finding_id` | record carries it | as expected | `kit_runtime_native` |
| Both engines, same scan | same records | as expected | `kit_runtime_native` |
| Refused kit | `inconclusive`, not run, exit 4 | as expected | `scan_matrix` |
| Kit left out by `--passive` or `--safe` | `inconclusive`, not run, with the reason | as expected | `scan_matrix` |
| Sign-in profiles (`--auth`, `--auth-dir`) | each identity used | as expected | `scan_matrix`, `auth_identities` |
| Session directory, used twice | same result | as expected | `scan_matrix` |
| JSON, CSV, SARIF, HTML, Markdown | written, naming both results | as expected | `scan_matrix` |
| `--ci` or `CXG_CI=1`, auth store readable by others | refused, exit 4 | as expected | `scan_matrix` |

## Injection fixes

Each class runs against one local app with a flawed route and a fixed one. The Python
engine runs the same kits and must give the same records. `refuted` means this test did not
show the flaw, never that the code is fixed (see "Refuting an injection test" in
[verdict-record.md](verdict-record.md)).

| Class | Flawed | Fixed | Never refuted | Seen | Run by |
|---|---|---|---|---|---|
| SQL injection | confirmed | refuted | blocked (403, edge challenge), down (503, dropped connection), signs the tester out, check not armed | as expected | `kit_runtime_native`, `test_injection_refutation_live.py` |
| Command injection (echo and `cxg.oracle.delay`) | confirmed | refuted | output hidden while the command still runs (the delay fires); echo check alone (`inconclusive`, unproven, with the reason); blocked | as expected | `kit_runtime_native`, `test_injection_refutation_live.py` |
| SSRF (cxg's own listener) | confirmed | refuted, when an earlier test in the run saw this target call the listener | target never shown to reach the listener, flawed or fixed (`inconclusive`, unproven, with the reason); rejected with 400; no planted URL sent | as expected | `kit_runtime_native`, `test_injection_refutation_live.py` |
| XSS (`cxg.page.probeXss`, Python engine) | confirmed | refuted | blocked, redirected to sign-in, marker stripped, kit's own marker | as expected | `test_injection_refutation_live.py` |

A scan whose pack holds only the retest of a fixed SSRF route never sees the target call the
listener, so it stays `inconclusive`: see "What this costs in practice" in verdict-record.md.

## Detection templates

A detection template gets **no verdict record**, by design. Each language reports its finding on
the flawed target and nothing on the fixed one (`scan_matrix`). A language whose runtime is not
installed is skipped and named.

| Language | Flawed | Fixed | Seen |
|---|---|---|---|
| C, C++, Go, Java, JavaScript, Perl, Python, Ruby, Rust, Shell, YAML | finding | none | as expected |
| PHP | finding | none | as expected in CI |

A YAML template sends one identity: with `--auth` naming two profiles it is skipped, and says so.

## Every flag

`scan_matrix` runs each flag below on the flawed and the fixed target with one kit and one
detection template. **Same** means: kit confirmed and detection reported on the flawed target
(exit 2), kit refuted and no detection on the fixed one (exit 0).

Rows marked (Python) send the kit to the Python engine. They need PyYAML, Playwright and
Chromium; the `Rust` CI job skips them and the `Pentest (Python)` job runs them.

### Targets and templates

| Flag | Expected and seen |
|---|---|
| `--scope` | same, also from an `@file` list |
| `--templates` | only the named template: no record when the kit is left out |
| `--template-dir` | same (every row) |
| `--template-language` | only that language; `javascript` and `java-script` both work |
| `--template-lang` | same |
| `--severity` | same, or nothing at a level neither template has |
| `--tags` | same, or nothing for a tag neither has |
| `--exclude-templates` | the named templates are left out; `*` and `?` work |
| `--batch-group` | only that group: nothing for a group neither is in |
| `--context` | same |
| `--safe` | same; a kit tagged intrusive or destructive is left out, not run |
| `--passive` | the kit is left out (it is an active test): not run |
| `--ports` | same; the kit keeps to `--scope` as written and the run says so |
| `--top-ports` | same; the kit keeps to `--scope` as written and the run says so |
| `--override-ports` | same; the kit keeps to `--scope` as written and the run says so |

### Probe inputs and identities

| Flag | Expected and seen |
|---|---|
| `--no-author` | same |
| `--commit` | same |
| `--codebase` | same |
| `--auth` | same (every row) |
| `--auth-dir` | same (every row) |
| `--scope-file` | same; an unreadable file, or a key cxg does not know, refuses the kit |
| `--session-dir` | same |
| `--ci` | same with an owner-only auth store |
| `--auth-inputs` (Python) | same |
| `--auth-profile` (Python) | same |
| `--auth-numbers` (Python) | same |
| `--creds-file` (Python) | same; a missing file refuses the kit |
| `--interactive-auth` (Python) | without a terminal: the kit is refused |
| `--me-path` (Python) | same |
| `--skip-health-check` (Python) | same |
| `--insecure-tls` (Python) | same |
| `--client-cert` (Python) | same on a plain-HTTP target |
| `--client-key` (Python) | same on a plain-HTTP target |

### Network

These shape a detection template's requests. A kit signs in with `--auth`.

| Flag | Expected and seen |
|---|---|
| `--proxy` | every request goes to the proxy: with a dead one, errored, exit 5, nothing refuted |
| `--user-agent` | same |
| `--header` | same |
| `--cookie` | same |
| `--follow-redirects` | same |
| `--max-redirects` | same |
| `--egress-allow` | same |

### Kit capabilities and engine controls

| Flag | Expected and seen |
|---|---|
| `--allow-raw-socket` | same |
| `--allow-grpc` | same |
| `--grpc-descriptor-set` | same |
| `--no-grpc-reflection` | same |
| `--destructive-ok` | same |
| `--attestation` | same |
| `--no-code-graph` | same |
| `--oast-listener` | same |
| `--oast` | same |
| `--oast-listener-dns` | same |
| `--oast-redirect-location` | same |
| `--oast-redirect-status` | same |
| `--oast-dns-rebind-ip` | same |
| `--oast-interactsh` | same |
| `--template-timeout` | same |
| `--stall-timeout` (Python) | same |
| `--no-restart` (Python) | same |
| `--mitigation-mode` (Python) | same; an unknown value is refused, exit 4 |
| `--attacker-origin` (Python) | same |
| `--enable-chaining` (Python) | same |
| `--discover-routes` (Python) | same |
| `--capture-http` (Python) | same |
| `--headed` (Python) | **not run:** opens a browser window, which needs a display |

### Program targets

A web target ignores these; `probe_contract` covers them on a `cli://` target.

| Flag | Expected and seen |
|---|---|
| `--arg` | same |
| `--stdin-file` | same |
| `--input` | same |
| `--target-env` | same |
| `--require-instrumentation` | same |
| `--instrumented-manifest` | run by `build_instrument` (needs nightly Rust) |

### Desktop targets

| Flag | Expected and seen |
|---|---|
| `--target-type` (Python) | `web`: same; `electron` with no app: refused, exit 4 |
| `--app-cmd` (Python) | same on a web target; the Electron rows above use it |
| `--app-binary` (Python) | same on a web target |
| `--host-scan-path` (Python) | on a web target the kit is refused |

### Performance and output

| Flag | Expected and seen |
|---|---|
| `--parallel-targets` | same |
| `--parallel-templates` | same |
| `--timeout` | same |
| `--retry` | same |
| `--rate-limit` | same |
| `--aggressive` | same |
| `--stealth` | same |
| `--output` | the reports are written there (every row) |
| `--output-format` | each format written; an unknown name is refused, exit 4 |
| `--quiet` | same |
| `--fail-on` | same results; also exit 2 when a named status occurred |
| `--config` | same |
| `--verbose` | same |
| `--no-color` | same |
| `--help` | prints the help, exit 0 |

### Accepted, not implemented

`scan --help` marks these "Not Implemented". Each is accepted and changes nothing:
`--protocol`, `--protocols`, `--threads`, `--stream`, `--resume`, `--distributed`,
`--coordinator`, `--worker-id`, `--profile`.

## Open

- **An IPC file read cannot be confirmed with one identity.** The Electron file-read template is
  classed `idor`, which only two identities can prove. The class it tests, `path_traversal`, is
  proven by cxg reading the file's content back itself, and that check sends HTTP requests only.
  So on the flawed app the leak is held `inconclusive` (unproven), on the fixed app the rejection
  is `inconclusive` (refusal), and neither is ever `refuted`. To confirm, cxg needs a content
  read-back check for IPC channels, with the template classed `path_traversal`.
