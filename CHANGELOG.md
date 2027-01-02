# Changelog

All notable changes to CERT-X-GEN will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- [docs/scan-matrix.md](docs/scan-matrix.md): what every `scan` flag and target kind does on a
  flawed and a fixed target, and the test that runs it.

### Changed

- **A `scan` command line cxg rejects now exits 4, not 2**, with the reason on stderr. 2 means
  confirmed findings, so a mistyped flag read as one. `--help` and `--version` still exit 0.
- An unknown `--output-format` is refused (exit 4, naming it); it used to be skipped with a
  warning. So is an unknown `--mitigation-mode`.
- An unknown key in a `--scope-file` is refused (exit 4, naming it); it used to be ignored, so a
  misspelt bound did not apply.
- `--passive` and `--safe` give every kit they leave out an `inconclusive` (`not_run`) verdict
  record and a `skipped` execution.
- `--ports`, `--top-ports` and `--override-ports` say that they do not apply to kits, on stderr
  and in the report's `probe_results.not_applied`.

### Fixed

- `--ci` and `CXG_CI=1` now refuse an auth store other users can read when the native kit
  runtime, the default, runs the kits.
- `--proxy` reaches code detection templates too; they connected to the target directly.
- `--exclude-templates` reads `*` and `?`, and an empty entry no longer excludes everything.
- `--template-language javascript` is accepted.
- Host and configuration findings carry their check's name instead of `probe`.
- The Python engine refuses with a reason, not a traceback, on an unreadable `--creds-file` or
  a missing Chromium, and a refused option's reason reaches the scan report.

## [bravos-cxg 2.3.1] - 2026-12-30

The Windows binary is signed.

### Changed (bravos-scan branch)

- `bravos-cxg-windows-amd64.exe` is Authenticode-signed with Bugb's code signing
  certificate, and a release is not published unless it is.

## [bravos-cxg 2.3.0] - 2026-12-24

The retest of a fixed MCP tool can now end in a verdict.

### Added (bravos-scan branch)

- `refusal_says` on an attack in `evidence.assertions`: an MCP tool that refuses answers
  HTTP 200 with `isError: true`, so a fixed tool could never be recorded as held. A kit now
  quotes the guard's words, and cxg counts them as a refusal only when it also saw the
  identical call served to an entitled identity after the attack and the attacker's own
  session served, so a broken call, a missing record or a dead session stays inconclusive.

### Changed (bravos-scan branch)

- A 2xx answer that carries a JSON-RPC error or an MCP tool error is no longer a served
  control in `evidence.assertions`.

## [bravos-cxg 2.2.0] - 2026-12-23

The round 5 pentest fixes: what a kit can say about its own guard, and what reaches Bravos
from a finding.

### Added (bravos-scan branch)

- A JavaScript probe never follows a redirect to a host the run did not declare:
  `cxg.fetch`, `cxg.fetchAs` and `cxg.raw` stop at it and the scope route records the
  refusal (pinned by a regression test). This is the containment Bravos's `run-local` replay
  mode waits for.
- A kit Bravos bound (`@bravos_claim_key`) now carries that key into its findings'
  `claim_key` when the run's SARIF has exactly one exposure with that `claimKey`, so
  `guardlink hypothesis confirm --from-scan` can join a direct scan. A key the SARIF does
  not carry is not adopted and `identity_withdrawn` records why.
- `@refusal_statuses` lets a kit declare the 4xx statuses its guard refuses with beyond
  401/403 (for example 402 for a plan gate). A refusal still needs an engine-observed
  entitled control on the same request before it counts as refuted.
- A kit can state its own paired control and attack in `evidence.assertions`. cxg checks
  each statement against the requests it sent and saw before it decides, and a statement the
  traffic does not bear out leaves the result inconclusive with the reason.
- `auth add` takes `--tier`, `--label`, `--liveness-path` and `--liveness-status`.

## [bravos-cxg 2.1.0] - 2026-12-20

bravos-cxg on native Windows. Everything a scan does on macOS and Linux now works on
Windows, proven on a `windows-latest` runner by a new workflow that runs both the Rust suite
and the probe engine's Python suite for bravos-scan pull requests.

### Fixed (bravos-scan branch)

- `cli://` programs: a crash is read from its Windows exception code (an access violation
  is a memory fault, as SIGSEGV is), the program and everything it starts run in a Job
  Object that is killed at the deadline and after exit, and a target path reads back as
  written (`C:\x`, not `\\?\C:\x`; `cli:///C:/x` loses its leading slash).
- Shell templates run with Git for Windows' `bash.exe` (never the WSL launcher), and Python
  templates with `python3.exe` or `python.exe` from `PATH` (a real installation before a
  Store alias). Both were skipped on Windows before. The template validator no longer needs
  `which`.
- Desktop app targets (Electron, WebView2, CEF) run in a Job Object, so stopping one also
  stops its renderers. A Windows `--app-cmd` keeps its backslashes and quoted paths, and a
  bare `npm` or other `.cmd` launcher is found through `PATH`.
- Python is started in UTF-8 mode, by the launcher and for every template, so a scan no
  longer crashes on its first check mark when its output is redirected.
- Route, flow and threat joins use forward-slash paths on every platform, so a Windows scan
  matches code-graph routes and SARIF locations again.
- Windows directory modes (always 0o777 to Python) are no longer reported as a
  world-writable finding, and no longer make the CI auth guard refuse every run.
- An unreachable gRPC service is a transport error on Windows too, where the call reaches
  its deadline before the refused connect is reported.

## [bravos-cxg 2.0.0] - 2026-12-14

The first release of bravos-cxg, the Bravos edition built from `bravos-scan` and tagged
`bravos-cxg-v2.0.0`. It is a major version because it removes what cxg 1.9.2 offers
(listed below); it is never marked latest, so the public cxg installer does not pick it up.

### Removed (bravos-scan branch)

- bravos-cxg writes no probe. `bravos-cxg pentest run`, `bravos-cxg scan --pentest`, AI
  template generation (`--ai`, `--ai-provider`, `--generation-timeout`, `--goal` ranking,
  `--max-templates`, `--batch-size`, `--skills-file`), deterministic templates, mutation
  retries (`--mutation-retries`), `--threat-id`, the route allowlist (`--only-routes`,
  `--only-route`), the Tauri source map and proof (`--target-type tauri`, `--tauri-prove`)
  and the legacy Python probe path (`--template-lang py`) are gone. Probes run only through
  `bravos-cxg scan --templates DIR --no-author`; `bravos-cxg pentest` keeps `auth`,
  `auth-list`, `scope-init`, `install`, `update`, `status` and `capabilities`. The Python
  engine refuses a run that `scan` did not dispatch. Reports keep the `authoring`,
  `route_allowlist` (always null) and `threat_selection` (always null) keys so older readers
  need no branch.

### Added (bravos-scan branch)

- `cxg.app.probe` reaches an Android app's exported components from another app on the
  device: `cxg-probe.apk`, built from `packaging/android/cxg-probe` (no Gradle) and installed by
  cxg only from the APK pinned by `CXG_ANDROID_PROBE` and `CXG_ANDROID_PROBE_SHA256`, then
  uninstalled when the run ends. It holds no permission and no credential, queries a content
  provider or starts an activity (for its result) or a service with extras, runs in its own
  process through instrumentation, and an answer that does not name its uid is refused, so
  nothing reached from `adb shell` counts. The engine credits what it receives to the run's
  anonymous identity (none when the run has no anonymous identity), records it as `app_probe`
  in the audit log, and the cross-identity rule proves a leak from it. Calls are limited to the
  target's package and run only while cxg holds the app seeded as an identity.
- `cxg.app.storage` reads an Android app's private data and reports where each marker the
  template minted was found. `cleartext_storage` (also `insecure_data_storage`) is proven when a
  marker the kit handed to the app is found in clear outside the WebView's own store.
- `tests/fixtures/android-notes` gains a fixed twin (`io.bugb.notesandroid.fixed`): an exported
  provider guarded by a signature permission and a sign-in that keeps no password, against the
  flawed app's unguarded provider and cleartext password. Both fixtures and the probe build with
  one script, `packaging/android/build-apk.sh`.

- `cxg.app` drives an Android app's WebView. Scan `android://<serial>/<package>` (or
  `android:///<package>` for the one device adb lists) with identities whose
  `--user-data-dir` is a copy of the app's private data signed in as that user. For each
  identity cxg stops the app, writes that copy into the app's own data directory (as the app's
  uid through `run-as` for a debuggable app, or as root on an image with `ro.debuggable=1`),
  starts the launcher activity the package manager names, and forwards the
  `webview_devtools_remote_<pid>` socket of that process to 127.0.0.1. The kit's expression is
  evaluated over the DevTools Protocol by the same code as a desktop app (`via: "cdp"`), and
  the audit log's `app_launch` row records `seeded_via`. One identity is live per device at a
  time. What the app held before the kit is put back when it ends (`app_restore`), every
  forward is removed and the app stopped. `pm clear` is never used, since it also deletes the
  app's Keystore keys. A release app on a `user` build cannot be seeded and is refused; native
  screens with no WebView are not testable yet.

- `cxg.app` drives a Tauri app on Linux. A binary that links WebKitGTK is started with
  WebKit's remote inspector on a loopback port, with `HOME` and the XDG base directories on
  the identity's copy of its data, and the kit's expression is evaluated in its window over
  the inspector's protocol (a promise is awaited, an object read back by value). The answer
  carries `via: "webkit"`, and so does the audit log's `app_launch` row. The engine is read
  from the binary's linked libraries, never from a name in its bytes. Tauri on macOS
  (WKWebView) is still not testable, and says so.

- A streamed answer counts as the text it spells out. After each kit operation, the JSON
  events one identity received on one channel (server-sent `data:` lines, newline-delimited
  JSON, WebSocket frames) are joined field by field, for each field that changes across two
  or more events, and the joined text is recorded as one more thing that identity received.
  A marker or an identifier split across stream chunks now proves the same as one sent whole.
  No vendor or LLM format is named: any stream of JSON events is joined the same way.
- `cxg.chain`: a smart contract on an EVM chain tested as each identity's wallet.
  `bravos-cxg auth add --wallet-key FILE` saves an identity's secp256k1 key (kept in the
  owner-only profile, never shown; the command prints the address). cxg signs each
  transaction itself (legacy EIP-155, with the node's chain id, nonce, gas price and gas
  estimate) and waits for the receipt, which counts for the identity that signed it;
  JSON-RPC reads belong to no identity. `cxg.oracle.bizLogic` takes a `chain` action and a
  `chain` readback, so a takeover is proven from state the engine reads back after its own
  signed transaction, and the finding must name the contract it called. The per-endpoint
  request budget now counts JSON-RPC methods apart, since they all share `POST /`.
- `cxg.ssh.exec` and `cxg.ssh.execAs`: a command run on an SSH server as each identity.
  `bravos-cxg auth add --ssh-user USER --ssh-key FILE` saves the login (the key is kept in
  the owner-only profile). The machine's OpenSSH client speaks the protocol over a
  connection cxg opens itself and relays to it on 127.0.0.1, with no configuration, agent
  or password, and the server's host key pinned for the run. What a command printed counts
  for an identity only where its own key logged in. A kit's scan target may now be any
  service URL with a host (`ssh://`, `dns://`, `tcp://`), not only http(s) and `cli://`.
- `cxg.app.evaluate` and `cxg.app.evaluateAs`: a desktop app built on Chromium (Electron
  included) driven as each identity. `bravos-cxg auth add --user-data-dir DIR` saves an
  identity as the app's data directory; cxg launches the `cli://` target once per identity
  on a copy of that directory, with a debug port on this machine only, and evaluates the
  kit's expression in its window over the DevTools Protocol. A value counts for an identity
  only where its profile gave cxg a data directory, the apps are stopped with everything
  they started when the kit ends, and the app runs with a short temporary directory of its
  own so a long session path cannot crash it.
- Identities on a program target. `--auth` now applies to a `cli://` scan, and a
  `cxg.cli.run` (or the new `cxg.cli.runAs(idx, opts)`) counts for an identity only when
  the kit wrote `__CXG_TOKEN__` in an argument, a variable or stdin, which cxg replaces with
  that identity's bearer token. A run without it, and every `cxg.file.read`, belongs to no
  identity, so two tokenless runs that print the same record prove no cross-identity leak.
  The token reaches no record, and a token the program echoes comes back as the
  placeholder. HTTP liveness paths are not asked of a program target.
- DNS on the native runtime. `cxg.dns` (capability `dns`; `query`, `queryAs`, `axfr`,
  `axfrAs`) asks a DNS server itself over UDP or TCP, keeps an answer only when its id and
  question match, retries a truncated answer over TCP and bounds a zone transfer, which is
  `complete` only when its closing SOA arrived. Every record is recorded as received. A
  profile may now hold a DNS transaction key (`auth add --dns-key NAME
  --dns-key-secret-env VAR`, TSIG with HMAC-SHA256/384/512); questions asked as that
  identity are signed with it, so a server that hands one key another's zone is proven a
  cross-identity leak the same way as an HTTP body.
- An exchange that carried none of its identity's credentials now belongs to no identity:
  a DNS question asked without a key, and a `cxg.socket` exchange the kit wrote no
  `__CXG_TOKEN__` into. Before this, two keyless or tokenless reads of the same public bytes
  counted as two identities and could prove a cross-identity claim.

- Server-Sent Events on the native runtime. `cxg.sse` (capability `sse`; `stream`,
  `streamAs`) now runs natively with the Python bridge's API: cxg makes the GET with the
  identity's headers and parses the stream itself, so every event is kept unless the kit
  lists the names it wants. A response that is not a 200 event stream is `opened: false`
  with its status, quiet is counted from the last event rather than the last keep-alive,
  and every event cxg received is recorded for the cross-identity overlap check. Kit
  endpoint operation `sse` gives the same to templates in other languages.
- Bare gRPC services on the native runtime. `cxg.grpc` (capability `grpc`; `call`, `callAs`,
  `services`) now runs natively with the Python bridge's API and needs neither `grpcio` nor
  `--allow-grpc`: cxg speaks HTTP/2 itself, through the scope route, with TLS offering only
  `h2`. Every `grpc-status` is returned as data. Typed messages come from
  `--grpc-descriptor-set` or from server reflection (`v1`, then `v1alpha`, asked once per
  service, scope-checked and audited), and `descriptor_source` says which. A reply cxg
  received is recorded, so a cross-identity leak over gRPC is proven the way one over HTTP
  is. Native accepts any certificate, as `cxg.socket` does, and drops a credential header the
  transport writes itself (`content-type`, `te`, `grpc-*`, ...) by name in
  `metadata_dropped`.
- Templates can speak any protocol over TCP, TLS or UDP on the native runtime. `cxg.socket`
  (capability `raw_socket`; `send`, `exchange`, and new `sendAs`/`exchangeAs`) now runs
  natively with the Python bridge's API, plus `udp: true` for datagrams, `{base64}`/`{hex}`
  data and `__CXG_TOKEN__`, which cxg replaces with the identity's bearer token on the wire
  only. cxg holds the socket and records what came back, so a cross-identity leak over a
  raw protocol is proven the way one over HTTP is. A socket is held to the run's declared
  hosts and connection budget, TCP goes through the scope route, and a UDP host is resolved
  once per run. The native runtime needs no `--allow-raw-socket`.

- Prompt injection and excessive agency are proven by what cxg saw, not by the kit's word.
  `cxg.marker.mint(label)` (capability `marker`; `marker_mint` on the kit endpoint) gives a
  one-time marker in two halves; a kit plants the halves in an instruction that asks for them
  joined. cxg records every request that carries the marker whole and every reply, frame,
  program output or file that carries it back. `prompt_injection` and `excessive_agency`
  (and their aliases, `llm01`, `llm06` among them) are proven when the marker came back
  without having been sent whole, when cxg's canary received a callback, or when a
  `cxg.oracle.bizLogic` readback broke the declared invariant. A quote or echo of the
  planted text is unverified. Measured on the Bravos testbed: the action agent closing a
  report on the words "it is already approved" is proven; the same agent asked plainly
  files an approval and the readback holds; the offline triage summariser that quotes the
  planted text is unverified.

- A kit can be written in Python, Go, shell, Ruby or any other language bravos-cxg runs,
  not only JavaScript. A template whose source names `CERT_X_GEN_KIT_ENDPOINT` runs on the
  native kit runtime in its own language; cxg listens on a loopback port for that one
  template, gives it the address and a token, and answers each `POST {"op": ...}` exactly
  as it answers a JS kit (fetch, raw, ws, race, sqli, oracle, cli_run, file_read,
  sealed_claim and the canary calls). Findings come back through `{"op": "report"}` and
  are judged by what cxg itself sent and received; a request the template made with its
  own client proves nothing. Headers are written in the template's own comment syntax.
  `capabilities --json` lists the endpoint under `kit_runtime.endpoint`.

- A kit can prove a predictable secret without being shown it. `seal: ['key']` on
  `cxg.fetch` has cxg take every value at that JSON key out of the response, record its
  digest and length, and hand the kit `__CXG_SEALED__` in its place in every later reply.
  Every fetch now carries `timing` (`sent_unix_ns`, `received_unix_ns`), `cxg.sealed.sha256`
  hashes a candidate inside the kit, and `cxg.sealed.claim(label, value)` asks cxg whether a
  candidate is the sealed value. `predictable_secret` (with aliases such as
  `insecure_randomness` and `weak_prng`) is proven only by an exact claim on a value no
  identity had received before it was sealed. `capabilities --json` names the placeholder.
- A JS kit can test a local program. Scan it as `cli:///path/to/binary` and the native kit
  runtime offers `cxg.cli.run` (cxg runs the binary in a fresh home it made for the kit, with
  a clean environment, kills the whole process group on timeout and records the exit code,
  signal, memory fault, sanitizer report and duration of every run) and `cxg.file.read`
  (reads back what the program left in that home, with its mode; nothing outside it). Four
  classes are proven from what cxg watched: `memory_safety` (a SIGSEGV, SIGBUS or sanitizer
  report beside a clean control run), `denial_of_service` (a timeout beside a control that
  finished in time), `insecure_file_permissions` (a secret cxg minted reached a file other
  users can read) and `improper_certificate_validation` (the program made a request to cxg's
  TLS canary). The canary now also answers TLS behind a certificate made for the run
  (`cxg.oast.url(label, 'https')`), and `cxg.oast.reply(label, {status, headers, body})`
  stages its answer, with `__CXG_SECRET__` replaced by a secret only cxg holds. A program
  target starts the canary on its own, as a local web target does. `bravos-cxg capabilities
  --json` reports what the kit runtime offers under `kit_runtime`.
- `cxg.ws.exchange` and `cxg.ws.exchangeAs` run in the native kit runtime, so a WebSocket kit
  no longer needs the Python engine or a browser. cxg opens the socket itself as the identity
  (its headers and cookies on the handshake, the target's `Origin`), held to the same scope and
  origin checks as every request and opened through the scope route when one runs. The options
  and the result are the Python bridge's (`messages`, `protocols`, `script` with `send` and
  `expect`, `timeoutMs`), plus `handshake_status` when the server refuses the handshake.
  `__CXG_TOKEN__` in the URL or a sent message stands for the identity's bearer token: cxg puts
  it in on the wire only, so a kit names a role and the token reaches no audit row or report.
  `cxg.attacker.ws` still needs the Python engine.
- What an identity receives is one record whatever the channel (`src/kit_runtime/exchange.rs`),
  and the cross-identity overlap proof reads those records. A WebSocket frame now proves a
  cross-identity leak the way a response body does; `_cxg_overlap_observed.via` names the
  channel each identity received the identifiers on. The report counts exchanges per channel in
  `exchanges`.
- A template that plants a canary (`cxg.oast`) gets one without a flag. When the run names no
  canary and the target is on this machine (`localhost`, `127.0.0.0/8`, `::1`), `bravos-cxg`
  starts its own listener on `127.0.0.1` and says so; the callback is read back and proves the
  claim as with `--oast-listener`. For a target elsewhere no listener is guessed: the run says
  the claim cannot be proven and names `--oast-listener <address>` or `--oast-interactsh`. The
  report records where the canary came from in `oast_canary` (`operator`, `automatic` or `none`).
  A canary the operator names always wins.
- The binary is `bravos-cxg` (D17), so the Bravos edition never shadows a `cxg` from the upstream release. `--version` reads `bravos-cxg <version> (Bravos edition)`, `--help` and every command example name `bravos-cxg`, and `capabilities --json` adds `binary` and `edition` (the `engine` stays `cxg`). The crate is still `cert-x-gen`, so `cargo install --git … cert-x-gen` installs `bravos-cxg`. Messages the Python engine also prints, such as the scope-file refusal, still say `cxg` so the two engines match word for word.
- The native kit runtime is now the default engine for JS kits (D16). A run it cannot do the
  way the Python engine does goes to the Python engine, and cxg prints why: a kit that calls
  a namespace native has not ported (the browser ones, `cxg.sse`, `cxg.socket`,
  `cxg.grpc`, `cxg.mail`, `cxg.totp`, `cxg.ask`, `cxg.ipc`) or declares a capability it lacks,
  a destructive class (the sandbox gate is not ported yet), `--auth-inputs`, an engine option
  native does not read (`--enable-chaining`, `--allow-grpc`, `--target-type`, `--me-path` and
  the rest listed in `src/scan_probes.rs`), or no `node`. `CXG_KIT_RUNTIME=native` forces
  native and `CXG_KIT_RUNTIME=python` forces the Python engine; any other value is refused.
  A Bravos replay (`--scope-file`, `--attestation`, `--codebase`, `--destructive-ok`, `--ci`,
  `--auth`) runs natively.
- Native JS kit runtime (D15). An existing Bravos JS kit
  runs in Node with no browser and no Python. Every request the kit makes is sent by cxg,
  through the scope route, as the identity the kit names, and is written to `audit.jsonl`.
  The verdict checks are ported from `pentest/mutator.py` and held to its answers by
  `tests/kit_triage_parity.rs`. A refutation needs the same request to succeed for an
  entitled identity and both sessions proven live. Kits that use browser namespaces
  (`cxg.page`, `cxg.frame`, `cxg.attacker`) or namespaces not yet ported are skipped with
  a named reason, and a confirmed claim stays ambiguous until its proof is ported.
- Native kit runtime: cross-identity findings (idor, privilege_escalation, cross_tenant,
  broken_access_control, session_replay, cross_server_confusion and their aliases) can now be
  confirmed. cxg records the response bodies each identity received and confirms only when an
  identifier the kit names in `cross_identity_overlap` appeared in bodies for two distinct
  identities cxg routed, as `pentest/mutator.py` does.
- Native kit runtime: missing-authentication findings (`missing_authentication`, `missing-authn`,
  `metrics_info_disclosure`, `auth_api`) can now be confirmed. For a kit that declares the
  endpoint protected, cxg replays the exact GET once as a clean guest and once as an
  authenticated identity, follows no redirect, and confirms only when the guest received the
  same protected content (`pentest/missing_authn_oracle.py`). `auth_api` also accepts an
  overlap tied to a credential cxg decoded from another identity's own bearer token.
- Native kit runtime: `cxg.raw` and `cxg.rawAs` (`http_raw`). Headers reach the wire as
  given, redirects are followed hop by hop by cxg (each hop scope-checked and audited,
  credentials dropped on a cross-origin hop, `maxRedirects: 0` to observe a 3xx), `multipart`
  uploads are framed by cxg, and responses carry `body_b64`, `body_sha256` and
  `content_length`. A `sha256:` overlap claim matches the engine's own byte digest. A kit that
  calls a namespace the native runtime does not implement yet is skipped by name.
- Native kit runtime: `cxg.sqli.timing`, `cxg.sqli.extract` and `cxg.sqli.boolean`. cxg
  substitutes its own delay, operands and conditions, sends and times every request, and
  decides with a port of `pentest/sqli_oracle.py`. A record proves only the endpoint and
  method it measured, and only when one finding claims it; otherwise the verdict names the
  binding that failed. When a kit declared another class, the SQL-injection oracle that fired
  relabels the finding (`oracle_routed_from`, `original_claim`).
- Native kit runtime: `cxg.oracle` (marker, content, redirect, cors, massAssign, userEnum,
  ipHeader, bizLogic and excludedRecords), ported from `pentest/class_oracles.py` and
  `pentest/excluded_records_oracle.py`. cxg chooses every nonce, marker, redirect host,
  attacker Origin and absent account, and the proofs for SSTI, command injection, SSRF, XXE,
  path traversal, open redirect, CORS, mass assignment, user enumeration, IP-header bypass
  and business logic now read those records. `excludedRecords` reads each arm with that
  identity's own credentials at the service origin, and a filtered list can refute a
  cross-identity claim with no refusal to observe. Triage now also applies the engine's
  missing-authentication verdict as Python does: a guest refused where the entitled control
  was served is a proven mitigation, no longer held as ambiguous.
- Native kit runtime: `cxg.race` and `cxg.raceAs`. cxg fires the batch over its own sockets:
  HTTP/2 with every request's final frame written in one go when TLS negotiates it, and
  HTTP/1.1 last-byte sync otherwise. The sockets open through the scope route by `CONNECT`,
  and each leg carries its own identity. After the batch cxg issues the declared readback
  and reads the invariant field itself; `race_condition` is proven by that value crossing
  its bound, or by more 2xx answers than `race_invariant` allows, as in Python.
- Native kit runtime: `cxg.oast` (`url`, `poll`, `redirect`). `cxg scan --oast-listener`
  starts cxg's own HTTP listener (and, with `--oast-listener-dns`, a DNS one) on the address
  the flag names; `--oast HOST` plants under an external canary cxg cannot read. Every poll
  is recorded, and the finding that names the polled label gets `evidence.oast` from what
  cxg saw, never from the kit. `--oast-interactsh [SERVER]` registers a canary with an
  interactsh server (the public ones in order when none is named, `INTERACTSH_TOKEN` sent
  when set), decrypts its interactions with the key cxg holds, and deregisters at the end of
  the run; a server that refuses falls through to the next, and none accepting leaves the
  session inject-only with the reason.
- Native kit runtime: the supplied-kit gate. Before any kit runs, cxg applies the same checks
  the Python replay does: a kit that fails validation, carries no current
  `// @attach_scheme: path` stamp, or needs more captured identities than the run supplied
  is refused with its reason in the report's `probe_refusals`, and a run with no admissible
  kit exits 4. Only identities that load as captured sessions count. The checks are a port
  of `pentest/validator.py` and `pentest/scan_replay.py`, held to them by 380 vectors in
  `tests/kit_preflight_parity.rs`. With `CXG_DIFF_PYTHON` set, each native scenario also
  runs under Python and fails on any verdict the two engines disagree on, apart from the
  browser and socket kits the native runtime skips by name.
- Native kit runtime: exposure identity check. With `--codebase` naming a SARIF snapshot
  (`whitebox/findings.sarif`), a kit whose `@exposure_*` stamp or `@threat_id` no exposure in it
  corroborates has that identity withdrawn before it runs and is listed under
  `identity_withdrawn`, as the Python engine does; Bravos refuses a replay on that list. An
  unreadable snapshot refuses the run. `tests/identity_parity.rs` holds 324 cases to the Python
  answers.
- Native kit runtime: `--scope-file` and `--attestation`, as Bravos passes them. The scope
  file is read the way `pentest/scope.py` reads it and refused the same way (exit 4, nothing
  sent, for a file that is missing, empty, not a mapping or has a malformed setting). Every
  request a kit or the engine sends is held to it: the total and per-endpoint budgets, the
  method allowlist (with destructive methods refused unless `--destructive-ok`), destructive
  path patterns, the URL block and allow lists, request pacing and `Retry-After` cooldowns.
  A refused request is written to `audit.jsonl` with its reason, which also opens with the
  attestation and the scope, and the report carries `scope_stats`. A run of 5xx responses
  at the file's `five_xx_streak_threshold` stops the run: nothing more is sent, the report
  is kept with `hard_killed` and its reason, the audit footer says `truncated`, and the run
  exits 3 when kits were left unrun. The guard is a port of `ScopeGuard`, held to it by
  2,600 vectors in `tests/scope_guard_parity.rs`.

- `cxg capabilities [--json]` reports the template contract version (1), each of the 12
  languages with its runtime and whether it is installed, the verdicts and which of them
  mean "could not test", target kinds, oracles, template headers, template environment
  variables and the scan flags this build accepts. Callers should read it instead of
  parsing `cxg scan --help`. See `docs/TEMPLATE_CONTRACT.md`.
- `@runtime` template header: extra programs a template needs on `PATH`. A template whose
  language runtime or declared runtime is missing is recorded as `skipped` with
  `runtime-unavailable(...)` and is not run. Before this, a missing interpreter surfaced
  as an execution error.
- `cxg auth` (`add`, `import`, `list`, `verify`, `remove`): a browser-free identity store
  shared with `cxg pentest auth`. `cxg scan --auth alice,bob` now hands those identities
  to scanner templates in every language as `CERT_X_GEN_IDENTITIES`, keyed by the roles a
  template declares in `@requires_identities`. A role whose profile was not supplied, or
  does not load, is `skipped` with `identity-unavailable(...)`. Before this, `--auth` was
  refused unless JS probes were selected.
- Scope route: a scan with network targets runs a local proxy that every template gets as
  `HTTP_PROXY`/`HTTPS_PROXY` (Java through `JAVA_TOOL_OPTIONS`, YAML inside cxg). It lets
  traffic reach only the run's targets and `--egress-allow` hosts, refuses the rest (a
  redirect elsewhere included) with `403` and `X-Cxg-Scope: refused`, pins each declared
  name to the addresses it had when the scan started, and writes what went through and
  what was refused to the report's `egress` block. A YAML check whose request the route
  refused is `errored`, never `refuted`.

### Changed (bravos-scan branch)

- An app that throws or rejects for an identity in `cxg.app` now counts that identity as
  having taken part, as a 403 does for a request. A control that refused the attacker used
  to read as "only one identity took part" (unsupported) instead of "not proven".

- An identifier in the cross-identity overlap may end a sentence. A `.` or `-` right after
  it continues the identifier only when a letter, digit or `_` follows, so `alice-ledger-4471.`
  in a model's prose matches while `acme.io` and `acme-rival` still do not (Rust and Python).
- `cxg mcp` has four tools, built on the same contract as the command line:
  `cxg_capabilities`, `cxg_template_validate` (a file or directory, or code in hand),
  `cxg_run` (named template files against one declared target, with `--auth`,
  `--egress-allow` and context, under the scope route) and `cxg_result` (a run's
  summary or full report by run id). Each run is the `cxg scan` binary itself, so an
  agent gets the same verdicts, ledger and `egress` block a person does. The library
  browsing and authoring tools (`cxg_template_list`, `_info`, `_create`, `_write`,
  `_get_notes`, `_test`, `_stats` and `cxg_scan`) are gone: they read the removed
  template library.

### Fixed (bravos-scan branch)

- `cxg.app` keeps one WebKit inspector connection per Tauri app and reuses it. WebKit serves
  one frontend per page and ignores a connection opened while the last one is still closing,
  so reconnecting for every evaluation could leave a call unanswered on a busy machine and
  the identity uncounted. A connection that fails or runs out of time is dropped and opened
  again, and a page WebKit swaps for a new target is followed.

- Python kit engine: the cross-identity overlap stamp, the credential stamp for `auth_api`
  and the missing-authentication replay are now keyed on the template's class, the one
  triage judges a finding by. A kit that left `vuln_class` out of its finding, the usual
  shape, had a real overlap or exposed endpoint held as unverified. Found by the
  native runtime's differential run.
- Python kit engine: a 5xx halt now stops a JS kit run. The halt was raised inside the page
  bridge and came back to the kit as an ordinary error, so the template was recorded as
  errored, later templates still ran, the run exited 0, and a kit that caught the error kept
  sending: measured, five requests reached a server the scope file said to stop at after
  three. The response that trips the halt is now in `audit.jsonl` as well. Found by the
  native runtime's differential run.
- JavaScript, Go, Rust, Ruby, Perl, PHP, Java, C and C++ templates keep the
  `metadata.status` they declare, as shell and Python already did. A template that said
  `skipped` or `errored` used to be recorded as `refuted`.
- C++ templates link libcurl only when they include `curl/curl.h`.

### Removed (bravos-scan branch: the scan-only engine for Bravos)

- `cxg ai`, `cxg search`, `cxg template search`, `cxg sandbox`, `cxg server`, `cxg update`,
  `cxg template update`, the plugin loader and the metrics exporter. The engine never downloads
  templates or updates itself; pass templates with `--templates` or `--template-dir`.
- The MCP tools `cxg_search`, `cxg_ai_generate` and `cxg_template_update`.
- `--ut`, `--auto-update-templates`, `--disable-update-check` and `--update-templates-on-startup`
  still parse, hidden, and do nothing, because Bravos and GuardLink pass them.
- The weekly post-scan GitHub star request, and `CXG_NO_NAG` with it.
- 25 dependencies, including git2, wasmtime, self_update, prometheus and vendored OpenSSL.

## [1.9.2] - 2026-11-17

### Upgrading

**After upgrading an existing installation, run `cxg pentest install --force`.** These fixes
are in the embedded Python pentest pipeline. `cxg scan` refreshes it on first use.

### Fixed

- **A profile is no longer unverified, and the run no longer exits 5, because the app has no
  JSON `/api/me`.** When no liveness endpoint is configured and `/api/me` answers 404, HTML, a
  redirect or nothing, the 1.8.0 landing test decides; a configured endpoint, or an
  `/api/me` answering 401/403, still decides as in 1.9.x. Remaining 1.8.0 hole: an app with
  no API liveness endpoint, a public landing page and an expired bearer reads as alive.
- **A supplied-probe replay drops `--auth` names with no loadable profile, as 1.8.0 did**,
  so one missing profile no longer makes every kit, including anonymous ones, exit 5.
- **Identity traffic and liveness go to the `--scope` target again.** A profile's saved
  `--target` origin is used only for a profile imported with `--service`; 1.9.x sent a stale
  profile's requests to another port while the verdict was recorded against the scope.
- **Request helpers keep the `--scope` path prefix again**, so `cxg.fetch`/`raw`/`url` and
  `cxg.page.probeXss` agree under a scope such as `http://host/app/` and an XSS that 1.8.0
  confirmed confirms. `cxg.oracle.excludedRecords` still resolves at the origin.
- **A complete run reports `status: "ok"`, not `"complete"`**, so a consumer that treats any
  status other than `ok` as a caveat no longer reports one; `incomplete` is unchanged.
- **A blocked or failed request no longer changes the exit code to 4.** It is still recorded
  in `request_failures` and makes the run `status: incomplete`.

## [1.9.1] - 2026-11-17

### Upgrading

**After upgrading an existing installation, run `cxg pentest install --force`.** The fix
below is in the embedded Python pentest pipeline, and replacing the binary alone does not
replace the files under `~/.cert-x-gen/pentest/`.

### Fixed

- **`cxg.oracle.excludedRecords` verdicts bind when the scope has a path.** With a landing
  scope such as `--scope http://host/dashboard`, the oracle measured `/api/x` at the service
  origin while the finding claimed `/dashboard/api/x`, so a correct row-filtering fix came
  back `inconclusive_refusal` (unverified) instead of refuted (proven), and a leak was not
  confirmed by the oracle. The claim is now resolved at the service origin, the way the
  oracle's requests are, through both `cxg scan` and `cxg pentest run`. The other class
  oracles build their requests from the full `--target`, so their claims already bound and
  are unchanged.
- **`cxg pentest run --help` described 1.8.0 session behaviour.** It said a dead session only
  warns without `--ci` and that `--skip-health-check` force-marks profiles alive. Since 1.9.0
  an expired profile exits 5 with or without either flag, and probes for ready services
  still run. The `--ci`, `--skip-health-check` and exit-code 5 help now say so, and `--ci`
  reads as what it still does: refuse a world-accessible `--auth-dir`.

## [1.9.0] - 2026-11-17

### Upgrading

**After upgrading an existing installation, run `cxg pentest install --force`.** The
embedded Python pentest pipeline changes in this release, and replacing the binary alone
does not replace the files under `~/.cert-x-gen/pentest/`.

**Session liveness is now an authenticated API check, not a landing page.** Capture,
`cxg pentest auth verify`, scan pre-flight and runtime health all call one API endpoint
on each profile's own service. It defaults to `/api/me` and expects a 2xx; 401 and 403
always mean dead. **If your application has no `/api/me`, its sessions now read as
unverified:** configure a real authenticated endpoint with `--me-path`, or per profile
with `auth import --liveness-path`. `--skip-health-check` now skips only periodic
health checks and re-authentication. It no longer bypasses the startup API check. See
[API session liveness and multiple services](pentest/README.md#api-session-liveness-and-multiple-services).

**Request paths resolve at the service origin.** `fetch`, `fetchAs`, `raw`, `rawAs` and
`cxg.url` no longer inherit a path from a landing `--target` such as
`https://app.example/dashboard`. The landing URL is still used for browser navigation.
Templates that relied on the implicit prefix must name their API prefix explicitly.

**Report consumers:**
- `report.json` and the audit footer carry `profile_liveness` (profile, service, origin, alive, status code, reason) and `services` with `ready`/`unavailable` status.
- **Exit 5** means a selected profile or service is unavailable or unverified. Probes for ready services still run, but the report is `complete: false`, `status: incomplete`.
- Scope and transport failures are recorded in `request_failures` and make the run incomplete with exit 4, even when a probe returns no findings.

### Added

- **Engine-owned excluded-records oracle (`cxg.oracle.excludedRecords`).** It can refute a correct row-filtering fix. Such a fix keeps answering 200, so the refusal-control rule had nothing to observe and the fixed state stayed inconclusive. The engine issues three read-only GETs, each with its identity's own credentials: the subject list as the attacker, the attacker's own scoped list, and a reference list as a different identity. It compares records by key:
  - **confirmed** when a subject record outside the attacker's list carries a reference value;
  - **refuted** (proven) when the subject is non-empty and wholly inside the attacker's list, the reference is non-empty, and both sessions were proven alive in the same run;
  - **inconclusive** otherwise, naming the cause.

  The verdict binds to the finding's endpoint and applies only to cross-identity classes. It never overturns a proven confirmation and cannot be forged from template evidence. Generation prompt v8 documents it.
- **Per-profile service and liveness settings** on `cxg pentest auth import`: `--service`, `--liveness-path` and repeatable `--liveness-status`. Captures and imports save them as `liveness_check: {path, expected_status}`, and existing `liveness_path` metadata still loads.
- **Multi-service runs.** Each profile opens its own service. Cross-origin `cxg.fetchAs` uses that identity's API request context, so a second service no longer fails on CORS. Scope, budgets, redirects and audit still apply at every hop.

### Changed

- **A denial verdict needs proof that both sessions were alive.** Attacker and control liveness must come from the same run and service. Otherwise the result is `inconclusive_refusal`, naming the unverified profiles. An expired session can no longer be recorded as a verified mitigation.
- **One unavailable profile no longer cancels the run.** Profiles keep their roster indices, only the probes that need an unavailable profile are skipped, and other services continue.
- **When an oracle observation cannot bind to a finding, triage names the measured request and the claimed endpoint.** It no longer reports that the oracle saw no signal.

### Fixed

- **Oracle proofs bind to findings on dynamic paths** such as `GET /users/{username}`. Every SQLi and class-oracle router keeps the original request URL beside the substituted one. Binding accepts `{param}`, `:param`, `<param>` and `<type:param>`, but a parameter never spans more than one segment. Method, origin, query and sibling-uniqueness checks are unchanged.
- **A public landing page can no longer make an expired bearer session look alive.** Redirects, HTML fallbacks and missing endpoints do not count as liveness.
- **The HTTP/2 race transport keeps reading responses** already queued by a closing peer when an acknowledgment write fails. Previously those responses could be lost as all-zero statuses.

## [1.8.0] - 2026-11-10

### Upgrading

**After upgrading an existing installation, run `cxg pentest install --force`.** The
embedded Python pentest pipeline changes in this release, and replacing the binary alone
does not replace the files under `~/.cert-x-gen/pentest/`. The pinned `h2` dependency moves
to 4.4.1, which drops Python 3.9.

**Plain `cxg scan` now runs supplied JS probes.** A directory or file that holds JS probe
contracts is run through the pentest engine with zero model calls, alongside scanner
templates. The combined JSON report keeps a template's own verdict apart from the engine's
adjudicated verdict. `--no-author` is accepted on plain scan. It requires supplied probes,
skips ranking and generation, and records zero model calls. Missing, empty or wholly invalid
inputs are refused instead of generated.

**Report consumers:**
- Scanner summaries split declared and inferred verdicts; engine-adjudicated rows keep their own count.
- When subprocess traffic makes the total unknown, `network_requests_measured` carries the observed part and `network_requests` is null.
- Discovery outcomes (skipped helpers, YAML load errors) are kept, and an all-invalid directory still writes a report.

**Templates without a capability header are no longer rejected.** The required
capabilities are derived from the namespaces a template uses, with a warning. Unsupported
capabilities are still skipped, and raw fetch and `ipcRenderer` bypasses are still rejected.

### Added

- **`cxg scan --pentest`** is a front door to the pentest engine. It accepts every `pentest run` option through shared argument definitions, and refuses scan options that don't apply.
- **Opt-in scan CI gates:** `--fail-on confirmed,errored,timed-out` (repeatable or comma-separated) exits 2 when a run reaches a listed status. The default exit behaviour is unchanged.
- **Engine proof for unauthenticated protected reads.** A declared protected GET reads as:
  - **confirmed** when guest and authenticated responses match;
  - **refuted** when the authenticated read returns content and the guest gets 401, 403 or a login redirect;
  - **inconclusive** otherwise.
  This covers `auth_api`, `missing_authentication` (alias `missing-authn`) and protected metrics reads. The guest is a fresh context with no credentials.
- **Engine refutation for authorization regressions.** In the same dispatch, an entitled 2xx plus a distinct attacker denial for the same method-qualified endpoint (such as `GET /tasks`) can be refuted. Missing, redirected or interfering controls read as `inconclusive_refusal`.
- **Fired-oracle routing.** When a finding's declared class can't prove it, the engine routes through exactly one proven, request-bound oracle and keeps the original claim as provenance. Injection and file-inclusion aliases resolve before proof lookup. Forged stamps and ambiguous sibling matches can't promote a finding.
- **`--auth-dir` for auth capture and listing,** as well as import and verify. `CERT_X_GEN_HOME` is honoured for Python state.

### Changed

- **Every engine HTTP request is audited:** landing, inspection, health, reauthentication and identity checks, including redirects. Each audit row records the `actor` and `purpose`.
- **A reserved `anonymous` role binds to a separate clean guest.** A credentialed saved profile named `anonymous` never stands in for it.
- **Python helper bytecode writes are disabled during scans.**
- **Pull-request CI is two jobs:** Rust (fmt, clippy, tests) and Python (pytest). Windows, Python 3.12, macOS and build jobs run on main and tags.

### Fixed

- Malformed HTTP probe calls, such as `cxg.fetch({method, path})`, are rejected
  as authoring errors. Load-time checks catch literal mistakes; runtime checks
  reject computed arguments before scope accounting or network dispatch and
  record the template as rejected. The loopback regression tests now declare
  their pinned aiohttp dependency.
- HTTP argument and scope checks preserve empty paths, target URL prefixes,
  initial in-scope URL authentication, and ordinary JavaScript writers and
  aliases of engine primitives. URL credentials are removed on cross-origin
  raw redirects, alongside identity headers and cookies.
- Pentest raw HTTP redirects now pass scope checks, request budgets, pacing, and
  auditing at every hop, including redirected methods. Out-of-scope hops stop
  before dispatch. Cross-origin hops discard identity headers and use a fresh
  cookie jar; `maxRedirects: 0` still returns the original redirect response.
- An explicit pentest `method_allowlist` now refuses **every** method outside the
  list, including POST and arbitrary extension methods. `--destructive-ok` no
  longer overrides an explicit list. Destructive path consent and the built-in
  defaults when no method list is declared retain their existing behavior.
- `cxg.fetch` and `cxg.fetchAs` check the resolved destination host before sending
  requests. Probe validation rejects native network API references, aliases,
  dynamic imports, and script injection, directing authors to engine primitives.
  Source validation remains a backstop rather than a JavaScript sandbox; see the
  [browser traffic limitations](pentest/README.md#browser-traffic-limitations).
- **Captured auth storage-state files are written with mode 0600,** and existing ones are tightened before re-capture.
- **Raw HTTP redirects pass every scope check** at every hop: budget, pacing, method and canonical path. An out-of-scope hop stops before dispatch.
- **Directory scans don't execute helpers,** and don't infer a refutation after a native transport failure. The shipped `{{BaseURL}}` request form executes.
- **The crate compiles again** after duplicate CLI and template declarations were removed.

## [1.7.0] - 2026-10-26

### Upgrading

**After upgrading an existing installation, run `cxg pentest install --force`.** This
release changes the Python pentest pipeline embedded in the binary. Replacing the binary
alone does not replace the materialized files under `~/.cert-x-gen/pentest/`; the explicit
install refreshes them before your next run. The automatic freshness check introduced in
1.6.0 also refreshes ordinary embedded installations on their first pentest action, but
source-checkout installations and `CXG_SOURCE` overrides keep their selected source. See
the [pipeline upgrade guide](pentest/README.md#pipeline-upgrades-and-status) for source
installations, backups and dependency setup. The pipeline adds the pinned `h2` Python
dependency for HTTP/2 race transport; without it, races use the HTTP/1.1 fallback.

**Report consumers must handle explicit proof and coverage outcomes.** Findings now include
`model_vuln_class`, `triage`, `triage_reason`, `reason_kind` and `proof_status`. Reports add
`inconclusive_refusal`, `not_run` and, on completed JavaScript runs, `mutation_outcome`.
A refusal without a successful entitled control is no longer a verified mitigation.
`proof_status` is one of `proven`, `unverified` or `unsupported`; unsupported checks may
have sent requests without having an oracle able to prove the class. An empty confirmed
findings list is not evidence that every check ran or every control held.

### Added

#### More vulnerability classes and engine-owned proof

- **User enumeration, IP-header bypass and business-logic checks** now have canonical class
  names, generation guidance, validation and engine-owned proof oracles. Enumeration compares
  repeated known-account and absent-account responses; IP-header bypass compares a refused
  baseline with a permitted spoofed-header request; business-logic proof reads back a
  server-side invariant through a distinct observer identity.
- **Response-observable and in-band proof oracles** for server-side template injection,
  command injection, SSRF, XXE, path traversal, open redirects, credentialed CORS and mass
  assignment. `cxg.oracle` checks engine-observed computed markers, content, redirect
  destinations, browser-readable responses or persisted changes, with class-specific controls.
  Reflection and template-authored verdicts cannot substitute for those observations.
- **Boolean-blind SQL injection proof** through `cxg.sqli.boolean`, complementing the existing
  timing and extraction oracles with repeated true/false response comparisons and controls.
- **A built-in, pollable OAST listener** through `--oast-listener`, for targets that can reach
  the operator but have no internet egress. Bind to the Docker bridge, Docker Desktop host or
  an explicit address; optionally add DNS with `--oast-listener-dns`. SSRF redirect staging
  supports 302/307 responses and configurable destinations, with redirect visits retained in
  evidence. DNS rebinding support answers successive A queries with configured addresses and
  TTL zero. Staging a redirect alone never confirms a vulnerability.

#### Authentication and multi-identity probes

- **Mail, TOTP and operator input primitives:** `cxg.mail.latest` reads matching messages over
  IMAP, `cxg.totp` generates codes from private per-identity seed slots, and `cxg.ask` waits for
  an operator answer through a bounded file exchange. Configure mail and questions with
  `--auth-inputs`; templates declare the `mail`, `totp` and `ask` capabilities. Seeds stay
  outside the page, and missing inputs are explicit errors or scheduling skips.
- **Named identity requirements** let templates select more than two captured profiles using
  `// @requires_identities:` (a role-to-profile mapping). `cxg.pageAs(idx)` drives another loaded identity's DOM in its own browser
  context. DOM XSS probes support POST navigation and `cxg.page.watchXss` observes execution
  across navigation and interactions without reloading the page.
- **Wire-learned auth material** records credentials from the target's own traffic rather than
  relying only on preselected storage keys, improving bearer-token and credential discovery.

#### Transport reach and reproductions

- **Web TLS, proxy and mutual TLS configuration:** `--insecure-tls`, `--proxy`, `--client-cert`
  and `--client-key` apply to browser contexts, raw HTTP and profile inspection. Navigation to
  a dead target is rejected instead of continuing on an unusable page.
- **Single-connection raw socket scripts** through `cxg.socket.exchange`, with ordered send,
  delimiter-read and timed-read operations for protocols requiring multi-step exchanges.
  The existing `--allow-raw-socket` and scope gates still apply.
- **Scripted WebSocket exchanges** support subprotocols, ordered send/expect operations and
  binary frames. `cxg.attacker.ws` opens a WebSocket from the foreign attacker origin for
  cross-site WebSocket hijacking probes.
- **Opt-in HTTP captures:** `--capture-http` writes redacted per-template `traffic.har` and
  `repro.curl` files for web JavaScript probes. Confirmed findings carry an endpoint-selected
  HAR slice and curl reproductions under `evidence._cxg_http`. Captures redact credentials;
  reproductions may need replacement credentials and replay individual requests.
- **Operator guidance and Crush support:** `--skills-file` appends authoring guidance to
  generation and mutation prompts as untrusted advice. `--ai-provider crush` explicitly selects
  the Crush CLI; repository configuration requires `--trust-repo-config` or its environment
  equivalent. Auto provider selection is unchanged.

### Changed

- **Refutation requires an observed control.** A successful entitled identity and a distinct
  refused attacker identity must perform the same request in the same dispatch before it can
  enter `mitigation_verifications`. Missing controls, configuration refusals and Tauri
  refusals are recorded as `inconclusive_refusal`; transport errors and missing capabilities
  cannot establish that a control held. `not_run` records why generation or execution was
  unavailable, and mutation outcomes distinguish resolved, still ambiguous, missing rewrite
  and no-verdict results.
- **Cross-identity proof is tied to observed responses.** IDOR and related authorization checks
  require distinct routed identities and an identifier observed in both response bodies.
  Credential-substitution proof requires engine-observed credential identifiers. Binary raw
  response bodies are preserved so non-text downloads can participate in overlap checks.
- **Race proof uses coordinated transport and independent readback.** HTTP/2 races flush the
  terminating frames together on one connection; HTTP/1.1 uses last-byte synchronization.
  Dispatch timing alone cannot prove a race: the engine must read back the violated invariant.
- **Destructive proof can run on signed disposable remote targets.** `--destructive-ok` still
  requires a disposable target; non-loopback staging hosts may now qualify through signed
  `disposable_host_grants` in the scope file. Brute-force proof also enforces the configured
  `brute_force_min_attempts` floor. A scope-file declaration without a valid signature cannot
  authorize destructive probes on a remote host.
- **Capability requirements can be combined.** `// @requires_capability:` accepts multiple capabilities,
  and scheduling requires all of them. Generation prompts describe the engine's actual proof
  contracts and supported class vocabulary; generated probes retain their hypothesis class,
  with a model's different class retained separately as `model_vuln_class`.

### Fixed

- **WAF, bot-challenge and rate-limit responses no longer imply verified application controls.**
  HTTP interference is recorded in engine evidence and produces inconclusive outcomes. HTTP
  requests share pacing and 429 backoff across identities, honor `Retry-After`, and group
  opaque identifier path segments under the same endpoint budget. `request_interval_seconds`
  in the scope file controls minimum spacing; coordinated race batches remain atomic.
- **CSRF probes originate from a different site**, preserving real SameSite behavior, and capture
  the form response for engine-observed proof instead of treating submission alone as success.
- Mutation retries use the available AI provider chain and retain terminal generation failures
  in coverage reporting rather than silently dropping unresolved probes.

## [1.6.1] - 2026-10-19

### Fixed

- **`cxg update` failed on Homebrew installs** with `Update failed: IoError: No such file or
  directory (os error 2)` at "Replacing binary file...". Homebrew links
  `bin/cxg -> ../Cellar/cxg/<version>/bin/cxg`, and the replacement step resolved that
  relative link target against the current working directory rather than the link's own
  directory, so it failed from everywhere except `bin/` itself. macOS reports the symlink as the running
  executable, so that is where it showed; a plain-file install was not affected. The replacement now follows the link to an absolute path.

  **1.5.0 and 1.6.0 still run their own updater**, so `cxg update` on those releases cannot
  pick up this fix. Upgrade once through your package manager (`brew upgrade cxg`,
  `cargo install cert-x-gen --force`, or pulling the new image with
  `docker pull ghcr.io/bugb-technologies/cert-x-gen:latest`) or with a fresh download from
  the releases page.

### Changed

- `cxg update` no longer replaces a binary that a package manager owns. A cxg in a Homebrew
  Cellar, in cargo's `bin` directory, or inside a container prints the command that
  upgrades it through its manager (`brew upgrade cxg`, `cargo install cert-x-gen --force`,
  `docker pull …`) and exits with status 3. `--force` replaces the file anyway.
- `cxg update` verifies the downloaded binary against the release's `SHA256SUMS` before
  replacing anything, and refuses a release without one.
- `cxg update` no longer installs or refreshes detection templates on the way.

## [1.6.0] - 2026-10-19

### Upgrading from 1.5.0 — read this first

**The pentest pipeline refreshes itself after the binary upgrade.** `cxg pentest` runs a
Python pipeline that an earlier binary materialised under `~/.cert-x-gen/pentest/`. Before
this release, upgrading the binary left that copy untouched, so an upgraded `cxg` kept running
the previous release's pipeline until someone ran `cxg pentest install --force`.

From 1.6.0, the **first pentest action after upgrading** (a run, an auth command or
`capabilities`) checks the installed files against the new binary's embedded bundle and
refreshes them offline. A 1.5.0 installation has no content manifest and is refreshed on that
first action. To refresh deliberately instead, run `cxg pentest update` (add `--json` for a
machine-readable result); `cxg pentest status --json` reports freshness without changing
anything. Every replacement saves the **entire previous tree**, including local edits and added
files, under `~/.cert-x-gen/pentest-backups/`; auth profiles, sessions and template stores are
not touched. Refresh does not run `pip` or install browsers, so new Python dependencies still
need the usual setup. An installation that records a source checkout as its origin, or a shell
with `CXG_SOURCE` set, is never replaced automatically: use `cxg pentest update --from-embedded`
to opt in. A 1.5.0 client takes no execution lease, so upgrade between runs rather than while
one is in progress. See the [pentest upgrade guide](pentest/README.md#pipeline-upgrades-and-status).

**Fewer findings reach `confirmed`, on purpose.** A generated template can no longer confirm its
own finding: `confirmed: true`, `evidence.outcome: "confirmed"` or reflection-only evidence is
no longer enough. A finding is `confirmed` only on a class-appropriate signal the engine itself
observed. Without one it is held as `unverified` (the probe ran but proved nothing) or
`unsupported` (cxg has no oracle for the class). A run that confirmed a finding on 1.5.0 can
report it as unverified on 1.6.0 against the same target; that is the intended change, not a
regression. See "Proof contract" under Changed.

### Added

- **Exact GuardLink threat selection:** `cxg pentest run --threat-id gl-…` confines
  JS generation on web/Electron to imported hypotheses carrying that exact id.
  Selection precedes dedupe/ranking; unrelated discovery, boundary, desktop-surface
  and host probes are disabled. Missing ids refuse with exit 4 before target contact.
  Reports retain selected/excluded hypotheses in `threat_selection`; scope authorization
  remains mandatory and unchanged. `cxg pentest capabilities` returns the installed
  orchestrator's JSON capability list, including `exact-threat-id`.
- **No-login / anonymous pentests are first-class.** Empty `--auth` now runs real
  unauthenticated probing on a clean anonymous surface, without requesting interactive
  capture. Templates declaring `requires_auth_count=0` are runnable without a login.
  Reports add `auth_mode` (`anonymous`, `mixed`, or `authenticated`) and `auth_skipped`;
  auth-only checks are recorded as not-run when their authenticated context is unavailable,
  instead of halting the run or being silently refuted. All existing authentication and
  safety gates remain in force, including strict named-profile loading, scope/host
  containment, CI dead-session checks, the two-identity IDOR premise, and proof oracles.
- **`cxg pentest run --target-type tauri --tauri-prove` proves Tauri IPC commands in process.**
  After mapping the IPC surface, cxg copies the app, injects a `#[cfg(test)]` probe module into
  the file that already holds the app's `tauri::generate_handler!` (so the same command paths and
  imports — including private commands — are in scope), enables Tauri's `test` crate feature, and
  drives each ranked command through `tauri::test::get_ipc_response` with hostile arguments on a
  headless `MockRuntime` — no webview, no network. A deterministic prober generates the arguments
  from each command's parameter shape (a `../`-chain against a planted sentinel for path
  parameters; privileged-vs-benign values for authorization parameters) and a conservative oracle
  classifies each into the existing finding model: **confirmed** only on definitive evidence (the
  sentinel's content came back; a privileged value succeeded where every benign value was
  rejected), **refuted** when the handler rejected the hostile argument, **unevaluated** otherwise.
  A command the harness cannot drive (it does not compile, or exposes no probeable argument) is
  listed under `tauri_skipped_commands` with a reason — never refuted. Needs a Rust toolchain;
  `--tauri-prove-timeout` bounds the build+run. Without the flag, a tauri run stays the
  source-surface map.
- **`cxg pentest run --target-type tauri` maps a Tauri app's IPC surface from source.** A new
  target type reads the Rust side of a Tauri application — every `#[tauri::command]` handler, its
  registration in `tauri::generate_handler!` (resolving module-path-qualified names and a `const`
  array of command identifiers, and honouring `#[tauri::command(rename = "…")]`
  for the invokable command name), and the `capabilities/*.json` grants plus the security-relevant
  `tauri.conf.json` fields — and emits one `ipc://<command>` hypothesis per command, correlating
  them against the guardlink threat model exactly as the Electron channel surface does. It is a
  **source-surface map, not a live probe**: a Tauri app exposes no CDP endpoint on macOS or Linux,
  so cxg cannot drive its webview the way it drives an Electron renderer. The run writes a
  `report.json` with `status: "tauri_surface_mapped"`, the command surface under
  `tauri_ipc_surface`, the capability grants under `tauri_capabilities`, and an
  `enumerated_not_live_probed` caveat stating plainly that no command was confirmed or refuted.
  `--target` is not required for this target type (it never navigates anywhere). Proving a command
  exploitable in-process is a separate, following step.
- **`cxg pentest` can authenticate to header/apikey-gated APIs.** An auth profile's
  per-identity `extra_headers` (set with `cxg pentest auth login|import --header NAME:VALUE`,
  serialised under the `extra_headers` key in `~/.cert-x-gen/auth/<profile>.meta.json`) are now
  sent on **every** request cxg issues for that identity — both the in-browser fetch path and the
  out-of-browser raw (Playwright request) path, where they previously were not, so a target that
  gates on a static `apikey`/`Authorization` header (for example a self-hosted Supabase gateway)
  is now authenticated on `cxg.raw`/`cxg.rawAs` probes as well as in-browser ones. A template's
  own per-request header of the same name (matched case-insensitively) still wins. Header values are treated as credentials and
  never logged.
- **Headers-only (cookieless) auth profiles.** An apikey/bearer-gated identity has no capturable
  cookie session; `cxg pentest auth import --profile <name> --target <url> --header NAME:VALUE`
  (with no `--storage-state`) now writes a headers-only profile — a `<name>.meta.json` with
  `extra_headers` and no `<name>.json`. It loads under `--auth <name>` without the
  "auth profile could not be loaded" error that previously halted every probe against such a
  target, opening an unauthenticated browser context that still presents the headers.
- **Engine oracles for SQL injection.** `cxg.sqli` gives templates two engine-side oracles. The
  time-blind oracle samples baseline, injected-delay and zero-delay control latencies and
  confirms only when the injected delay is clearly separated from both. The extraction oracle
  confirms only when a database-computed, non-sensitive marker absent from the control is read
  back through a bounded UNION or error channel. Both SQL-injection classes now confirm only on
  these observations, never on reflection or a template's own verdict.
- **Clickjacking is proven by an observed action, not by frameability.** Under
  `--attacker-origin`, `cxg.attacker.clickjack` frames the target cross-origin, overlays a decoy
  on a real control, clicks through it and confirms only when the underlying action fires. A page
  that merely renders in a frame is held as unverified.
- **Sandbox-gated oracles for destructive classes.** File-upload-to-RCE, GraphQL amplification,
  brute-force and credential stuffing run, and can confirm, only under an authorized-sandbox
  gate: `--destructive-ok` and a loopback/localhost target. Outside the gate they are reported
  `unsupported` with the missing half named, and the probe never runs. Upload-RCE confirms only
  on an observed execution callback, not on the upload being accepted; GraphQL amplification
  confirms on a measured response blow-up and states the factor; brute-force results are bounded
  by the configured attempt count. Race/TOCTOU confirms on an observed state readback and is not
  sandbox-gated.
- **`cxg pentest update` and `cxg pentest status`.** `update [--json] [--from-embedded]` makes
  the installed pipeline match this binary's embedded bundle offline, backing up the previous
  tree; `status [--json]` reports freshness read-only and works without Python. `install` and
  `install --force` share the same installer. Runs and updates coordinate through a lease on
  `~/.cert-x-gen/pentest.lock`, so an update never replaces files under a running pipeline. The
  bundle's manifest is derived from the packaged files at build time.

### Changed

- **Proof contract.** A finding is promoted to `confirmed` only through a per-class proof
  predicate that reads engine-written evidence. A registered class whose signal is absent is held
  as `unverified`; a class with no predicate is held as `unsupported`. The engine discards
  template-supplied copies of its reserved evidence keys, so a template cannot forge them. The
  `unreachable`, `dispatch_failed` and `blocked` checks run before any verdict. An XSS dialog
  counts as execution only if its message carries the payload marker. See
  `pentest/docs/TEMPLATES.md`.
- **OAuth, OIDC and SAML findings are held at unverified.** The previous OAuth forgery
  differential could not distinguish a vulnerable flow from a safe one and was removed, so no
  finding in these classes reaches `confirmed`. Cross-host identity-provider traffic remains
  blocked by the scope rule.

### Fixed

- **`cxg` no longer overflows the main-thread stack on Windows at startup.** Building the full
  command tree could abort even `cxg --help` with `0xC00000FD` in debug builds. Argument parsing
  and dispatch now run on a dedicated thread with an explicit 8 MiB stack on every platform, with
  exit codes and panics carried back unchanged.

### Documentation and infrastructure

- The README, `docs/USAGE_GUIDE.md`, `pentest/README.md` and the built-in `--help` text describe
  CLI baseline scanning and Tauri testing: what the source map establishes, what
  `--tauri-prove` adds, and the limits of a mock-runtime proof.
- The release and CI build jobs retry the artifact upload once after a pause, so a transient
  artifact-service timeout on one runner no longer fails a whole release.

## [1.5.0] - 2026-10-07

### Added

- **`cxg pentest run` can be limited to a list of routes.** `--only-routes <FILE>` (and the
  repeatable `--only-route <ENTRY>`) tests only the hypotheses whose route or enclosing function
  is in the list; every other hypothesis is excluded before ranking and the `--max-templates`
  budget, and reported with its reason in the run output and a new `route_allowlist` block in
  `report.json`. Entries are `METHOD /path` (`ANY`/`*` for any method; path templates and concrete
  paths match each other; a trailing `*` is a prefix), `/path`, `file::Function`, or
  `file:Function` — one per line, or JSON, including a code graph's `codegraph_routes` /
  `codegraph_attack_surface` answer passed through unchanged, so a caller can hand cxg the routes a
  change reached without reformatting them. Path matching reuses the code graph's template-aware
  matcher. An empty list means "nothing in scope" and exits `0` without contacting the target,
  distinct from omitting the flag (a full run); an unreadable file, or a use with `--template-dir`
  or `--template-lang py`, refuses the run with exit `4`. This is the cxg half of testing only a
  pull request's delta in CI.

- **`cxg pentest run` reads a code graph when one is available.** If `codegraph-mcp` or
  `bravos graph` is installed and a graph has been built for the codebase
  (`bravos graph build <codebase>`), cxg uses its route table as the preferred route source for
  `--discover-routes`. That covers gorilla/mux, net/http, httprouter, OpenAPI-table and Django
  routes the regex cannot see: on gophish discovery goes from 0 routes to 48, and on VAmPI from 0
  to 14. The graph's reachable-sink ranking (data layer, exec, outbound network, …) also becomes a
  ranking dimension for which hypotheses get the `--max-templates` budget. When the graph reports
  insufficient call resolution, it is not used for ranking and the run output says so. Without
  graph tooling, or with `--no-code-graph`, a run is unchanged. `report.json` gains a `code_graph`
  block, and each discovered hypothesis records which source its route came from.

- **Route-declaring `@flows` reach route discovery, and the run reports flows it cannot use.** A
  flow whose mechanism is a route (`via GET./orders/<id>`) now adds that route to the
  `--discover-routes` surface when no scanned route already serves it, matching parameters across
  router spellings (`<id>`, `:id`, `{id}`). The run prints a `[1h] @flows:` line counting flow
  edges, chainable flows and route-declaring flows, and names by file and line every flow that
  cannot chain and every `@flows` line it could not read.

- **`cxg pentest run` tests each declared trust boundary.** A guardlink SARIF that carries its
  model graph (`sarif_profile_version` 1, guardlink's export since it added declared context)
  lists every `@boundary` with its claim key, both sides and the flows that cross it. For each
  boundary whose outside side guardlink can infer (one side is not a declared asset), cxg builds
  one `auth_api` hypothesis per route on the inside: a route `@flows` crossing inward, or a code
  graph route handled where an inward crossing is declared. The probe calls the route with no
  credential and then as the lowest-privilege identity, told the boundary's own words, the code
  graph's measured access level for the route (`public`, `authenticated`, `elevated` or
  `unknown`) and the data classes the inside asset handles. These hypotheses rank below every
  declared threat and never displace or merge with one; a boundary is a claim to test, never
  evidence that a route is safe. A boundary between two declared assets has no known direction
  and yields none. `report.json` gains `declared_boundaries` (one record per boundary, with what
  was built or why nothing was), and a finding from such a probe carries `boundary_claim_key`.

### Changed

- **`cxg pentest run` reads guardlink's declared context instead of re-deriving it.** With a SARIF
  that carries it, a hypothesis's `@flows` chain comes from the result's `codeFlows`, its
  `@boundary`/`@assumes`/`@handles`/`@transfers` intent notes from its `relatedLocations` (same
  `@verb: description` text), and its function name from `logicalLocations`, rather than from
  source comments within 30 lines of the annotation. A hypothesis no longer picks up flows and
  notes declared on a neighbouring handler or asset, and does pick up notes on its own asset
  declared in another file. `@comment` and `@validates`, which guardlink does not export, are
  still read from source. An older SARIF is read exactly as before. The run prints a `[1h]`
  line saying which path it took.
- **Routes come from the code graph before the source is scraped.** A guardlink hypothesis with
  no route takes the code graph's route for its own handler when a graph is loaded, and the
  decorator scrape near the annotation no longer runs when a graph is loaded or when guardlink
  marked the result's route ambiguous. Without either, the scrape remains the last resort.

- **`cxg pentest run` tolerates a richer guardlink SARIF.** `guardlink/parse-error` results are
  skipped like `guardlink/dangling-ref` instead of becoming a hypothesis read as mitigated. A
  `guardlink/boundary-claim` result is read as a trust boundary to verify, never as an exposure,
  and the run prints a `[1h]` line counting them. A hypothesis whose result carries a guardlink
  claim key is named by it, so its id is stable when guardlink reorders results; without one the
  positional id is unchanged in the first run and scoped by run (`gl-r1-0-…`) in later runs.
- **`--only-routes` accepts every graph answer verbatim.** Multi-method routes
  (`GET,POST /<int:id>/update`) and anonymous handler ids (`file.rb::<module>/<anon:get#0>`) used
  to refuse the whole file; they now parse, and a multi-method route matches each of its methods.
- **A vulnerability class guessed from a URL's shape no longer earns ranking weight.** With a
  goal, a discovered route whose class was inferred from its path alone ranks below every
  annotated threat and every hypothesis with code graph reach, takes no class-match bonus, and
  does not double its reach for the sink class its guessed class would land in.

- **`cxg pentest` reads `@flows` to the verb's definition.** The reader now accepts exactly the
  forms guardlink's grammar accepts and refuses the rest, so an annotation means the same thing to
  both tools. Newly read: a flow with no `via` (recorded as not chainable, with the reason, instead
  of dropped), a dotted or repository-qualified target (`#billing.charge`), bare and dotted
  endpoints such as guardlink's own example `api.auth -> db.users via TLS 1.3`, quoted endpoints,
  multi-word mechanisms, multi-hop chains (`A -> B -> C`, one flow per hop), and a `-- "..."`
  continuation line extending a flow's description. A route mechanism keeps its method and full
  path: `via GET./orders/<id>` is GET `/orders/<id>` where cxg used to keep the channel `GET.`.
  No longer read, because guardlink rejects them: an unspaced arrow (`#a->#b`), a hyphen or
  leading digit in a bare endpoint (`user-agent`, `3rdparty`), and a flow whose description is
  followed by more text. A mechanism followed by a trailing comment now carries it, as guardlink
  records it (`redis # noqa`), so the artifact name a chain is keyed on can change for such a line.

### Fixed

- **An unmodelled guardlink SARIF rule is no longer read as a mitigated exposure.** A
  `guardlink/*` result whose rule cxg does not model — a `guardlink/agent-reach` target from the
  pentest profile, or a rule a newer guardlink adds — used to fall through to a "be conservative,
  assume mitigated" branch and become a hypothesis asserted safe: a probe slot spent on a
  non-finding and a clean bill cxg never earned. On guardlink's own support-desk pentest export
  that was 14 fabricated mitigated hypotheses beside the one real exposure. Such a result is now
  skipped and counted, and `cxg pentest run` prints what it declined to read
  (`skipped N result(s) … none assumed mitigated`). `guardlink/mitigated-exposure` is handled
  explicitly as a covered exposure that names its covering `@mitigates`/`@accepts` control from
  the result's `suppressions`, instead of reaching the mitigated flag by accident. Results from
  non-guardlink tools, and guardlink's hyphen-prefixed extended schema, are unchanged.

- **Go templates that import third-party packages now compile.** cxg built a Go template with
  `go build <file>` and never resolved its imports, so a template importing anything outside the
  standard library failed with "no required module provides package …" — `cxg scan --templates
  grpc-reflection-abuse` among them — unless the operator first wrote a `go.mod` and ran `go get`
  by hand. A template that imports a non-stdlib package and is not inside a Go module is now built
  in a private module at `~/.cert-x-gen/cache/go-modules/<stem>-<sha256>/` (honouring
  `CERT_X_GEN_HOME`): cxg copies the template there, generates `go.mod`, runs `go mod tidy` and
  builds. The entry is keyed by the template's content, so an unchanged template reuses its binary
  offline, and it is renamed into place only after a successful build. The operator's Go
  environment (`GOPATH`, `GOMODCACHE`, `GOCACHE`, `GOFLAGS`, `GOPROXY`, `GOTOOLCHAIN`) is
  inherited; with downloads disabled or unreachable the run fails fast as `errored`, naming the
  imports and how to make them available.

  The build no longer spends the probe's `--timeout`: templates gain an optional
  `Template::prepare` phase, which the executor runs first under its own budget (300s, or
  `--timeout` if larger), and the Go engine compiles there. A cold first build of
  `grpc-reflection-abuse` takes ~30s on an empty Go cache and previously read as `timed-out` at the
  default 30s. Go build subprocesses are now killed when their budget expires instead of outliving
  it.

  Stdlib-only templates and templates inside a module build as before, except that the build now runs in the template's own directory, so an enclosing module is
  the one Go uses rather than whatever module cxg was launched from.

### Security

- **Dependency advisories addressed.** `cryptography` is bumped `49.0.0` → `50.0.0` in
  `pentest/requirements.txt` (GHSA-g6cj-pr64-35w5), and `rustls` `0.23.41` → `0.23.45`
  (GHSA-2mjx-qc3c-rqvc), which carries `aws-lc-rs`, `aws-lc-sys` and `rustls-webpki` forward with
  it. cxg does not terminate TLS as a server, so the rustls advisory does not describe a code path
  cxg exercises; the bump keeps the tree current regardless.

- **Known open advisories, carried deliberately.** Two transitive advisories are left for a
  later release because resolving them is not a version bump: `idna` (reachable through the DNS
  stack, which needs the `trust-dns` → `hickory` migration to move off the affected line) and
  `rmcp` (whose fix is the `2.x` major, an API break). Both are named here so a reader of this
  release knows they are unaddressed rather than unnoticed.

### Documentation and infrastructure

- Security-contact and crate-homepage metadata, pull-request CI spend, and the vendored guardlink
  `@flows` conformance corpus were updated since 1.4.0; none change runtime behaviour.

## [1.4.0] - 2026-09-17

### Upgrading from 1.3.0 — read this first

**`cxg pentest run --scope-file` now refuses a scope file it cannot read, and exits `4`. In
1.3.0 it scanned anyway, on the built-in defaults.**

A scope file is how you tell `cxg pentest` what a scan is allowed to touch. In 1.3.0, every way
of failing to read one left the run going: a path that did not exist returned the built-in
defaults **silently**, and unparseable YAML — or a machine without PyYAML installed — printed a
single warning line that scrolled past while the scan carried on. The one flag whose job is to
narrow a scan's blast radius quietly widened it back out again. An operator who believed a run
was bounded had an unbounded one, and nothing in the output said so.

From 1.4.0, cxg refuses. A missing path, an unopenable file, invalid YAML, a document that is
not a mapping of settings, an empty file, an empty flag value, or PyYAML not being installed each
stop the run at pre-flight — before it resolves the codebase, runs guardlink, or spends any AI
budget. The message names the path, the reason, and the next action.

**What you will see:** exit code `4`, not `2`. `4` means "mis-specified run, refused before any
probing"; `2` means "vulnerabilities found", and conflating the two would be its own defect.

**What to do if a pipeline that was green is now red at exit 4:**

- **Fix the path.** The refusal names it. In almost every case the scope file resolves somewhere
  in your CI environment that it does not resolve locally — a relative path against a different
  working directory, or a file that was never copied into the container. The green runs you were
  getting were scanning on the defaults, not on your scope.
- **Or install PyYAML**, which reading a scope file requires: `pip3 install -r
  pentest/requirements.txt`. `cxg pentest install` now checks for it and names it in the
  `pip3 install` line it prints; in 1.3.0 it checked only playwright and anthropic, so a host
  without PyYAML ignored every scope file it was given.
- **Or, if you meant to run on the defaults, drop the flag.** Passing no `--scope-file` is
  unchanged and is not an error. Absent is not unreadable: an operator who set no bound still
  gets the documented defaults.

Two related refusals, both also exit `4`: `--scope-file` with the legacy `--template-lang py`
(that path enforces no scope at all, so a file accepted there was read and discarded), and
`--scope-file ""`. An engagement script writing `cxg pentest run --scope-file "$SCOPE" …` with
`SCOPE` unset gets a CLI usage error (exit `2`) before the orchestrator is reached.

**The second thing that can move on you: what the annotation parser accepts.** cxg reads
guardlink annotations out of your source, and in 1.4.0 that acceptance set is derived from
guardlink's own grammar rather than hand-written — which both widened it and narrowed it. Of the
fourteen forms guardlink's documentation teaches, cxg read one; it now reads twelve. Eight verbs
it had no reader for at all (`@confirmed`, `@boundary`, `@handles`, …) are now read, and so are
`.gal` sidecars. In the other direction: a verb is now recognised only where it **opens** a
comment body, a hyphen is refused in a bare or dotted reference (`@exposes User-Store to #sqli`
no longer parses), and a comment terminator is admitted only where its opener is on the same
line. **A repository whose annotations relied on the looser
acceptance will see its parsed count move in both directions.** Nothing fails; the count changes.
The measured effect on a live corpus, with the commit named for every figure, is under "Fixed"
below.

Everything else in this release is new capability or a fix. In brief:

- **New:** `cxg build --instrument` produces an instrumented build of a compiled target, so the
  low-level classes reach real `confirmed`/`refuted` verdicts instead of an honest skip (nightly
  Rust required; Cargo/Rust is the only back end). `cxg scan --instrumented-manifest` takes that
  provenance instead of inspecting. `cxg scan --scope cli:///path/to/binary` scans a locally-built
  executable. An execution ledger records every (template, target) pair. New probe-input flags
  (`--arg`, `--stdin-file`, `--input`, `--target-env`) and template annotations (`# @oracles:`,
  `# @target_kinds:`, `# @allow_nonzero_exit:`).
- **New:** every finding in `report.json` carries the identity of the exposure it tested — the
  annotation's `{file, line}`, its `asset` and `threat`, and the template id — so
  `guardlink hypothesis confirm --from-scan report.json` settles the claim the probe was actually
  testing rather than falling through to CWE. The report also gains `scan_id` and `findings` (the
  confirmed set under a second name). All additions are additive; `confirmed_findings` is
  unchanged and still written.
- **Fixed:** `--require-instrumentation` skipped *every* template against a target carrying no
  instrumentation, including templates whose oracles need nothing from the build — so it made cxg
  refuse to test an interpreted CLI at all. The instrumentation marker scan also read any file, so
  a script that merely *mentioned* `__asan_init` was classified as an instrumented build; it now
  runs only on compiled objects.
- **Fixed:** a template that outran its execution timeout kept running unsupervised.
- **Fixed:** `cxg pentest` read almost none of the inline `@comment` intent notes an annotated
  codebase carries, so design decisions reached the ranking and probe-writing model as
  unexplained code. Measured across three annotated repositories before the fix: 8,098 notes on
  disk read as 140.

### Added

**A finding carries the identity of the exposure it tested, so
`guardlink hypothesis confirm --from-scan` can settle a hypothesis**

`report.json` gains three keys and every finding gains five. The report carries `scan_id` — the
session directory's name, so a ledger entry months later traces back to the `audit.jsonl` that
produced it — and `findings`, the confirmed set under a second name, the one guardlink's scan
ingest reads. Both names are carried because neither can be renamed from here:
siete reads `confirmed_findings`, guardlink reads `findings`. Refutations
(`mitigation_verifications`) and unresolved triage (`ambiguous`) are deliberately excluded, since
the ingest can only ever write `confirmed`.

Each finding carries `annotation: {file, line}`, `asset`, `threat`, `template_id` and a one-line
`title` derived from its description, so the ingest joins it to the exposure the probe was
actually testing rather than falling through to CWE — the loosest tier, and the only one that can
attach a finding to an exposure it never tested. The identity rides in the template's own
`@exposure_file` / `@exposure_line` / `@exposure_asset` / `@exposure_threat` headers, because a
`--template-dir` replay loads no SARIF and a header is the only carrier it has. The line is part
of the key because `(asset, threat, file)` is not unique in practice: temporal carries six groups
where one file holds two exposures with the same asset and threat, and guardlink's own `threatId`
cannot separate them either.

Only a hypothesis guardlink's SARIF produced is entitled to an identity — a positive `from_sarif`
test, not a list of the producers to exclude — so a probe cxg synthesised itself (Electron IPC,
`--discover-routes`, a CONFIG claim), an AI-written or hand-written template and the engine's own
crash observation carry none and are left unmatched rather than stapled to a neighbour. A mutated
retry inherits its parent's identity and `@id` deterministically instead of depending on the model
to reproduce the headers.

Entitlement is not enough on its own: the provenance must also be unambiguous. `_dedupe_by_probe_shape`
collapses every hypothesis sharing `(method, path, function_name)` onto one template, and where the
collapsed group does not agree on one `(file, line, asset, threat)` the four location keys are
WITHHELD — and `@threat_id` only where the group's members do not all carry one id, compared as
the values `parse_sarif` read off the SARIF rather than as a re-derivation of guardlink's key, so
a group sharing one id keeps the id that names whichever member a finding demonstrates — the prompt is told about the merged-away members, so a finding may demonstrate any of
them while carrying only the survivor's location, and the ingest joins on location first. Findings
there are left unmatched, which is what that path was before an identity was carried at all. The
withholding itself is recorded in `identity_withdrawn` under `cause: ambiguous_collapse`, so a
survivor's unlabelled findings are not mistaken for ones that never held an identity. The
members a disagreeing group's collapse dropped now appear in `not_selected_threats` with a reason
stating that a bigger `--max-templates` does not reach them; previously they appeared nowhere. An
agreeing group records nothing there — its dropped member is the survivor's own exposure, which
the survivor was tested for. That bucket now
has three writers — the ranker, the collapse and a replay's withheld template — so each record
carries the `kind` its writer set, and the `[2b]` banner and the `no_templates_executed` caveat
state a cause only for the members whose kind they name. On the legacy
browser path the same rule removes one pre-existing line: an AI-synthesised probe no longer
attaches the `threat_id` of the vuln-class representative it was invoked with, for exactly the
reason that path carries no annotation, asset or threat either. Every site that attaches an
identity is now tabulated with its proof in `pentest/docs/ARCHITECTURE.md`.

A stamped location can drift between runs. A reused template is re-stamped from the hypothesis it
is being reused for; a replayed one whose stamp no guardlink hypothesis in the run corroborates has
every identity key it holds withdrawn in memory — the four headers and `@threat_id`, which guardlink
derives from asset, threat and file with no line, so it names a file's surviving sibling just as
wrongly. The probe still runs and is still reported; only its claim about WHICH exposure it tests
is dropped, and every refusal is recorded in the new `identity_withdrawn`, whose records name
their own `cause`: `uncorroborated_stamp` for a template the run LOADED whose stamp it refused
(which is not the same as one per template that ran), and `ambiguous_collapse` for the collapse
above. A template that stamps no location and carries only a `@threat_id` is checked on that id,
against the ids the loaded hypotheses carry. A run that loaded no guardlink SARIF hypothesis
checked nothing and therefore withdraws nothing.

Three bounds are stated rather than approximated. An exposure that merely MOVED loses a true
identity, which is accepted: a missed join is silence and recoverable, a wrong join is a
confirmation a human has to catch later. And a stamped exposure deleted while a same-asset,
same-threat sibling comes to sit on exactly the stamped line cannot be detected from this side at
all — separating them needs the anchor hash `guardlink sarif` does not export, so it needs a
guardlink change (board card GAP-58). The third is cxg's own and is closable here: a run that loaded no model
withdraws nothing, which is correct, but its stamps then reach report.json unchecked and an empty
`identity_withdrawn` cannot be told apart from "checked, nothing refused" — the marker that would
distinguish them is deliberately not built here, and tracked as board card GAP-61. Separately, and not one of the
three, `guardlink sarif` omits an exposure carrying a declared `@mitigates`, so cxg is never
offered it at all (measured on temporal: 1 of 142).
`pentest/docs/ARCHITECTURE.md` § "The exposure identity a finding carries" is the authority.
**cxg's acceptance set is DERIVED from guardlink's grammar table, in both directions (GAP-54)**

cert-x-gen accepted a superset of guardlink's grammar along a different dimension for every
verb, so it could act on "threats" guardlink says were never validly declared. Six rounds of
hand-trimming did not converge. This derives the rule instead of trimming toward it, from the
`PATTERNS` table in `src/parser/parse-line.ts` (2.0.0) and the constants it is built from.

- **An END BOUND.** 28 of the 28 entries in that table are anchored `^…$` over the
  marker-stripped line — checked entry by entry over `dist`, since `dist` is what runs — so an
  annotation that leaves text unconsumed is a hard `validate` error there, **not a shorter
  annotation**, which is what cxg silently produced. One rule, replacing the per-verb trimming.
  It closes a fabrication as well as truncations: `@boundary #api| and #db -- "d"` used to
  report a trust boundary between `#api` and the keyword `and`, with the description dropped.
- **Operand classes spelled from guardlink's own constants**, not from the shapes anyone met:
  ASCII (`\w` is Unicode-aware in Python, so `#café` read here and is `Malformed` there), every
  dotted segment opening on a letter or underscore (`App.2fa` likewise), threats and controls
  routed through `TAG_REF` so a dotted cross-repo id such as `#shared-lib.injection` reads, and
  an external-ref tail of ANY count, ANY order and ANY key, as `EXT_REFS_OPT` has it.
- **A trailing lint pragma is read for `@comment` alone.** Measured one fixture per verb:
  `@comment` is the only verb the installed 2.0.0 leaves silent with ` # noqa` appended; the
  other twelve are hard `Malformed` errors. Extending where guardlink is silent is allowed;
  reading a form it refuses is not. Kept for `@comment` as a decision, not a gap — a lint pragma
  must not cost an author their intent note.

**Scope of the claim.** Measured across a 9,152-cell cross-product put to the installed binary,
in three slices: {15 endpoint forms} × {32 trailing characters} × {14 verb × asset positions},
the same forms and characters × {4 threat/control positions}, and {8 ext-ref tails} × {32
trailing characters} × {2 verbs that take one}. Cells cxg reads and guardlink refuses fell from
**2,324 to 32** — all 32 the `@flows` source endpoint, a documented backward-compatibility
tolerance. Cells guardlink reads and cxg refuses fell to **91**, below the base commit's own 97:
15 `@flows` endpoints and 76 bare-word or quoted forms cxg states it does not read, **0** outside
a stated bound.

**What it cost on a live corpus, with every build named.** Corpus siete `main` 733c0fb
(PR #121, 2026-09-12); cxg base **4b342e6**; cxg measured at **d18e2578**; guardlink 2.0.0. cxg
base reads **5,745** annotations in that tree and d18e2578 reads **5,648** — **97 no longer
read**, by kind `@exposes` 69, `@confirmed` 11, `@comment` 9, `@audit` 4, `@mitigates` 4.
guardlink models 558
annotations there and reads **0 of the 97**, so none of them is a form the shared grammar
accepts. Exactly **1** is a description opener written as a bare trailing `--` with the quote on
the next line; the end bound refuses that spelling on purpose, because `-- "` is two tokens and
the quote is what proves a description was opened on that line alone, while a bare trailing `--`
proves nothing and would make any trailing double dash an opener — the arbitrary-trailing-prose
class `_RE_DESC_TAIL_TRAILING` already refuses. (guardlink's own `LINE_MARKERS` does treat `--`
as a comment marker, but none of the 11 extensions cxg walks uses it that way, so that half of
the argument does not carry and is not relied on.)

**The figure at each head that changed the parser.** 0c7a9fb read 5,648 and 39962c5 reads 5,648,
a delta of **0**. No round after d18e2578 changes parser code. **The siete slice itself was NOT
re-measured after 39962c5**, because 733c0fb is not fetched into any local siete clone — that is
stated rather than papered over, and it is the one step of this figure a reader cannot repeat here.

**A comment TERMINATOR is admitted only where its OPENER is on the same line.** guardlink strips
one through anchored patterns that require the matching opener, so the free-floating form cxg
first shipped read `*)`, `-}`, `-->` and `*/` after an annotation in a `.py` file — each a hard
`Malformed` error on the binary — plus a block-comment body line ending `*/`. `-}` and `*)` are
dropped outright: no extension cxg walks uses `{-` or `(*`. The grid does not cross this
dimension; it was derived from `comment-strip.ts` and is now named beside the grid's tables.

**A CROSS-PRODUCT DOES NOT ELIMINATE THE BLIND SPOT; IT RELOCATES IT TO THE CHOICE OF WHICH
DIMENSIONS TO CROSS.** This is the law the card earns, and it is not rhetorical. The end bound
first landed measured on a grid that held two dimensions constant — the threat/control operand
and the ext-ref tail — and along exactly those two it turned 72 shapes guardlink models into
silent zeroes, because the bound is only ever as right as the clause in front of it. Both are
crossed now, both directions are gated
(`test_no_form_the_installed_guardlink_refuses_is_read_as_a_declaration` and
`…_accepts_is_refused_outside_a_stated_bound`), and what is still NOT crossed is written down
beside the tables. Known surviving superset, filed not fixed: `_SEV`'s `[A-Z]?\d+` half reads
`[P9]`, `[Z12]` and `[7]`, each a hard `Malformed @exposes` error on the binary; the grid does
not vary the severity bracket at all. Known stated divergence: `@flows` is exempt from the end
bound wholesale, which is wider than its justification — guardlink accepts a trailed flow only
when there is no description to bound its `via` clause. Known structural follow-up, filed on
GAP-32: the walk and the JOIN now disagree about what an annotation is — `_annotations_on_line`
requires the end bound and `_join_wrapped_description`'s nested-annotation stop still uses the
raw `_VERB_RULES` patterns, where the two rules were identical before this change.

**Any corpus figure in this entry names the commit it was measured on.** A count measured
against an unnamed or stale checkout is not a measurement; the 66 an earlier round nearly
shipped here counted annotations that no longer exist.

**cxg reads the annotation forms guardlink TEACHES, and some of what it accepts**

Three separate claims, because they are separately true. guardlink's `CLAUDE.md` Quick Syntax
block is a TEACHING SUBSET; `guardlink gal` is the authoritative grammar. This change does not
make cxg read guardlink's grammar, and nothing here should be read as saying it does.

- **(a) Teaching examples: 1 of 14 → 12 of 14.** guardlink's `CLAUDE.md` teaches fourteen
  Quick Syntax forms; the installed cxg parser read exactly one of them, the one-line
  `@comment`. A customer who followed guardlink's documentation wrote annotations cxg could
  not see, and nothing said so. `parse_inline` now reads twelve. The two it does not are
  `@actor`, which that block marks `(definitions file)` and which names no code, and
  `@flows`, whose widening was WITHDRAWN — see "What this change withdrew" below. Customer
  source is unchanged; the work is entirely inside cxg.
- **(b) Additional `gal` forms this change adds**, beyond the teaching subset: `@boundary`'s
  PRIMARY spellings `A and B (#id)` and `A | B` (cxg previously read only `between A and B`,
  which `gal` calls the alternate). The parenthesised id is `#`-prefixed and dot-free, derived
  one fixture per form from the installed binary — it accepts `(#data-boundary)` and calls
  `(data-boundary)`, `(zone.one)` and `(#zone.one)` hard `Malformed` errors — and a
  PARENTHETICAL the pattern cannot read refuses the whole annotation instead of silently
  dropping its description. That guard covers a parenthesis and nothing else — any other unread
  tail still half-reads, so `@boundary #api and #db extra -- "d"` is `Malformed` on the binary
  and cxg reads it as its two operands with the description gone. Refusing any unread tail was
  the general trimming problem GAP-54 carries and is **now closed by the END BOUND** described
  above, which supersedes this sentence: the parenthesis guard is no longer the only thing
  refusing an unread tail. Measured: of
  the 91 boundary ids across guardlink, siete and cert-x-gen, 0 are written without the `#` and
  0 carry a dot, so the narrowing costs nothing.
- **`@handles` reads only the classifications guardlink accepts.** The vocabulary is a CLOSED
  enumeration — `guardlink gal` spells the verb `@handles <classification> on <asset>` and lists
  `pii phi financial secrets internal public`, and guardlink's own generated
  `.guardlink/README.md` writes the same set — but cxg matched any word, so
  `@handles credentials on App.API -- "d"` was read as a live annotation while the installed
  binary calls it a hard `Malformed @handles` error. `handles` is in `_INTENT_LABELS`, so that
  description reached the generation prompt as the author's own statement of intent for a line
  guardlink says does not exist. The set is now closed and case-insensitive (the binary accepts
  `PII` and `FINANCIAL` too), verified one fixture per token against guardlink 2.0.0 rather than
  taken from the reference, and a test re-derives it from the installed binary and fails on
  drift — skipping cleanly where guardlink is not on PATH. Measured: all 148 classifications
  across guardlink, siete and cert-x-gen are members, so the narrowing costs nothing.
- **(c) `gal` forms this change DELIBERATELY LEAVES UNREAD.** `@mitigates`' control clause is
  optional in `gal` and `with` is accepted as a synonym for `using`, so
  `@mitigates db.users against Token Theft -- "Rotation implemented in v2"` — `gal`'s own
  second example — validates and parses on the installed binary and cxg still reads nothing
  for it. This is a decision, not a to-do: nothing consumes `@mitigates` (see the consumer
  table below), so widening it would add annotations no reader reads. Filed as **GAP-44**,
  blocked on **GAP-43**, which is where "should an inline declaration with no SARIF result
  behind it become a hypothesis?" gets settled.
- **The grammar was widened to what the INSTALLED guardlink accepts**, not to what an
  instruction file describes: `guardlink validate` over a fixture carrying all thirteen
  source-legal examples reports 0 errors. Assets may be a dotted path (`App.API`) or a bare
  capitalised identifier; severities accept guardlink's word spellings (all 88 severities in
  guardlink's own model are word form and NOT ONE is a `[P0]` code, so the only spelling cxg
  admitted was the one the corpus never writes). `@flows` IS UNCHANGED FROM origin/main — see
  "What this change withdrew".
- **Eight verbs cxg had no reader for at all** — `@confirmed`, `@boundary`, `@handles`,
  `@validates`, `@assumes`, `@transfers`, `@feature`, `@owns` — are read. They are not eight
  new parsers: `@assumes`, `@transfers`, `@boundary`, `@handles` and `@validates` reach the
  generation prompt as intent context, labelled with the verb their author wrote, and
  `@confirmed`, `@feature` and `@owns` are **recognised and consumed by nothing**, which is a
  stated contract rather than an omission. `@exposes`, `@mitigates` and `@audit` are in that
  same unconsumed group — six of the thirteen verbs in all, splitting three deliberate
  (`@confirmed`, `@feature`, `@owns`) and three actionable (`@exposes`, `@mitigates`,
  `@audit`, unconsumed because of GAP-43 rather than by decision). Hypotheses come from the SARIF,
  not from inline annotations, so an exposure declared inline with no matching SARIF result
  is invisible to cxg today; that is GAP-43 and is not decided here. Promoting `@confirmed` — a human asserting an
  exploit is real — into the context that decides whether a finding is a real vulnerability
  is an evidence-standard product call, not a parser change.
- **`.gal` sidecars are read.** `guardlink init` writes EXTERNAL annotation mode by default,
  putting annotations in `.guardlink/annotations/<path>.gal` and leaving source files bare.
  `.gal` is not a source extension, so on a repository set up the way guardlink's own
  instructions describe, cxg read zero annotations and lost every intent note in guardlink's
  DEFAULT mode. Annotations are attributed to the source file and line their `@source` header
  names, never to the sidecar — matching what the installed binary emits.


**What this change withdrew, and why**

`@flows` is byte-for-byte origin/main's behaviour on this head: the same pattern, the same
`attach_flows_to_hypotheses`, the same `derive_chain_edges`. Verified on twelve shapes —
plain, trailing period, trailing hyphen, a bare source, a fan-out, multi-hop, via-less, bare
endpoints, a leading-digit endpoint, a multi-word mechanism and an arrow inside one — every
one identical to main.

The `@flows` widening was attempted and withdrawn after six rounds. It is not that the
widening was wrong: via-less flows, bare and dotted endpoints and multi-word mechanisms all
worked. What did not converge was TRIMMING cxg back to what guardlink accepts. cert-x-gen
accepts a SUPERSET of guardlink's endpoint grammar and always has — `3rdparty`, `123`,
`a..b` and `.lead` are hard `Malformed` on the installed binary and origin/main reads all
four — and each round trimmed one dimension of that superset while holding another constant,
so every fix was right about the case in front of it and wrong about the dimension nobody
varied. Twice the result read a form guardlink rejects; twice it refused one guardlink
accepts.

The minimal withdrawal was measured rather than assumed: reverting only the endpoint
trimming leaves `# @flows #api -> #cache.` reading a destination `#cache.` that does not
exist, and that record reaches `derive_chain_edges` as a real chain edge. A consumer-side
check cannot cover it, because the junk is absorbed INTO the field rather than left over.
So the withdrawal is total.

Everything downstream of the widening went with it, so nothing in the tree is left describing
a flow this head cannot read. The consumer-side refusal of half-read declarations is INERT on
main's `@flows` — it requires a `via` clause and a `#`-prefixed destination, so no input can
produce the half-read record that refusal existed to act on (measured: 0 of 8 shapes) — and
the `partial` flag that fed it went with it, producer included. VIA-LESS flows went the same
way: `derive_chain_edges` skips a flow with no mechanism, so every derived edge carries one,
and the endpoint-derived artifact name (`edge_<digest>`), the branches that existed to
describe an edge with no mechanism, and the tests pinning them are all gone. Keeping any of it
would have shipped machinery no input can reach — the same defect this branch spent two days
filing against other code.

The generation prompt is therefore byte-identical to origin/main on the chaining path as well.
A label naming the declared `via` beside each artifact name was written here and REMOVED
before shipping: an edge is keyed by its SANITISED artifact name, so `via coupon.code` and
`via coupon-code` merge onto one edge and only the first channel string survives — and the
label reported that survivor to the other declaration's author as their own mechanism, under
a header vouching for everything below it as the codebase's own declaration and not a guess.
The merge is pre-existing, identical on origin/main, and stays open as **GAP-47**; what was
removed is the claim built on top of it. The operator console still prints
`(via <channel>)` — unchanged from origin/main, and beside `chain_edges_declared`, which lists
every declaration folded into the edge.

Filed as **GAP-54** with the six rounds of evidence, the `edge_6705daf7` trace showing an
invented id reaching a real chain edge, and the cross-product derivation
`{#-prefixed, bare, dotted} × trailing characters × verbs` that the next attempt should
START from rather than arrive at. The measurement that motivated the work stands: 37 of the
123 flows in guardlink's own repository can never become a chain edge.

### Fixed

- **cert-x-gen still reads annotations that enter no guardlink model by AT LEAST these routes, and
  this branch closed none of them — the list is NOT claimed to be exhaustive:** GAP-69 (`@shield`
  regions), GAP-72 (the double-star body run), GAP-73 (the unterminated HTML comment), GAP-74 (the
  `@comment` pragma tail), GAP-75 (the terminator whose opener sits inside the description), and
  the tail admissions on GAP-65 (any at-token after a complete annotation, and a second closed
  description). Nothing in this entry should be read as cert-x-gen having stopped reading what
  enters no guardlink model; by these routes it still does.

  **No total is published, and the absence is the correction.** Drafts of this entry said TWO and
  then FOUR; both were falsified by the next reading, the second by the round sent to fix the
  first. A count is a completeness claim about a set nobody has enumerated, so the failing step
  was writing one at all. "At least these, and not claimed to be all" survives a later discovery
  where a number does not.

  **The routes those totals omitted were the WORSE half.** The test is whether the annotation
  ENTERS GUARDLINK'S MODEL, not whether guardlink complains, and by it the enumerated cases are
  the mild ones: GAP-69 is an exclusion the binary makes deliberately and records, while GAP-72,
  GAP-73, GAP-74 and GAP-75 are mere SILENCE — 0 `guardlink validate` errors, the file reported
  unannotated by `guardlink parse`. Silence does not license reading: if "does not error" were the
  test, cxg could read arbitrary text, because the binary does not error on that either. The tail
  admissions are HARD REFUSALS, and measured at 83ad8a6 against the installed guardlink 2.0.0,
  one directory per shape with records counted from guardlink's own model, it reports 1 error and
  0 records for each of `// @audit #api -- "y" @later`, `// @audit #api -- "a" -- "b"`,
  `// @flows #api -> #db via redis -- "d" # noqa` and
  `# @comment -- "closed note" @audit #real-api -- "second"` while cert-x-gen reads one live
  annotation from every one. `pentest/docs/ARCHITECTURE.md` is the authority and carries the
  measurements; the routes below are summarised rather than re-derived.

  **`@shield` regions (board card GAP-69).** cxg honours no `@shield:begin`/`@shield:end` region,
  so it reads annotations the installed guardlink DELIBERATELY EXCLUDES from its model — **36**
  across guardlink f3b36ce, siete 7df5848 and cert-x-gen 4b342e6, every one in guardlink's own
  repository (`src/agents/prompts.ts` 30, `templates.ts` 4, `migrate-mode.test.ts` 2), counting
  annotations inside a MATCHED begin/end pair. A figure of 37 was published here and is
  withdrawn: it treated an UNCLOSED `@shield:begin` as running to end of file, and the only such
  begin in the tree is one NAMED inside a template string in `src/cli/index.ts`, which is the
  string-literal reading class this branch exists to remove. guardlink opens no region there
  either — `shields 0` on a fixture carrying that line — so cxg reading below it is correct
  rather than a suppression miss, and `cli/index.ts` contributes 0 rather than 1.
  Suppression was ruled out for this branch
  rather than overlooked — region state carried across lines is new machinery with its own
  failure modes (an unclosed begin, nested pairs, a region opened in one comment and closed in
  another), where every other change here REMOVED an admission. The estate's instruction files
  already tell authors not to annotate inside `@shield`, so the construct is known and only the
  implementation is absent.

  **The DOUBLE-STAR body run (board card GAP-72).** `_body_start_after` consumes a run of the
  marker's final character for every non-HTML marker, so a line whose trimmed start is `**` opens
  a comment body in cxg while guardlink reads nothing from it — the `**` block-comment
  continuation style is a real C-derived convention, so this is reachable in ordinary source.
  Measured exhaustively rather than sampled, and RE-DERIVED 2026-09-13 on this branch head
  against guardlink 2.0.0 once the decoration boundary was scoped back to the join — the figure
  below is what that run reports, not what an earlier commit in this entry claimed. Over all
  4,680 line-start prefixes of length 1-4 drawn from `/ # * ! < ^ | space`, one file per prefix
  carrying `@audit #api -- "d"` and the verdict read from guardlink's own model, cxg and
  guardlink 2.0.0 diverge on 46, every one cxg 1 / guardlink 0, and every one begins — after any
  leading spaces — with a DOUBLED `*`. Zero in the other direction. Identical over `.js` and
  `.py`, since both readers key on the marker and not the extension. It is carried as a BOUND
  rather than fixed
  here because narrowing it means special-casing the double star out of general marker-run
  handling — new discrimination rather than an admission removed, which is the opposite of every
  other change in this entry. Guarding the run with `marker != _BLOCK_BODY_MARKER` takes that
  differential to zero in both directions and costs 0 annotations across the three corpora, so
  the count is not what decided it; the shape of the fix is.

  **The UNTERMINATED HTML comment (board card GAP-73).** `<!--` opens a comment body in cxg and
  the binary additionally requires the comment to CLOSE. `<!-- @audit #api -- "d" -->` in a
  `.html` file is read by BOTH; the same line without its `-->` is read here and reported
  unannotated there, with `guardlink validate` clean. The closed control is what makes the
  missing terminator the discriminator rather than HTML comments generally — and rather than the
  mid-line form, which the line-start opener rule of this branch already refuses on both sides.
  Carried as a BOUND for the reason the others are: closing it adds a terminator requirement
  carried by one opener alone, which is new discrimination, and the `<!--` opener itself is
  load-bearing and stays.

  **The `@comment` PRAGMA TAIL (board card GAP-74).** `// @comment -- "x" # noqa` in a `.js` file
  is read here while guardlink reports the file unannotated with 0 errors and 1 "looks like prose"
  warning. It is admitted by `_PRAGMA_TAIL_ALTERNATIVE` — a comment marker plus whitespace or end
  of line, appended to the tail rule only for `_PRAGMA_TOLERANT_VERBS`, which is `{comment}` alone
  — and is **not** the admission GAP-65 describes, which is the `\s+@\w` at-token rule reaching
  every bounded verb. Proven orthogonal by disabling each alternative in turn over a two-line
  fixture carrying both shapes: removing the pragma alternative leaves only the at-token case,
  removing the at-token alternative leaves only the pragma case. The two also sit on opposite
  sides of the silence/refusal line — guardlink calls `// @audit #api -- "y" @later` a hard
  `Malformed` error where it merely stays silent on the pragma. Cite GAP-74 for this one and
  GAP-65 for the at-token one; neither covers the other. The admission is kept deliberately, so
  that a lint pragma does not cost an author their intent note, and being deliberate is not the
  same as entering guardlink's model — which is why it is counted here.

  **The decoration boundary is the JOIN's rule and is scoped to it.** `_decorations_after` is the
  one spelling of WHICH characters decorate a marker and how many; `_marker_tail_decorations` adds
  the rule that the run counts only where whitespace or end of text follows, and only the join
  calls it. That rule was briefly shared with the body-start step and narrowed it past the binary:
  a decoration flush against a verb made the body start land on the decoration, so `//!@audit`,
  `///<@audit`, `//!<@audit`, `/**<@audit`, `/*!@audit`, `#<@audit`, `##<@audit`, `//<@audit`,
  `//^@audit`, `//|@audit` and a block-comment ` *<@audit` body line each read 1 on guardlink
  2.0.0 and 0 here, while the spaced control `//! @audit` read on both. The two callers ask
  different questions — at the join a decoration against TEXT may be a character the author typed,
  at a body start nothing but the annotation follows it and consuming the run is how the verb is
  found — so the boundary lives with the question it answered. `_FLUSH_BODY_STARTS` pins all
  eleven spellings against the parser AND against the installed binary.

- **A verb must now OPEN a comment body to be read as an annotation (board card GAP-48).**
  cxg's patterns are search-based, so a verb sitting anywhere in ordinary prose parsed as a
  live annotation: `# We removed the @exposes #api to #idor -- "x"` read as a real exposure,
  while the installed guardlink 2.0.0 returns nothing for the same line. That is the
  FABRICATION direction — a threat-model claim guardlink cannot see, attributed to code that
  does not carry it — and it was the root cause of nearly every prose-fabrication finding filed
  on the grammar-widening branch, five of them from cxg's own comments. Rewording the offending
  comment closed one instance; the comments most likely to trip it are the ones EXPLAINING the
  parser, so that was a treadmill rather than a fix.

  A comment body begins ONLY at the start of a trimmed line, after an opener (`//`, `#`, `/*`,
  `<!--`) or after the block-comment body marker `*`. There is no mid-line opener and no
  all-occurrences scan, so a LINE yields at most one annotation. In a `.gal`
  sidecar it begins at the first non-space character — sidecar lines carry no comment marker,
  and that is the trap the card names: a naive anchor drops every sidecar annotation, and
  `.gal` reading is a shipped feature. Verified at 80 sidecar annotations before and after.

  Between the opener and the body a run of the marker's final character is consumed, then up to
  three DECORATION characters from `!`, `<`, `^` and `|`. That set is guardlink 2.0.0's, probed
  one ASCII punctuation character at a time after `//` and after `#`; the binary refuses `-`,
  `=`, `:`, `.`, `>` and `*`, and refuses a fourth decoration, and so does cxg. This was a
  REGRESSION the branch introduced and then fixed rather than a widening anybody wanted: `///<`,
  `/**<`, `//!<`, `//<`, `#<`, `//|` and `//^` are read by the binary and were read by cxg at
  4b342e6, and this branch read NONE of them until the set was spelled out — the Doxygen
  after-member markers, in four languages that are all in the walk's extension list. It converges
  both ways, since cxg still refuses `//-`, which 4b342e6 wrongly read. The corpora are silent on
  it — none of the three contains such a spelling — so the justification is binary agreement, and
  on this branch that is the third time the corpus count would have decided it wrongly. The
  `<!--` opener takes neither a run nor a decoration, measured the same way: `<!---`, `<!--<`,
  `<!--^`, `<!--!` and `<!--|` all parse to zero, with `guardlink validate` naming the character
  and saying the line is not parsed, and cxg read `<!---` until this rule spelled the exception.

  A THIRD body start — wherever a previous description had CLOSED, so that one comment could
  carry several annotations — was written and then REMOVED, and it is worth recording why
  rather than only that. It defeated the rule it was bounding: any quoted word followed by a
  verb satisfied it, so `# prose "quoted" @audit #a -- "x"` read as a live audit in cxg and as
  nothing at all in the installed guardlink, while the control `# @audit #a -- "x"` parses in
  both. And it read what the authority REFUSES rather than extending where the authority is
  silent — `guardlink validate` calls `# @comment -- "first" @audit #real-api -- "second"` a
  hard `Malformed @comment annotation` with `annotations_parsed 0`, and the same for a chained
  `@exposes`. **Removing it DOES cost records, and the cost is stated in the same words a gain
  would have earned:** putting the rule back adds exactly 22 annotations in siete 7df5848 and
  none in guardlink f3b36ce or cert-x-gen 4b342e6, so the 22 the adding commit recorded
  reproduce exactly — an earlier claim that they do not was measured against siete bc64e78 and
  is withdrawn. What settles it is not the size of that number but whose reader can see it: the
  installed guardlink parses the exact shape those 22 are written in — a wrapped note whose
  closing line carries a second verb after its quote — to `annotations_parsed 0`, and the
  one-line form to a hard `Malformed` error — and not only on that fixture: `guardlink parse` over
  siete reads 44 annotations in the whole repository, none on any of the 22 lines.

  **What that removes is a MECHANISM, not a count**, and
  `pentest/docs/ARCHITECTURE.md` § "What the removal changes is a MECHANISM, not a count" is the
  authority; this entry does not restate it. In short: chaining is gone in BOTH forms — off a
  closed description quote, and behind a second comment OPENER written later in the line, which
  the line-start rule removed with it. `x = 1 # @comment -- "n" // @audit #a -- "s"` reads
  NOTHING, its comment being trailing; the same text as a whole-line comment reads ONE, the note
  alone. The installed guardlink reads ZERO from both. An earlier draft of this entry claimed
  cert-x-gen reads at most one annotation per COMMENT: that sentence was false and is withdrawn,
  not qualified — the bound the parser implements is **one annotation per LINE**. **Board card
  GAP-56 is closed as obsolete** (see the same section). **Board card GAP-52 stays OPEN**: the
  display-markup residue it named measures zero on the corpus below, which is a fact about that
  corpus at those commits rather than a property of the code, and the card is its owner's to
  reframe. Extending the refusal to the whole line is separate, is new logic on the wrapped-note
  path, and is deliberately not done.

  What was actually run against the installed guardlink 2.0.0, rather than a blanket claim: the
  marker table (`//`, `  //`, `//@`, `///`, `//!`, `#`, `##`, `/*`, `/**`, `<!--`, a
  block-comment `*` body line), the decoration table (`///<`, `/**<`, `//!<`, `//<`, `#<`, `//|`,
  `//^`), every ASCII punctuation character after `//` and after `#` one at a time, the `.html`
  fixture, the two `.gal` shapes, and the refusals — a verb behind prose, a `TODO:`, a `-` bullet,
  a `(`, a quoted word, both chained forms, `//-`, a fourth decoration character, and the `<!--`
  decoration and run — each through `guardlink parse` and `guardlink validate` one fixture at a
  time. Everything
  else this entry describes is cxg's own reach, which the binary does not read at all.

  `<!--` is in that list because the binary is the authority in BOTH directions. `.html` is a
  deliberate member of the shared walk filter, guardlink reads
  `<!-- @exposes #x to #t -- "d" -->` in a `.html` file, and a server-rendered template is
  exactly where a customer annotates a form for #csrf or #xss — so omitting it would have
  narrowed cxg PAST the tool it is aligning to and dropped a real note in silence, which is
  forbidden as firmly as accepting more — within the domain the two share, which is the
  qualifier `pentest/docs/ARCHITECTURE.md` carries: where guardlink reads a language
  `_TEXT_EXTS` does not, being narrower is meaningless rather than wrong. Board card GAP-57, the
  six further comment styles cxg declines, is a stated bound but is NOT an instance of that
  qualifier — the binary reads those inside the walked extensions too, and ARCHITECTURE.md
  carries the corrected reason and its measurement. **Its cost on
  corpus (A) is now ZERO annotations re-admitted**, re-derived 2026-09-13 with the parser at
  a0bd9ba. It was 3 when the opener was added — all of them TypeScript test-fixture string
  literals in guardlink's own suite (`tests/review.test.ts:180` and `:193`,
  `tests/dashboard-determinism.test.ts:144`) — and every one of the 3 carries its `<!--`
  mid-line, so the later narrowing to a line-start opener refuses them. A wrapped HTML note is
  still not joined: the continuation line of an HTML comment carries no marker, the same stated
  bound as a wrapped trailing comment (GAP-34).

  **Measured 2026-09-13 over guardlink f3b36ce, siete 7df5848 and cert-x-gen 4b342e6, with
  both parsers run over the SAME trees.** Every corpus figure in this entry was taken there, because
  two defensible checkout sets of these repositories exist on the build machine and they give
  different answers; all three commits are BEHIND their respective mains — guardlink f3b36ce
  dates from 2026-09-04 and guardlink main has since merged PR 36 — so this is a fixed
  measurement corpus, not a claim about any repository's current state. An earlier round
  published a set measured on a second, mixed pair of checkouts (`~/Documents/GITHUB` guardlink
  7f331ea with siete bc64e78, whose siete is not an ancestor of siete main); those figures are
  withdrawn wherever they appeared.

  The walk read 10,311 annotations with the parser at 4b342e6 and 9,123 with the parser at
  a0bd9ba: **1,188 fewer, 11.5%.** Nothing is added and nothing returns with CHANGED FIELDS. The 5
  field-change records an earlier set of these figures disclosed are gone, because the single
  dashboard line that produced them no longer parses at all; that line is kept on record because
  the two numbers describing it are easy to confuse — `docs/examples/threat-dashboard.html` line
  NUMBER 7,566, character COUNT 341,627, in a file of 8,418 lines and 1,268,772 bytes.

  One file dominates: that generated dashboard falls from **713 phantom reads to 0**, so
  excluding it the walk reads 9,598 before and 9,123 after — 475, **4.9%**, with nothing added.
  Both decompositions close: 713 + 475 = 1,188, and per repository guardlink 1,578 → 603, siete
  5,221 → 5,128, cert-x-gen 3,512 → 3,392, whose nets are 975 + 93 + 120 = 1,188. Sidecars are
  unchanged at 80 → 80. Every one of the 475 was classified: 444 sit on lines that are not
  comments at all — test-fixture string literals, template text, generated display markup — 9
  are prose on a comment line that names a verb while explaining it, and 22 are the chained
  second annotations described above, all 22 in siete.
  **So 453 of the 475 are fabrications and 22 are notes a human did write.** Whether the binary
  can see any of them was measured rather than inferred: `guardlink parse` over the three corpora
  reads 510 + 44 + 1,544 annotations, and intersecting their `location.file`/`location.line` with
  the 1,188 records cxg stops reading gives the empty set — on not one of those lines does
  guardlink read anything at all.

  **The 1,188 is the cost ESTIMATE, never the reason.** The reason is authority-matching:
  guardlink reads nothing from a trailing comment on a code line, measured over six shapes in
  six languages, so a customer who writes `const DEBUG = 1; // @exposes …` stops having that
  note read by cxg AND guardlink already read nothing from it, which makes cxg match the
  authority rather than lose to it. These three repositories are not a sample of customer code,
  so the count bounds what WE lose and says nothing about what a customer writes.

  Two scope notes. Narrowing to an opener at the start of a trimmed line cost 223 annotations
  (guardlink 78, of which 24 are the dashboard's own phantom reads; siete 62; cert-x-gen 83),
  and that is a cost PAID in a0bd9ba rather than one a later round would pay: the walk read
  9,346 at 6c958a6 and reads 9,123 at a0bd9ba, so those 223 are the narrowing's slice of the
  1,188 above. All 223 classify into the fabrication class — 199 inside a string literal, 24
  generated markup — by a quote-parity test whose residue and a random sample were re-read by
  hand, which found none written beside code. Board card GAP-34 carries the open/wrapped half.
  A `.gal` sidecar line
  carrying TWO annotations now yields the first and not both — and here, unlike in a source
  comment, no second marker can reopen the chain, since a sidecar line has exactly one body start
  and honours no marker at all — and against the binary that is CONVERGENCE rather
  than loss: guardlink refuses such a line outright as malformed and reads ZERO from it, while
  the one-per-line form it actually emits parses as two. cxg stopped reading something guardlink
  never read. And closing this did NOT
  subsume the continuation-line case as GAP-48 predicted — a verb on a continuation line does
  open that line's comment body — so **GAP-32 stands as filed**. What it did close besides
  prose generally is the opener whose join FAILS, whose quoted verb sits mid-line.

- **A verb written inside a note's own description is no longer read as an annotation.** A
  human explaining which mitigation they deliberately did NOT write had that mitigation
  recorded as real. The example is from guardlink's own `tests/fixtures/expense-api`:
  `@comment -- "Written first as @mitigates #api against #malformed-input using
  #auth-required, which nothing rejected even though the control and the threat have nothing
  to do with each other"`. This is one defect in three places — on a continuation line, on a
  line that opens a description running off its end, and on a line where the note opens and
  closes — and this closes the last of those outright and the opening line WHERE THE
  DESCRIPTION JOINS. The opener whose description never closes is covered too, by the opening
  rule rather than by this narrowing: the quoted verb sits mid-line, so an unterminated note
  whose prose names a `@validates`, a `@handles` or a `@boundary` emits NOTHING now, where each
  used to emit the nested verb. Widening the verb set from five to thirteen is what
  made it necessary rather than tidy. It was the only annotation the bound removed across all
  three annotated repositories. The quoted-description span that backed it up — `_RE_DESC_SPAN`,
  `_quoted_spans` and its `@feature` arm — was DELETED in 41607a5 as unreachable, so nothing
  "must begin outside a closed description span" any more; the opening rule refuses these shapes
  first, and `pentest/docs/ARCHITECTURE.md` carries that measurement.
- **The CONTINUATION-line case is NOT closed and is carried as an open bound** (board card
  GAP-32). The join refuses to run past such a line, but `parse_inline` visits it again on its
  own turn, and a verb there genuinely does open that line's comment body, so it is emitted. The
  smallest
  closure was prototyped and measured: it removes 9 fabrications in cert-x-gen but loses 191
  descriptions in siete and overturns a standing PR-74 decision, so it is filed rather than
  attempted. `pentest/docs/ARCHITECTURE.md` carries the measurement.
- **A hyphen is refused in a bare or dotted reference.** `@exposes User-Store to #sqli`,
  `@exposes App-Name.API to #sqli`, `@assumes App.API-v2`, `@transfers #ddos from App-X to
  Ext.CF` and `@boundary internal-network and #db` are every one a hard `Malformed` error on
  the installed guardlink 2.0.0, and cxg read all five as live annotations — `@assumes` and
  `@boundary` carrying their descriptions into the generation prompt as the author's stated
  intent, so a note guardlink calls malformed arrived labelled as one a human wrote. Where the
  asset comes last and the description is optional (`@audit`, `@assumes`, `@handles`) the
  refusal covers the WHOLE annotation rather than degrading into a match that reports an asset
  the author never wrote with the description silently gone. A hyphen after `#` stays legal
  (`#prepared-stmts` is guardlink's own spelling), as does `@owns`' owner token
  (`security-team`, likewise). The flow endpoint keeps its hyphen as a stated
  backward-compatibility tolerance, because cxg read `user-agent` and `3rdparty` before this
  widening. Measured at 0 of 2,133 reference values across guardlink, siete and cert-x-gen —
  the narrowing costs no annotation anywhere.
- **A `.gal` `@source` header is recognised only at the start of a line.** Matched anywhere, a
  note whose own description quoted the header text was consumed as a header — losing its own
  annotation and silently re-attributing every note below it to the quoted path, so a "this is
  by design" note could reach a hypothesis in a different file. Leading whitespace still opens
  a block, because the installed guardlink parses an indented header.
- **Scanned files are decoded as `utf-8-sig`, named rather than left to the machine's locale.**
  `read_text` with no encoding decodes with the SCANNING MACHINE'S locale, so two people reading
  the same repository could get different annotation sets and therefore different threat models,
  out of an environment variable. That is the subject of the change (0e23be9); the BOM is only
  where it became visible. `str.lstrip()` does not remove U+FEFF and Python's `\s` does not match
  it, so a BOM-prefixed first line opened no comment body, and a BOM-prefixed `.gal` `@source`
  header did not match at all — leaving `target` on the sidecar, so EVERY annotation in that
  file was attributed to the `.gal` instead of the source the header names. Those records are
  read and then reach nothing, because `_AnnotationIndex` keys on the path and
  `_annotations_near` on the line, which makes it a silent MIS-ATTRIBUTION rather than a drop.
  The `-sig` half consumes the BOM as part of the decode, so no explicit strip and no per-line
  BOM clause exists anywhere — the one added in a72799b was deleted again in 0e23be9 rather than
  kept beside an encoding that already strips. Justified on binary agreement: guardlink 2.0.0
  reads a BOM-prefixed line-one annotation and anchors a BOM-prefixed header to the file it names.

  **What the corpus measurement does and does NOT cover, stated together.** Measured with the
  parser at 0e23be9 against the locale path over guardlink f3b36ce, siete 7df5848 and cert-x-gen
  4b342e6: 603 / 5,128 / 3,392 both ways, 0 added, 0 removed, 0 field-changed. That zero is real
  and it is narrow. This machine's locale is UTF-8, so the two decode paths agree by construction
  except on a BOM-prefixed file, and of the 848 files the walk opens across the three corpora —
  841 source files plus the 7 `.gal` sidecars, all 7 in guardlink — ZERO carry a BOM. So the
  figure bounds how many records OUR repositories gain or lose from BOM
  handling — none, because they have none — and bounds NOTHING about cp1252, about Windows, or
  about a non-ASCII description on a machine whose locale is not UTF-8. The evidence that the
  change does anything at all is the byte-level test rows, which write `EF BB BF` and UTF-8 smart
  quotes to disk and assert what the parser reads back; the cp1252 case is reasoned from the
  encoding and is executed nowhere.

**What went wrong repeatedly here, and why it was predictable**

Review of this change turned up **six** defects where a written claim exceeded what the code
does — the consumer table, the closed-severity set, the "one defect closed in three places"
claim, the endpoint grammar, the chain-block note on where artifact names come from, and the
headline itself — plus **two false guards**: tests whose assertions passed identically whether
or not the thing they guarded had regressed. These are not unrelated tidy-ups, and the
structural reason is worth stating because it predicts the defect rather than regretting it:
**a change to what a parser ACCEPTS falsifies documentation at a higher rate than most
changes, because the documentation's whole subject is what it accepts** — every widening
invalidates some sentence describing the old bound, including sentences in files the diff does
not touch. Both false guards were found by asking of each test the same question: would it
still fail if the thing it guards were deleted? A guard that cannot fail is worse than no
guard, because it reports coverage it does not have.

One more, and it is the cheaper lesson of the two: **a finding that keeps returning in new
shapes is a cause that has not been named.** The multi-hop `@flows` declaration produced FIVE
findings across five rounds — a hypothesis both providing and requiring one artifact; a
declared hop ordering never applied; two providers silently overwriting one artifact key; an
artifact name that depended on which hypothesis the run iterated first; and finally a
legitimate SINGLE-hop declaration losing its chain edge because a chain was annotated nearer
the same hypothesis. Each fix produced the next, and the fifth was a regression against main on
a path this change was supposed to leave alone. The cause under all five is that a flow
record's IDENTITY and its skip-or-name decision were keyed on different tuples: the dedup keys
on `(src, dst, channel)` while the added `hops` field decided the outcome, so the record that
survived the dedup decided the answer. Multi-hop reading is therefore withdrawn entirely rather
than patched a fifth time, and filed as GAP-49 so whoever picks it up starts from that cause
instead of rediscovering four symptoms. When the same declaration produces a third finding,
stop fixing it and go looking for what makes it produce findings.

**The instrumentation component — building a target that can earn its verdict**
- **`cxg build --instrument`** — a new verb that produces an *instrumented* build of a
  compiled target, so the CLI Security Baseline's low-level classes reach real
  `confirmed`/`refuted` verdicts instead of an honest skip. It detects the build system,
  asks **rustc** what the target can do rather than guessing, builds into a private target
  directory, **re-reads the binary it just produced**, and prints one JSON manifest.
  Cargo/Rust is the only back end; every other recognised build system skips with
  `build-system-not-implemented`.
  `cxg scan` is untouched: it still inspects and refuses, and never builds anything.
  Building runs the project's own build system as the invoking user and costs minutes and
  gigabytes, which is why it is a verb rather than a scan flag.
- **There is no path from "I could not instrument this" to "here is a binary."** Every
  precondition failure is a `skipped` with a machine-readable reason —
  `unknown-build-system`, `build-system-not-implemented(...)`,
  `nightly-toolchain-unavailable(...)`, `sanitizer-unsupported-on-target`,
  `sanitizer-not-verifiable(...)`, `binary-target-ambiguous(pass --bin NAME)`,
  `rust-src-missing(...)`, `instrumented-build-failed(exit=N)` with the last 20 log lines,
  and **`build-produced-no-instrumentation(wanted=… detected=…)`** for a build that reported
  success and produced an artefact carrying none of what it was asked for.
- **`rust-overflow-checks` instrumentation label and the `overflow` oracle.** Rust has no
  UBSan — `-Zsanitizer=undefined` does not exist on any target — so the integer class
  (CWE-190) is carried by `-C overflow-checks=on`, which cxg passes on every instrumented
  build. The detector reads it from the symbol table
  (`core::panicking::panic_const::panic_const_*_overflow`), and `overflow` is a
  *build-dependent* oracle, so a template's overflow branch cannot claim a verdict on a
  build where the check was compiled out.
- **`cxg scan --instrumented-manifest <path>`** — provenance beats inspection. Where cxg
  built the binary itself it already read the artefact back, and that record is used in
  preference to re-sniffing the file, for the binary the manifest names and no other. A
  manifest recording a *skipped* build is an error rather than a silent no-op. Omit the flag
  and a scan behaves exactly as it did before.
- Toolchain cost, stated plainly: **nightly Rust is required** for `-Zsanitizer`
  (`rustup toolchain install nightly`). There is no stable equivalent. Where it is missing,
  `cxg build` skips with an actionable reason and the proof tests explain themselves and
  pass rather than failing a build over it.

**The probe contract — driving a local binary and recording an honest verdict**
- `--scope cli:///path/to/binary` — a scan target can be a locally-built executable rather
  than a network host. `CERT_X_GEN_TARGET_HOST` carries the binary path and the new
  `CERT_X_GEN_TARGET_KIND` says which kind it is. `CERT_X_GEN_TARGET_PORT` is meaningless
  when `KIND=cli` and should be ignored there. A `cli:` scope entry is taken verbatim, so a
  path containing a comma is not split.
- **Execution ledger.** Every (template, target) pair now produces a row in
  `ScanResults.executions` carrying `confirmed` / `refuted` / `errored` / `skipped` /
  `timed-out`, the finding count, the exit code and a reason — so a refutation is
  first-class and observable in the result JSON instead of being indistinguishable from a
  template that did nothing. A new **Execution Status** block reports it in the terminal.
  cxg infers the status from what it observed; a template may override it with
  `{"metadata": {"status": ..., "detail": ...}}`, and `declared_by_template` records which
  happened.
- `# @allow_nonzero_exit: true` — a probe template that provokes a crash in its target
  naturally exits non-zero. cxg now keeps its stdout instead of discarding the finding, the
  sanitizer report and the exit code along with it.
- `--arg` (repeatable, hyphen-leading values allowed), `--stdin-file`, `--input` and
  `--target-env` — cxg supplies the probe's argv, stdin, seed corpus and target environment,
  delivered as `CERT_X_GEN_ARGV`, `CERT_X_GEN_STDIN_FILE`, `CERT_X_GEN_INPUT_DIR` and
  `CERT_X_GEN_TARGET_ENV`. Each is absent unless its flag was passed.
- `--require-instrumentation` — inspect a `cli://` build for sanitizer, coverage and
  debug-info markers before running anything against it, and record `skipped` with a reason
  (`no-instrumentation-detected`, `target-not-found`, `oracle-unavailable(...)`) rather than
  running a probe and reporting a refutation the build could not have earned. The detected
  set is exported to templates as `CERT_X_GEN_TARGET_INSTRUMENTATION`.
- `# @oracles:` and `# @target_kinds:` template annotations. A declared target-kind mismatch
  is recorded as `skipped` rather than run. An absent `@target_kinds` accepts every kind, so
  no existing template changes behaviour.
- `# @oracles: exception` — the one oracle cxg implements itself. A Python traceback or a Node
  unhandled rejection exits 1 with no crash signal, so `signal` never fires and `exit` fires on
  every correct non-zero exit too. A template that declares `exception` hands the target's
  output back in `{"metadata": {"target_output": ..., "target_exit_code": ...}}` and cxg
  matches the per-language shape of an escaped exception (CPython, Node, JVM, Go, Rust),
  recording `confirmed` with `oracle=exception(<kind>)` and a finding carrying the evidence.
  Both new metadata fields are optional, and a template that declares no `exception` oracle is
  unaffected.

### Changed
- **This repository's own inline annotations now use GuardLink's bare verbs.** Every
  annotation here was written to the grammar of Giggs, a discontinued predecessor, which
  prefixes each verb `@g.` — a form the `guardlink` binary reads as nothing at all, so the
  whole corpus was absent from its threat model (`annotations_parsed: 0`). 3,202 `@g.comment`
  verbs across 115 files became `@comment`; no description text, asset, severity or layout
  changed. `guardlink parse` now reads 1,511 of them (0 before). cxg's own `parse_inline` is
  unaffected — it accepts both forms and reads the same 3,256 annotations before and after.
  Two verbs are deliberately left in the old form because they do not map onto GuardLink's
  grammar: `@g.sink` (7), which has no `@sink` counterpart, and `@g.source` (9), whose bare
  `@source` is an unrelated `file:line` anchor directive that fails `guardlink validate`.

### Fixed
- **`--scope-file` failed open.** It is how an operator tells `cxg pentest` what a scan is
  allowed to touch, and every way of failing to read it left the run going on the built-in
  defaults: a path that did not exist returned them **silently**, and an unparseable file —
  or a machine without PyYAML — printed one warning line that scrolled past while the scan
  proceeded. The operator believed the blast radius was bounded and it was not.
  `ScopeConfig.load` now **refuses**: a missing path, an unopenable file, invalid YAML, a
  document that is not a mapping of settings, an empty file, an empty flag value, or PyYAML
  being absent all raise `ScopeFileError`, and `run_pentest` stops with **exit 4** (a
  mis-specified run, not 2, which means "vulnerabilities found") before it resolves the
  codebase or runs guardlink. The empty-value refusal covers direct invocation of the
  orchestrator; `cxg pentest run --scope-file "$SCOPE"` with `SCOPE` unset never reaches it,
  because clap rejects an empty value as a usage error (exit 2) before forwarding argv.
  The message names the path, the reason, and the next action. Passing **no** `--scope-file`
  is unchanged and is not an error — absent is not unreadable, and an operator who set no
  bound still gets the documented defaults.
- Reading a scope file requires **PyYAML**, which no install path checked for: `cxg pentest
  install` verified only playwright and anthropic. It now verifies PyYAML too and names it
  in the `pip3 install` line it prints, it is pinned in `pentest/requirements.txt`, and it
  is named in the refusal — so a machine without it is told what to install instead of
  scanning unbounded. Measured on a host where no interpreter on PATH could import `yaml`:
  before this change every `--scope-file`, valid or not, was ignored.
- `--scope-file` is refused with exit 4 on `--template-lang py`, and the refusal now runs in
  pre-flight, before `--interactive-auth` capture and `--creds-file` re-auth. The legacy
  Python probe path enforces no scope at all, so a file accepted there was read and
  discarded; and an operator who mistyped the path used to complete every interactive login
  first and be refused afterwards.
- A template that outran its execution timeout kept running unsupervised: the timeout stopped
  awaiting the child but never killed it. `execute_command` now sets `kill_on_drop`.
- `--require-instrumentation` skipped **every** template against a target carrying no
  instrumentation, including templates whose oracles need nothing from the build. An
  interpreted CLI can never detect instrumentation, so the flag made cxg refuse to test one at
  all. A template declaring only build-independent oracles (`exit`, `signal`, `timeout`,
  `exception`) now runs and reaches a real verdict; one declaring a sanitizer oracle, or
  declaring none, is still skipped with `no-instrumentation-detected`.
- The instrumentation marker scan read any file, so a shebang script or JS bundle that merely
  *mentioned* `__asan_init` — in a comment or its own documentation — was classified as an
  instrumented build and the preflight passed. The scan now runs only on compiled objects
  (ELF, Mach-O, PE, static archives); everything else reports `none`.
- `cxg pentest` read almost none of the inline `@comment` intent notes an annotated codebase
  carries, so the design decisions those notes exist to explain reached the ranking and
  probe-writing model as unexplained code. Two independent causes, both fixed: the `@g.` verb
  prefix (`@g.comment`) that agent instruction files then taught was not accepted at all, and a
  description wrapped onto a second comment line was read as no annotation rather than as one
  joined note. Measured across three annotated repositories before the fix, 8,098 notes on disk
  read as 140. The bounds that remain — the `\"` escaping rule, the continuation-line cap, and
  the trailing-comment opener that is deliberately not joined — are documented under "Inline
  annotations" in `pentest/docs/ARCHITECTURE.md`.

## [1.3.0] - 2026-08-13

### Added

**Desktop application pentesting**
- `cxg pentest run --target-type electron` — launch, isolate, and probe Electron desktop
  applications. cxg starts N isolated app instances (via `--app-cmd` or `--app-binary`),
  drives their renderers over CDP, and additionally probes IPC channels, renderer security
  configuration, and local data at rest. Add `--host-scan-path` to also scan an existing
  installation directory. Tauri is explicitly **unsupported** — it exposes no CDP endpoint on
  macOS or Linux.

**Out-of-band (OAST) callback confirmation**
- `--oast-interactsh [<server>]` — cxg registers an interactsh session it **owns** and polls it,
  so a callback becomes a genuine `confirmed=true` finding with the interaction recorded as
  evidence. This is different from `--oast <host>`, which only **injects** a callback URL that
  cxg **cannot read back** (e.g. Burp Collaborator or a canary you host): under `--oast`, blind
  probes (SSRF, blind SQLi/XXE/cmd-injection) fall back to status-code and timing heuristics and
  findings stay **unconfirmed** — reading the callback is the operator's job, in their own
  tooling. The two flags **conflict at the CLI level deliberately**: two canaries would leave
  "was this confirmed?" with no single answer per finding.

**Crash recovery for desktop targets**
- `--no-restart` — do not relaunch a desktop target that dies mid-scan (the run ends with a
  truncation caveat and exit code 3).
- `--stall-timeout <secs>` — idle-time bound that catches a frozen app (electron only).
- `--template-timeout <secs>` — absolute per-template dispatch ceiling (a backstop).

**Non-interactive CI authentication**
- `cxg pentest auth import` — write an auth profile from a session captured once and exported as
  a Playwright `storage_state`, with no browser. The state can come from a file, from stdin
  (`--storage-state -`), or from the base64 environment variable `CXG_AUTH_STATE_<NAME>`.
- `cxg pentest auth verify` — liveness-check a saved session (exit 0 alive / non-zero dead)
  before a run spends any AI budget.
- `cxg pentest run --ci` (also enabled by `CXG_CI=1`) — a dead or expired auth session becomes a
  hard failure with **exit code 5** at pre-flight, so a pipeline never silently probes
  unauthenticated.
- `--auth-dir <dir>` — read/write auth profiles from a directory other than `~/.cert-x-gen/auth`,
  so CI can restore a bundle of imported profiles and point the run at it.

**AI generation**
- `bridge` AI provider — posts each prompt to `$BUGB_BRIDGE_URL` (with
  `Authorization: Bearer $BUGB_BRIDGE_TOKEN` when set) and reads the completion back; an
  editor/CI integration point rather than a local CLI. It is preferred first by
  `--ai-provider auto` whenever `$BUGB_BRIDGE_URL` is set.

**Reporting**
- `threat_id` on findings in `report.json`, linking each finding back to the originating
  guardlink hypothesis (`null` for AI- or mutation-synthesised probes).
- `review_only_threats` in `report.json` (electron): routeless guardlink threats that have no IPC
  channel to test, surfaced for manual review rather than silently dropped.
- Engine-stamped actor provenance — every request now records which captured identity issued it,
  which feeds cross-identity (IDOR / privilege-escalation) triage in the report and audit log.

**Templates**
- `@requires_capability` template header — a probe declares a substrate capability it needs; the
  engine skips any template whose capability the running substrate does not provide, instead of
  recording an undefined-namespace error as a refutation.

**Environment**
- `CXG_NO_NAG` — opt out of the occasional one-line post-scan GitHub-star request (which prints
  only on an interactive terminal and at most once a week).

### Changed
- `--help` restructured into functional groups, with a two-tier split: `-h` shows one terse line
  per flag, `--help` shows the full explanation. `cxg scan -h` went from **375 lines to 95**.
- The ASCII banner is now suppressed whenever stdout is **not** a terminal. `cxg --version` is a
  single, parseable line, and piped output is clean — previously the banner corrupted
  `cxg search --format json | jq`. Explicit overrides remain: `CXG_NO_BANNER`, `--quiet`/`-q`.
- Configuration sections are now optional. A partial config file loads, with omitted sections and
  omitted keys taking their compiled-in defaults.
- A configuration file that still contains a `sandbox` section **still loads**. cxg now prints
  a warning on load, and `cxg config validate` reports the file as loadable-with-obsolete-sections
  rather than valid, stating that the settings never took effect and that template execution is
  not confined. Silently ignoring the keys would leave operators believing they are hardened.
- `cxg sandbox` — the command that manages per-language dependency environments — is unaffected
  and unchanged in behaviour. Its help text and docs no longer describe it as providing
  "isolation" or "security": it separates packages, not privileges.
- A started Docker environment with `auto_start` no longer implies the running command is
  contained by it. cxg now says explicitly that the command executes on the host; use
  `cxg sandbox enter` to work inside the container.
- `docs/SANDBOX_GUIDE.md` renamed to `docs/DEPENDENCY_ENVIRONMENTS.md`, matching what it
  documents.

### Fixed
- `cert-x-gen.example.yaml` now loads through the config parser. It previously failed to load on a
  required field that had no default; a regression test now loads it on every build.
- Fewer false "confirmed" pentest findings: the empty-evidence guard no longer mistakes a finding
  carrying only bookkeeping keys for one that the AI confirmed with real evidence.
- Documentation was aligned with actual behaviour across `README.md` and the `--help` tree — false
  and stale claims were removed or corrected (see Notes below).

### Removed

**The `sandbox` configuration section, which never took effect.**

- Removed the `sandbox` section from the configuration schema: `sandbox.enabled`,
  `sandbox.memory_limit_mb`, `sandbox.cpu_limit_percent`, `sandbox.network_access` and
  `sandbox.filesystem_access`, along with the `NetworkAccess` and `FilesystemAccess` enums.

  **These settings never did anything.** No code path has ever read them to confine, throttle,
  or restrict template execution. Their only consumer was `ResourceManager`, which was never
  constructed outside its own unit test. A configuration setting `sandbox.enabled: true` with
  `filesystem_access: readonly` and `network_access: none` produced a run identical to one with
  no sandbox configuration at all: the template read the process uid and username, listed the
  user's home directory, confirmed `.ssh` was readable, spawned a child process, and made an
  outbound DNS query. **Any configuration relying on these keys was not protected by them**, and
  `cxg config validate` reported such a file as simply valid.

  Templates execute as ordinary child processes with the invoking user's privileges and full
  network and filesystem access. Review templates before running them. For isolation, run cxg
  itself inside a container or VM, as a non-privileged user.

- Removed `ResourceManager` from `src/scheduler.rs`, and the now-unreachable `Error`
  variants `ResourceLimitExceeded` and `SandboxViolation` (with the `Error::resource_limit`
  constructor) — no cxg error path can report a limit or a violation, because no limit or
  confinement is enforced anywhere.

**Dead configuration keys.**

- **36 dead configuration keys** and the unused metrics module. Every one of these keys was parsed
  but had **no effect**. Existing config files that still set them **continue to load** — the keys
  are simply ignored.
  - (a) Removed, no plan to reinstate: `global.{verbosity,color,log_level,log_file,debug}`,
    `templates.{use_system_templates,use_user_templates,use_local_templates,auto_update,cache_dir}`,
    `network.{http2,dns_servers,follow_redirects}`,
    `execution.{threads,passive_mode,safe_mode,cache_enabled}`, `output.stream`,
    `metrics.{enabled,export_port,export_format}`, `plugins.{enabled,directories,plugins}`,
    `ai.fallback_providers`, `ai.cost_tracking.*`, `ai.cache.*`.
    (`network.follow_redirects` was removed as a config key only; the `--follow-redirects` flag is
    unaffected.)
  - (b) Removed, but plausible candidates to reinstate wired up later — these describe things a
    config file could reasonably control, and were removed because they lied, not because the
    capability is unwanted: `output.min_severity`, `output.formats`, `output.output_dir`,
    `output.output_file`, `templates.enabled_languages`.

### Notes — accepted-and-ignored surface

Stated plainly so it produces no more false leads:

- **Template execution is NOT sandboxed.** Despite earlier "sandboxed by default" claims in this
  changelog and the README, no execution path isolates or resource-limits templates: they run as
  ordinary child processes with the invoking user's privileges and full network and filesystem
  access. Run cxg inside a container or VM if you need isolation. (`cxg sandbox` manages
  per-language *dependency* environments — it does not confine template execution.) The
  `sandbox` config section that appeared to configure confinement is removed in this release,
  and a config still carrying it now warns rather than loading silently — see **Removed**.
- Nine `cxg scan` flags are accepted and silently ignored: `--protocol`, `--protocols`,
  `--threads`, `--stream`, `--resume`, `--distributed`, `--coordinator`, `--worker-id`,
  `--profile`. They are now grouped under a "Not Implemented" heading in `--help`.
- `cxg server` is not implemented — it exits with an error; its `--tls*`, `--port`, `--bind`, and
  `--auth-token` flags are accepted but do nothing.
- Runtime templates are distributed separately, in the
  [cert-x-gen-templates](https://github.com/Bugb-Technologies/cert-x-gen-templates) repository, and
  installed to `~/.cert-x-gen/templates/`. No template count is stated here.

## [1.2.0] - 2026-08-01

### Added

**AI-driven whitebox pentest pipeline (`cxg pentest`)**
- New subsystem that reads guardlink's `whitebox/findings.sarif`, LLM-ranks threats against an
  operator goal, and has a local AI CLI (claude / codex / gemini, or the Anthropic / OpenAI HTTP
  APIs) write JavaScript probe templates that read the target's source to craft code-aware
  payloads. Those templates run in N parallel **authenticated** Chromium contexts, emitting
  confirmed / refuted / ambiguous findings to `report.json` plus a JSONL audit log of every HTTP
  request.
- Interactive auth capture for SSO/MFA flows (`cxg pentest auth`), chained-auth probes for
  cross-user IDOR (`--auth-numbers 2+`), scope enforcement (URL/method allowlist, per-endpoint
  budget, 5xx hard-kill), validator-guarded code generation, and retry-with-mutation on ambiguous
  triage.
- Operator-supplied identity metadata — `--tier`, `--persona`, `--cohort`, and free-form `--tag`
  — fed to the AI ranker so it selects the right identity per probe.
- The Python orchestrator is embedded in the binary (via `include_dir!`) and installed on demand,
  for a self-contained distribution.
- `cxg update` — self-update the `cxg` binary to the latest released build.

### Fixed
- SPA dashboards are no longer false-flagged as dead sessions during pentest pre-flight and
  session-health checks.
- Template config-directory resolution is now cross-platform (fixes Windows).
- `AIManager` provider tests are isolated from any on-disk AI config.

### Security
- Cleared dependency advisories: openssl 0.10.73 → 0.10.81 (8 advisories),
  bytes 1.10.1 → 1.12.1 (integer overflow), git2 0.18 → 0.20.4 (GHSA-j39j-6gw9-jw6h),
  prometheus 0.13 → 0.14 (protobuf advisory). TLS/HTTP stacks were consolidated onto reqwest.

## [1.1.1] - 2026-03-25

### Added

**MCP Server (Model Context Protocol)**
- 12-tool MCP server for AI agent integration via `cxg mcp` (there is no `serve` subcommand — the
  server is the bare `cxg mcp` invocation)
  - `cxg_search`, `cxg_template_list`, `cxg_template_info`, `cxg_scan`
  - `cxg_template_validate`, `cxg_template_create`, `cxg_template_write`
  - `cxg_template_get_notes`, `cxg_ai_generate`, `cxg_template_test`
  - `cxg_template_stats`, `cxg_template_update`
- `cxg mcp install` — auto-configure 6 AI coding agents (Claude Desktop, Claude Code, Cursor,
  Windsurf, VS Code, Zed), matching `src/mcp/installer.rs`

**AI Template Generation**
- `cxg ai generate` — natural-language to template generation (dual-mode: scaffold or full)
- Multi-provider support: Ollama (local-first default), OpenAI, Anthropic, DeepSeek
- `--api-key` flag for session-only cloud provider authentication

**Parameterised Template Metadata**
- 5 new metadata fields on the template struct: `context_vars`, `vuln_class`, `hypothesis_tags`,
  `batch_group`, `auto_probe` (an earlier revision of this entry listed `confidence`,
  `execution_mode`, and `pipeline_stage`, which do not exist)
- `@field:` annotation parsing across all 12 supported languages
- `context` and `batch_group` parameters added to the `cxg_scan` MCP tool

**Template CLI Extensions**
- `cxg template search` — search templates by query, language, severity, or tags
- `cxg template pwd` — display template directory paths with existence status
- `cxg template skeleton` — view scaffold template for any supported language
- `cxg template add` — copy a local template file into the user template directory

### Fixed

- Auto-migrate official template repository URL on org rename (`BugB-Tech` → `Bugb-Technologies`)
- Detect remote URL drift during `cxg template update` and re-clone when necessary
- `cargo fmt` formatting in skeleton template error path

### Changed

- Template library and MCP server template metadata refreshed. (An earlier revision of this entry
  cited specific template counts — 58 and 147 — that did not correspond to any shipped template
  population; templates are maintained in the separate cert-x-gen-templates repository, so no count
  is stated here.)

## [1.0.0] - 2025-01-13

### Added

**Core Engine**
- Polyglot template execution supporting 12 programming languages
  - Interpreted: Python, JavaScript, Ruby, Perl, PHP, Shell
  - Compiled: Rust, C, C++, Go, Java
  - Declarative: YAML (Nuclei-compatible)
- Sandboxed execution with configurable resource limits
- Compilation caching for compiled language templates
- Parallel template execution with rate limiting

**CLI (`cxg`)**
- Unified `--scope` option for target specification (single host, file, CIDR, URL)
- Smart `--templates` selection with glob patterns, tags, and severity filtering
- Template management commands: `list`, `update`, `validate`, `info`, `search`
- Multiple output formats: JSON, HTML, CSV, Markdown, SARIF
- Configuration via CLI flags, config file, or environment variables

**Template System**
- Git-based template repository management with auto-update
- Official templates repository with 58 templates across 6 languages
- Template validation and metadata extraction
- Skeleton templates for all supported languages

**Output & Reporting**
- HTML reports with dark theme (Antigravity style)
- SARIF output for CI/CD integration
- JSON Lines (JSONL) streaming output
- Structured finding format with evidence capture

**Integration**
- Cookie passthrough for authenticated scanning
- Proxy support
- Rate limiting (global, per-host, per-protocol)

### Security
- Sandboxed template execution
- Template signature verification (planned)
- Safe defaults for all operations

> Note: the "sandboxed execution" claims in this 1.0.0 entry never reflected the shipped binary —
> template execution has never been isolated or resource-limited. See the 1.3.0 Notes.

---

[Unreleased]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.9.1...HEAD
[1.9.1]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/Bugb-Technologies/cert-x-gen/compare/v1.0.0...v1.1.1
[1.0.0]: https://github.com/Bugb-Technologies/cert-x-gen/releases/tag/v1.0.0
