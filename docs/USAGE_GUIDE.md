# Usage guide

The general usage guide lives at **<https://docs.bugb.io/cxg/get-started/first-scan/>**.

Installing, running a first scan, choosing a scope, selecting templates, and every output format.

The documentation site covers released commands. The repository guidance below
describes CLI testing in this source tree.

| Page | |
| --- | --- |
| Install cxg | <https://docs.bugb.io/cxg/get-started/installation/> |
| Run your first scan | <https://docs.bugb.io/cxg/get-started/first-scan/> |
| Scan a target | <https://docs.bugb.io/cxg/guides/scanning-a-target/> |
| CLI reference | <https://docs.bugb.io/cxg/reference/cli/> |

Architecture and contributor documentation stays in this repository. See
[`ARCHITECTURE.md`](ARCHITECTURE.md) if you are changing cxg
itself rather than using it.

## Testing a local CLI binary

Use `cli://<binary>` as the scope, with an absolute executable path, to select a
local process target instead of a network host. cxg never downloads templates,
so clone the library and select the CLI Security Baseline pack:

```bash
git clone https://github.com/Bugb-Technologies/cert-x-gen-templates
bravos-cxg scan --scope cli:///absolute/path/to/my-tool \
  --template-dir ./cert-x-gen-templates/templates/cli-baseline \
  --require-instrumentation
```

The pack is published under
[`templates/cli-baseline/`](https://github.com/Bugb-Technologies/cert-x-gen-templates/tree/main/templates/cli-baseline)
in the detection-template repository. This repository's `templates/` holds only
skeletons; `tests/fixtures/cli-baseline/pack/` is the vendored copy used by tests.
The baseline checks CLI classes such as argument/command injection, path and archive
traversal, credential handling, terminal escapes, memory safety and crashes/hangs.
A template can skip when it cannot find a suitable operation or establish a working
control; a skipped check provides no refutation.

### Structured probe input

For a probe template that consumes the input contract:

```bash
bravos-cxg scan --scope cli:///absolute/path/to/my-tool \
  --templates /path/to/probe.sh \
  --arg --format --arg json \
  --stdin-file ./case.bin --input ./corpus \
  --target-env ASAN_OPTIONS=abort_on_error=1 \
  --require-instrumentation
```

| Flag | What the template receives |
| --- | --- |
| `--arg <ARG>` (repeatable) | `CERT_X_GEN_ARGV`: JSON string array, preserving argument boundaries and hyphen-leading values |
| `--stdin-file <PATH>` | `CERT_X_GEN_STDIN_FILE`: canonical path to a readable file whose bytes the template can feed to stdin |
| `--input <DIR>` | `CERT_X_GEN_INPUT_DIR`: canonical seed corpus directory; cxg does not mutate or minimise it |
| `--target-env <KEY=VALUE>` (repeatable) | `CERT_X_GEN_TARGET_ENV`: JSON object for the target process; repeated keys take the last value |

These variables are absent when their flags are omitted. The template must consume
them; cxg does not automatically adapt every template to a tool's command syntax.
`CERT_X_GEN_TARGET_KIND` is `cli`, `CERT_X_GEN_TARGET_HOST` is the binary path,
and `CERT_X_GEN_TARGET_PORT` has no meaning for this kind.

### Oracles and instrumentation

Templates declare their decision mechanisms with `@oracles` and report probe
verdicts (`confirmed`, `refuted`, `skipped`, `errored` or `timed-out`) in JSON
metadata. An oracle can observe a signal, timeout, exit, exception, output property
or sanitizer diagnostic. A nonzero exit alone does not establish an unhandled
exception: the `exception` oracle recognises runtime exception output returned by
the template, including Python tracebacks and Rust panics.

With `--require-instrumentation`, cxg inspects compiled binaries for instrumentation
markers and checks each template's oracle requirements. It records unsupported
executions as skipped (`no-instrumentation-detected`, `oracle-unavailable(...)`,
or `target-not-found`) instead of earning a refutation from an incapable build.
Templates declaring only build-independent oracles, such as `exit`, `signal`,
`timeout`, `exception` or `property`, can still run with instrumentation `none`.
Interpreted scripts always detect `none`; strings naming sanitizers in source do
not count as binary instrumentation. Target-kind declarations are enforced even
without the instrumentation flag.

A scan does not compile the target. Build it separately with its instrumented
profile or use `bravos-cxg build --instrument --help` to choose the build-assist options
for your project. `--instrumented-manifest <PATH>` on the scan accepts build
provenance for the binary it names. See the
[full probe contract](ENGINE_ARCHITECTURE.md#the-probe-contract) for oracle
requirements, build assist and template result metadata.

