//! `bravos-cxg capabilities`: what this engine can do, as one machine-readable answer.
//!
//! A caller (Bravos, an agent through the MCP server, CI) used to discover a
//! feature by grepping `bravos-cxg scan --help`. That breaks whenever help text is
//! reworded, and it cannot say whether a language's runtime is installed. This
//! report is the contract instead: the template contract version, each
//! language with its runtime and whether it is present here, the verdicts a
//! scan can return and which of them mean "could not test", the target kinds,
//! oracles, template headers and environment variables a template may rely
//! on, what the native JS kit runtime offers (its capabilities, its `cxg.*` namespaces and
//! the target kinds a kit may run against), and the scan flags this build accepts.
//!
//! It contacts no target and writes nothing. The only processes it starts are
//! the installed language runtimes, asked for their version.

use crate::engine::runtime::{find_program, language_extensions, language_requirements, LANGUAGES};
use crate::types::{ExecutionStatus, TemplateLanguage};
use serde_json::{json, Value};
use std::time::Duration;

/// Version of the template contract this build implements. Bump it when a
/// template written for the previous version would behave differently.
pub const CONTRACT_VERSION: u32 = 1;

/// Statuses that mean the template did not reach a verdict about the target.
pub const COULD_NOT_TEST: [ExecutionStatus; 3] = [
    ExecutionStatus::Skipped,
    ExecutionStatus::Errored,
    ExecutionStatus::TimedOut,
];

/// Target kinds a scan scope can resolve to (`CERT_X_GEN_TARGET_KIND`).
pub const TARGET_KINDS: &[&str] = &[
    "http", "https", "tcp", "udp", "dns", "ssh", "ftp", "smtp", "smb", "rdp", "cli",
];

/// The `@oracles` vocabulary. `exception` is decided by cxg itself.
pub const ORACLES: &[&str] = &[
    "asan",
    "ubsan",
    "msan",
    "tsan",
    "signal",
    "exit",
    "exception",
    "assert",
    "timeout",
    "diff",
    "property",
    "detector",
];

/// Header fields a template may declare (`# @field: value`).
pub const TEMPLATE_HEADERS: &[&str] = &[
    "id",
    "name",
    "author",
    "severity",
    "description",
    "tags",
    "cwe",
    "cvss",
    "references",
    "confidence",
    "version",
    "context_vars",
    "vuln_class",
    "hypothesis_tags",
    "batch_group",
    "auto_probe",
    "allow_nonzero_exit",
    "oracles",
    "target_kinds",
    "runtime",
    "requires_identities",
    "refusal_statuses",
];

// @comment -- "Finding-evidence fields a JavaScript kit may state that the engine checks itself; Bravos reads this to know a paired-control kit will be adjudicated rather than ignored."
/// Evidence fields a kit's finding may carry that the engine verifies
/// (`kit_runtime::kit_assertions`).
pub const KIT_EVIDENCE: &[&str] = &["assertions", "assertions.refusal_says"];

/// Environment variables cxg sets for a template process.
pub const TEMPLATE_ENV: &[&str] = &[
    "CERT_X_GEN_MODE",
    "CERT_X_GEN_TARGET_HOST",
    "CERT_X_GEN_TARGET_PORT",
    "CERT_X_GEN_TARGET_KIND",
    "CERT_X_GEN_ARGV",
    "CERT_X_GEN_STDIN_FILE",
    "CERT_X_GEN_INPUT_DIR",
    "CERT_X_GEN_TARGET_INSTRUMENTATION",
    "CERT_X_GEN_TARGET_ENV",
    "CERT_X_GEN_ADD_PORTS",
    "CERT_X_GEN_OVERRIDE_PORTS",
    "CERT_X_GEN_CONTEXT",
    "CERT_X_GEN_IDENTITIES",
    "CERT_X_GEN_PROXY",
];

/// One line of [`KIND_PROOFS`]: kind, capabilities, namespaces, how the target is named, what it proves.
pub type KindProof = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    &'static str,
    &'static str,
);

/// What each kind of target a kit can reach proves, in plain words: the capability a kit
/// declares, the `cxg.*` namespaces it uses, how its target is named, and what a finding
/// there rests on. An agent reads this to decide whether a threat is testable before it
/// gives up on one; a web app is one kind of many.
pub const KIND_PROOFS: &[KindProof] = &[
    (
        "web app",
        &["http", "http_raw"],
        &["raw", "rawAs", "sqli", "oracle", "race"],
        "http://host:port/",
        "access between identities (idor, privilege_escalation) from data both arms show; SQL injection from cxg's own timing, extraction or boolean oracle; a race from one single-packet batch",
    ),
    (
        "callback",
        &["http"],
        &["oast"],
        "any target; cxg starts its canary for one on this machine",
        "anything proven by the target calling out (SSRF, blind injection, webhooks, a DNS lookup): only a callback cxg's own canary received counts",
    ),
    (
        "WebSocket",
        &["websocket"],
        &["ws"],
        "ws:// or wss:// on the target",
        "what a socket answers or does for each identity",
    ),
    (
        "Server-Sent Events",
        &["sse"],
        &["sse"],
        "a stream path on the target",
        "events a stream sends to an identity that should not get them",
    ),
    (
        "gRPC",
        &["grpc"],
        &["grpc"],
        "grpc://host:port",
        "what a bare gRPC method answers each identity",
    ),
    (
        "raw socket",
        &["raw_socket"],
        &["socket"],
        "tcp:// or udp:// host:port",
        "exact bytes no HTTP client would send (smuggling, desync, framing) and what the service answers",
    ),
    (
        "DNS",
        &["dns"],
        &["dns"],
        "dns://host:port",
        "an answer or a zone transfer a server gives an identity it should refuse",
    ),
    (
        "SSH",
        &["ssh"],
        &["ssh"],
        "ssh://host:port",
        "what a command on the server returns for each identity",
    ),
    (
        "program",
        &["cli", "file"],
        &["cli", "file", "oast"],
        "cli:///path/to/binary",
        "crashes and memory safety, denial of service, a secret written to a file others can read, a client that accepts any TLS certificate (its request reached cxg's TLS canary, oast.url(label, 'https'))",
    ),
    (
        "smart contract",
        &["chain"],
        &["chain", "oracle"],
        "the node's RPC address, each identity a --wallet-key",
        "a state change an identity should not be able to make, read back from chain state (oracle.bizLogic), never from a mined transaction alone",
    ),
    (
        "desktop or Android app",
        &["app"],
        &["app", "marker"],
        "cli:///path/to/app or android://emulator-5554/<package>, each identity a --user-data-dir",
        "what the app shows or does for each identity, and a marker it was handed found in its private storage (cleartext_storage)",
    ),
    (
        "LLM feature or agent",
        &["marker"],
        &["marker"],
        "the app's own target",
        "planted text the model followed (prompt_injection, excessive_agency): a one-time marker came back whole with no request having sent it whole",
    ),
    (
        "predictable secret",
        &["sealed"],
        &["sealed"],
        "the app's own target",
        "a secret the kit names before cxg reads it out of a response (predictable_secret)",
    ),
];

/// [`KIND_PROOFS`] as JSON, one object per kind.
pub fn kind_proofs() -> Value {
    Value::Array(
        KIND_PROOFS
            .iter()
            .map(|(kind, capabilities, namespaces, target, proves)| {
                json!({
                    "kind": kind,
                    "capabilities": capabilities,
                    "namespaces": namespaces,
                    "target": target,
                    "proves": proves,
                })
            })
            .collect(),
    )
}

/// What the native JS kit runtime offers: the `@requires_capability` values it can honour,
/// the `cxg.*` namespaces it implements, the target kinds a kit can run against, and the
/// classes proven from what cxg watched a program target do rather than from HTTP, and the
/// classes proven by naming a value cxg sealed out of a response.
pub fn kit_runtime() -> Value {
    use crate::kit_runtime::{kit, triage};
    json!({
        "capabilities": kit::NATIVE_CAPABILITIES,
        "namespaces": kit::NATIVE_NAMESPACES,
        "target_kinds": ["http", "https", "cli", "android"],
        "what_each_kind_proves": kind_proofs(),
        "program_target_classes": triage::PROGRAM_CLASSES,
        "secret_placeholder": crate::kit_runtime::oast::SECRET_PLACEHOLDER,
        "sealed_placeholder": crate::kit_runtime::SEALED_PLACEHOLDER,
        "sealed_classes": ["predictable_secret"],
        // A one-time marker cxg mints; it proves a model followed planted text when it
        // comes back whole without any request having sent it whole, and cleartext storage
        // when cxg's own read of an Android app's private data finds the one the kit handed it.
        "marker_classes": ["prompt_injection", "excessive_agency", "cleartext_storage"],
        // A template in any other language gets the same operations over HTTP: it POSTs
        // `{"op": ...}` with `Authorization: Bearer <token>` to the address cxg gives it.
        "endpoint": {
            "env": kit::ENDPOINT_ENV,
            "token_env": kit::ENDPOINT_TOKEN_ENV,
            "own_ops": crate::kit_runtime::endpoint::ENDPOINT_OPS,
            "ops": crate::kit_runtime::endpoint::FORWARDED_OPS,
        },
    })
}

/// Kinds of credential `bravos-cxg auth` can hold for an identity.
pub const AUTH_PROVIDERS: &[&str] = &["headers", "bearer", "cookies", "storage_state"];

/// Ask an installed program for its version: the first non-empty line it
/// prints. Bounded at five seconds, and `None` on anything unexpected.
// @comment -- "spawns only a language runtime already resolved on PATH, with a fixed version argument and a 5 s bound; never a template-declared name"
async fn program_version(program: &str) -> Option<String> {
    let base = std::path::Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program);
    let args: &[&str] = match base {
        "go" => &["version"],
        "java" | "javac" => &["-version"],
        _ => &["--version"],
    };
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .ok()?
        .ok()?;
    // java/javac print their version on stderr.
    let text = if output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stderr).to_string()
    } else {
        String::from_utf8_lossy(&output.stdout).to_string()
    };
    // A JVM prints "Picked up JAVA_TOOL_OPTIONS: ..." before its version.
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("Picked up "))
        .map(|l| l.chars().take(200).collect())
}

async fn language_entry(language: &TemplateLanguage) -> Value {
    let mut requires = Vec::new();
    let mut available = true;
    for group in language_requirements(language) {
        let found = group
            .iter()
            .find_map(|p| find_program(p).map(|path| (*p, path)));
        match found {
            Some((program, path)) => requires.push(json!({
                "any_of": group,
                "found": program,
                "path": path.display().to_string(),
                "version": program_version(&path.display().to_string()).await,
            })),
            None => {
                available = false;
                requires.push(json!({
                    "any_of": group,
                    "found": Value::Null,
                    "path": Value::Null,
                    "version": Value::Null,
                }));
            }
        }
    }
    json!({
        "language": language.to_string(),
        "extensions": language_extensions(language),
        "available": available,
        "requires": requires,
    })
}

/// Build the report. `commands` and `scan_flags` come from the CLI definition,
/// which lives in the binary rather than this library.
pub async fn collect(commands: Vec<String>, scan_flags: Vec<String>) -> Value {
    let mut languages = Vec::new();
    for language in LANGUAGES.iter() {
        languages.push(language_entry(language).await);
    }
    json!({
        "engine": "cxg",
        "binary": crate::BINARY,
        "edition": crate::EDITION,
        "version": env!("CARGO_PKG_VERSION"),
        "contract_version": CONTRACT_VERSION,
        "languages": languages,
        "statuses": ExecutionStatus::ALL.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        "could_not_test": COULD_NOT_TEST.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        "target_kinds": TARGET_KINDS,
        "oracles": ORACLES,
        "template_headers": TEMPLATE_HEADERS,
        "kit_evidence": KIT_EVIDENCE,
        "template_env": TEMPLATE_ENV,
        "auth_providers": AUTH_PROVIDERS,
        "kit_runtime": kit_runtime(),
        "commands": commands,
        "scan_flags": scan_flags,
    })
}

/// A short human-readable rendering of the same report.
pub fn render_text(report: &Value) -> String {
    let mut out = format!(
        "{} {}, {} (template contract v{})\n\nLanguages:\n",
        report["binary"].as_str().unwrap_or("cxg"),
        report["version"].as_str().unwrap_or("?"),
        report["edition"].as_str().unwrap_or("?"),
        report["contract_version"]
    );
    for lang in report["languages"].as_array().into_iter().flatten() {
        let name = lang["language"].as_str().unwrap_or("?");
        let mark = if lang["available"].as_bool() == Some(true) {
            "ready"
        } else {
            "missing runtime"
        };
        let detail: Vec<String> = lang["requires"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| match r["version"].as_str().or(r["found"].as_str()) {
                Some(v) => v.to_string(),
                None => format!(
                    "needs {}",
                    r["any_of"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|p| p.as_str())
                        .collect::<Vec<_>>()
                        .join(" or ")
                ),
            })
            .collect();
        let detail = if detail.is_empty() {
            "built in".to_string()
        } else {
            detail.join("; ")
        };
        out.push_str(&format!("  {name:<11} {mark:<16} {detail}\n"));
    }
    out.push_str("\nWhat each kind of target proves (a web app is one of many):\n");
    for (kind, _, _, target, proves) in KIND_PROOFS {
        out.push_str(&format!("  {kind} ({target}): {proves}\n"));
    }
    out.push_str(&format!(
        "\nVerdicts: {} (could not test: {})\nUse --json for the full machine-readable report.\n",
        join(&report["statuses"]),
        join(&report["could_not_test"])
    ));
    out
}

fn join(v: &Value) -> String {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_report_names_every_language_and_the_could_not_test_verdicts() {
        let report = collect(vec!["scan".into()], vec!["--scope".into()]).await;
        assert_eq!(report["contract_version"], CONTRACT_VERSION);
        assert_eq!(report["languages"].as_array().unwrap().len(), 12);
        assert_eq!(
            report["could_not_test"],
            json!(["skipped", "errored", "timed-out"])
        );
        let yaml = &report["languages"][0];
        assert_eq!(yaml["language"], "yaml");
        assert_eq!(yaml["available"], true);
        assert!(render_text(&report).contains("template contract v1"));
        let kits = &report["kit_runtime"];
        for cap in [
            "websocket",
            "cli",
            "file",
            "sealed",
            "marker",
            "raw_socket",
            "grpc",
            "sse",
            "dns",
            "app",
            "ssh",
            "chain",
        ] {
            assert!(
                kits["capabilities"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(cap)),
                "{kits:#}"
            );
        }
        assert_eq!(kits["endpoint"]["env"], "CERT_X_GEN_KIT_ENDPOINT");
        assert!(kits["endpoint"]["own_ops"]
            .as_array()
            .unwrap()
            .contains(&json!("report")));
        assert!(kits["target_kinds"]
            .as_array()
            .unwrap()
            .contains(&json!("cli")));
    }

    #[tokio::test]
    async fn every_capability_and_namespace_says_what_it_proves() {
        use crate::kit_runtime::kit::{NATIVE_CAPABILITIES, NATIVE_NAMESPACES};
        for cap in NATIVE_CAPABILITIES {
            assert!(
                KIND_PROOFS.iter().any(|e| e.1.contains(cap)),
                "capability {cap} has no line in KIND_PROOFS"
            );
        }
        for ns in NATIVE_NAMESPACES {
            assert!(
                KIND_PROOFS.iter().any(|e| e.2.contains(ns)),
                "namespace {ns} has no line in KIND_PROOFS"
            );
        }
        for (kind, capabilities, namespaces, _, _) in KIND_PROOFS {
            for cap in *capabilities {
                assert!(
                    NATIVE_CAPABILITIES.contains(cap),
                    "{kind} names capability {cap}, which the runtime does not offer"
                );
            }
            for ns in *namespaces {
                assert!(
                    NATIVE_NAMESPACES.contains(ns),
                    "{kind} names namespace {ns}, which the runtime does not implement"
                );
            }
        }
        let report = collect(vec![], vec![]).await;
        let proofs = report["kit_runtime"]["what_each_kind_proves"]
            .as_array()
            .unwrap();
        assert_eq!(proofs.len(), KIND_PROOFS.len());
        assert!(proofs.iter().any(
            |p| p["kind"] == "program" && p["proves"].as_str().unwrap().contains("TLS canary")
        ));
        let text = render_text(&report);
        assert!(text.contains("What each kind of target proves"));
        assert!(text.contains("smart contract (the node's RPC address"));
    }
}
