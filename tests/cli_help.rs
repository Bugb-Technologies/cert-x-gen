//! Public testing workflows must be discoverable from the built executable alone.
use std::process::Command;

fn help(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("run cxg help");
    assert!(output.status.success(), "{args:?}: {output:?}");
    assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    // Ignore clap's terminal-width wrapping, preserving the actual words and syntax.
    String::from_utf8(output.stdout)
        .expect("UTF-8 help")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn contains_all(args: &[&str], expected: &[&str]) {
    let output = help(args);
    for text in expected {
        assert!(
            output.contains(text),
            "{args:?} missing {text:?}:\n{output}"
        );
    }
}

#[test]
fn root_help_introduces_cli_and_tauri_workflows() {
    contains_all(
        &["--help"],
        &[
            "cli://<binary>",
            "CLI Security Baseline",
            "git clone https://github.com/Bugb-Technologies/cert-x-gen-templates",
            "bravos-cxg pentest run --target-type tauri --codebase ./app-repo",
            "--tauri-prove",
            "no live webview",
        ],
    );
}

#[test]
fn scan_help_explains_cli_setup_inputs_and_verdict_limits() {
    contains_all(
        &["scan", "--help"],
        &[
            "cli://<binary>",
            "absolute executable path",
            "CLI Security Baseline",
            "https://github.com/Bugb-Technologies/cert-x-gen-templates/tree/main/templates/cli-baseline",
            "never downloads templates",
            "--template-dir ./cert-x-gen-templates/templates/cli-baseline",
            "--arg --format --arg json",
            "--stdin-file ./case.bin --input ./corpus",
            "--target-env ASAN_OPTIONS=abort_on_error=1",
            "CERT_X_GEN_ARGV",
            "CERT_X_GEN_STDIN_FILE",
            "CERT_X_GEN_INPUT_DIR",
            "CERT_X_GEN_TARGET_ENV",
            "selected template must consume",
            "@oracles",
            "property",
            "--require-instrumentation",
            "oracle-unavailable(...)",
            "A skipped check provides no refutation",
            "Scanning does not build the target",
            "--instrumented-manifest <PATH>",
        ],
    );
}

#[test]
fn pentest_help_distinguishes_target_requirements_and_tauri_proof() {
    contains_all(
        &["pentest", "--help"],
        &[
            "web: live browser probes; --codebase and --target required, --auth optional",
            "electron: live desktop probes; also requires --app-cmd or --app-binary",
            "GuardLink",
            "whitebox/findings.sarif",
            "no --target, --auth or launch command needed",
            "enumerated_not_live_probed",
            "empty findings list does not establish safety",
            "--tauri-prove --tauri-prove-timeout 1200",
            "bravos-cxg scan --scope cli://<binary>",
        ],
    );
    contains_all(
        &["pentest", "run", "--help"],
        &[
            "bravos-cxg pentest install",
            "guardlink sarif . -p my-app -o whitebox/findings.sarif",
            "bravos-cxg pentest run --target-type tauri --codebase ./app-repo",
            "no --target, --auth or app launch command is needed",
            "legacy py pipeline rejects Tauri",
            "enumerated_not_live_probed",
            "No command is confirmed or refuted unless `--tauri-prove`",
            "--tauri-prove --tauri-prove-timeout 1200",
            "Rust toolchain",
            "MockRuntime",
            "cargo test",
            "path traversal",
            "renderer-controlled authorization arguments",
            "refutation covers only attempted arguments",
            "full setup or capability configuration",
            "tauri_skipped_commands",
            "build failures do not establish safety",
        ],
    );
}

#[test]
fn related_help_explains_auth_capabilities_and_template_discovery() {
    contains_all(
        &["pentest", "auth", "--help"],
        &[
            "Capture supports web and Electron only",
            "Tauri source maps and in-process proofs need no captured profile",
            "select tauri on `bravos-cxg pentest run` instead",
        ],
    );
    contains_all(
        &["pentest", "capabilities", "--help"],
        &[
            "no target contact",
            "protocol features",
            "not target-type support",
            "bravos-cxg pentest capabilities",
        ],
    );
    for args in [
        vec!["template", "--help"],
        vec!["template", "list", "--help"],
    ] {
        contains_all(&args, &["CLI Security Baseline", "cert-x-gen-templates"]);
    }
}

/// The scan-only engine has no network template library and no self-update.
#[test]
fn removed_commands_are_gone() {
    for args in [
        vec!["search", "--help"],
        vec!["update", "--help"],
        vec!["ai", "--help"],
        vec!["sandbox", "--help"],
        vec!["server", "--help"],
        vec!["template", "search", "--help"],
        vec!["template", "update", "--help"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
            .args(&args)
            .env("NO_COLOR", "1")
            .output()
            .expect("run cxg");
        assert!(!output.status.success(), "{args:?} still runs: {output:?}");
    }
}

/// Bravos and GuardLink pass `--disable-update-check`; it must keep parsing.
#[test]
fn legacy_update_flags_still_parse() {
    for flag in ["--disable-update-check", "--ut", "--auto-update-templates"] {
        let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
            .args([flag, "--version"])
            .output()
            .expect("run cxg");
        assert!(output.status.success(), "{flag}: {output:?}");
    }
    // The form Bravos actually runs: the flag before a subcommand.
    let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
        .args(["--disable-update-check", "scan", "--help"])
        .output()
        .expect("run cxg");
    assert!(output.status.success(), "{output:?}");
}

/// `bravos-cxg capabilities --json` is the contract callers read instead of help text.
#[test]
fn capabilities_json_reports_the_contract() {
    let output = Command::new(env!("CARGO_BIN_EXE_bravos-cxg"))
        .args(["capabilities", "--json"])
        .output()
        .expect("run cxg");
    assert!(output.status.success(), "{output:?}");
    let doc: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(doc["contract_version"], 1);
    assert_eq!(doc["languages"].as_array().unwrap().len(), 12);
    let flags: Vec<&str> = doc["scan_flags"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f.as_str())
        .collect();
    for flag in [
        "--scope",
        "--templates",
        "--no-author",
        "--scope-file",
        "--auth",
    ] {
        assert!(flags.contains(&flag), "missing {flag}: {flags:?}");
    }
    assert!(!flags.contains(&"--disable-update-check"));
}

#[test]
fn the_bravos_edition_names_itself_in_version_help_and_capabilities() {
    contains_all(&["--version"], &["bravos-cxg", "(Bravos edition)"]);
    contains_all(
        &["--help"],
        &["Bravos edition", "bravos-cxg <command> --help"],
    );
    let report: serde_json::Value = serde_json::from_str(&help(&["capabilities", "--json"]))
        .expect("capabilities --json is JSON");
    assert_eq!(report["binary"], "bravos-cxg");
    assert_eq!(report["edition"], "Bravos edition");
    assert_eq!(report["engine"], "cxg", "the engine keeps its name");
}
