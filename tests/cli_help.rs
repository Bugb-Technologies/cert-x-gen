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
fn root_help_introduces_cli_and_reviewed_probe_workflows() {
    contains_all(
        &["--help"],
        &[
            "cli://<binary>",
            "CLI Security Baseline",
            "git clone https://github.com/Bugb-Technologies/cert-x-gen-templates",
            "bravos-cxg scan --scope https://app.example.com --templates ./probes --auth admin --no-author",
        ],
    );
    let root = help(&["--help"]);
    for gone in ["tauri", "pentest run", "--ai", "mutation"] {
        assert!(
            !root.contains(gone),
            "root help still mentions {gone:?}:\n{root}"
        );
    }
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

/// `pentest` holds auth and setup only; probes run through `scan`.
#[test]
fn pentest_help_points_at_scan_for_probes() {
    contains_all(
        &["pentest", "--help"],
        &[
            "Auth sessions and setup for scan's probe engine",
            "bravos-cxg writes none itself",
            "bravos-cxg scan --scope https://app.example.com --templates ./probes --auth admin --no-author",
        ],
    );
    let pentest = help(&["pentest", "--help"]);
    for gone in ["tauri", "pentest run", "--ai", "mutation"] {
        assert!(
            !pentest.contains(gone),
            "pentest help still mentions {gone:?}:\n{pentest}"
        );
    }
}

#[test]
fn related_help_explains_auth_capabilities_and_template_discovery() {
    contains_all(
        &["pentest", "auth", "--help"],
        &[
            "Capture supports web and Electron only",
            "Local CLI scans need no browser auth profile",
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
