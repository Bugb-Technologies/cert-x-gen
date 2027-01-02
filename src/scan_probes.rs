//! Supplied-only probe dispatch for ordinary scans, including mixed template packs.
use crate::cli::{self, Cli, Commands, PentestAction, PentestCommand};
use cert_x_gen::{
    error::{Error, Result},
    kit_runtime,
    template::{PathResolver, Template},
    types::{ExecutionRecord, ExecutionStatus, Finding, ScanResults, Severity},
    verdict_emit,
};
use serde_json::{json, Value};
use std::{collections::HashSet, fs};

pub async fn execute(
    args: &cli::ScanArgs,
    templates: Vec<Box<dyn Template>>,
    left_out_kits: Vec<(Box<dyn Template>, &'static str)>,
    results: &mut ScanResults,
    scope_route: Option<String>,
) -> Result<i32> {
    let requested = kit_runtime::select::requested().map_err(Error::config)?;
    let mut reports = Vec::new();
    let mut refused = Vec::new();
    let mut exit = 0;
    let mut executed_targets = HashSet::new();
    let binding = verdict_emit::Binding::load(
        &args.probe_inputs.codebase,
        args.probe_inputs.commit.as_deref(),
    );
    // Every target a test was asked to run against, whether or not it did.
    let mut asked = Vec::new();
    let root = args.probe_inputs.session_dir.clone().unwrap_or_else(|| {
        PathResolver::user_config_dir()
            .join("sessions")
            .join(format!("scan-{}", results.scan_id))
    });
    let root = if root.is_absolute() {
        root
    } else {
        std::env::current_dir()?.join(root)
    };
    let inputs = root.join("probe-inputs").join(results.scan_id.to_string());
    let mut sources = Vec::new();
    let mut seen = HashSet::new();
    for template in templates {
        let path = template.metadata().file_path.clone();
        if seen.insert(path.clone()) {
            sources.push((template.id().to_string(), path));
        }
    }
    let duplicated = |id: &str| sources.iter().filter(|(other, _)| other == id).count() > 1;
    let shared_store = shared_auth_store(args);
    if let Err(error) = fs::create_dir_all(&inputs) {
        for (id, path) in &sources {
            refused.push(json!({"template": id, "path": path, "reason": error.to_string()}));
        }
        exit = 4;
    } else {
        let mut mappings = Vec::new();
        for (index, (id, path)) in sources.iter().enumerate() {
            // Zero-padded so a walk that sorts names runs the tests in this order: `10`
            // sorting before `2` reordered every pack of more than ten, and what ran earlier
            // decides whether a silent callback check can refute (`oast.poll_checks.reached`).
            let directory = inputs.join(format!("{index:06}"));
            if let Err(error) = fs::create_dir_all(&directory) {
                refused.push(json!({"template": id, "path": path, "reason": error.to_string()}));
                exit = 4;
                continue;
            }
            let staged = directory.join(path.file_name().unwrap_or_default());
            match fs::copy(path, &staged) {
                Ok(_) => mappings.push(json!({"template": id, "source": path, "staged": staged})),
                Err(error) => {
                    refused
                        .push(json!({"template": id, "path": path, "reason": error.to_string()}));
                    exit = 4;
                }
            }
        }
        let mut targets = Vec::new();
        let mut stack = HashSet::new();
        for scope in &args.scope {
            let direct = url::Url::parse(scope).ok().is_some_and(|u| {
                matches!(u.scheme(), "http" | "https")
                    && u.host_str().is_some_and(|h| !h.contains(','))
            });
            if direct {
                targets.push(scope.clone());
            } else {
                crate::expand_scope_entry(scope, &mut targets, &mut stack)?;
            }
        }
        let mut unique = HashSet::new();
        for (index, raw) in targets
            .into_iter()
            .filter(|s| unique.insert(s.clone()))
            .enumerate()
        {
            // A `cli://` scope is a program the native runtime runs itself (cxg.cli.run).
            let mut program = None;
            let url = if raw.starts_with("http://") || raw.starts_with("https://") {
                Ok(raw.clone())
            } else if raw.starts_with("cli:") {
                let path = std::path::PathBuf::from(crate::parse_target_string(&raw).address);
                if path.is_file() {
                    let prog = kit_runtime::program::Program {
                        path,
                        argv: args.arg.clone(),
                        env: args
                            .target_env
                            .iter()
                            .filter_map(|kv| kv.split_once('='))
                            .map(|(k, v)| (k.to_string(), v.to_string()))
                            .collect(),
                        stdin_file: args
                            .stdin_file
                            .as_ref()
                            .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone())),
                        input_dir: args
                            .input
                            .as_ref()
                            .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone())),
                        android: None,
                    };
                    let target = prog.target();
                    program = Some(prog);
                    Ok(target)
                } else {
                    Err(format!(
                        "the program target {} is not a file cxg can run",
                        path.display()
                    ))
                }
            } else if raw.starts_with("android://") {
                // An Android app, driven by cxg.app on the device adb names (or the only one).
                // @comment -- "the device and package come only from the operator's scope; a target whose device adb does not list ready is refused before any kit runs"
                match kit_runtime::android::parse_target(&raw).and_then(|t| {
                    let adb = kit_runtime::android::adb_path().ok_or_else(|| {
                        "an android:// target needs adb, on PATH or under ANDROID_HOME/platform-tools".to_string()
                    })?;
                    let device = kit_runtime::android::Device::resolve(&adb, &t)?;
                    Ok(kit_runtime::android::App {
                        device,
                        package: t.package,
                    })
                }) {
                    Ok(android_app) => {
                        let prog = kit_runtime::program::Program {
                            android: Some(android_app),
                            ..Default::default()
                        };
                        let target = prog.target();
                        program = Some(prog);
                        Ok(target)
                    }
                    Err(reason) => Err(reason),
                }
            } else if raw.contains("://")
                && url::Url::parse(&raw).is_ok_and(|u| u.host_str().is_some_and(|h| !h.is_empty()))
            {
                // Any other service with a host (ssh://, dns://, tcp://): the kit reaches it
                // through the primitive that speaks it, held to the host and port named here.
                Ok(raw.clone())
            } else if raw.contains('/') {
                Err("JS probes need an HTTP(S) or cli:// target; a CIDR scope cannot be honoured by the probe engine".to_string())
            } else {
                Ok(crate::parse_target_string(&raw).url())
            };
            asked.push(url.clone().unwrap_or_else(|_| raw.clone()));
            let target = match url {
                Ok(target) => target,
                Err(reason) => {
                    for (id, path) in &sources {
                        refused.push(
                            json!({"template": id, "path": path, "target": raw, "reason": reason}),
                        );
                    }
                    exit = 4;
                    continue;
                }
            };
            if mappings.is_empty() {
                continue;
            }
            if let Some(reason) = &shared_store {
                for (id, path) in &sources {
                    refused.push(
                        json!({"template": id, "path": path, "target": target, "reason": reason}),
                    );
                }
                exit = 4;
                continue;
            }
            let session = root.join(format!("engine-{}-{index}", results.scan_id));
            if let Err(error) = fs::create_dir_all(&session) {
                for (id, path) in &sources {
                    refused.push(json!({"template": id, "path": path, "target": target, "reason": error.to_string()}));
                }
                exit = 4;
                continue;
            }
            let report_path = session.join("report.json");
            let staged: Vec<std::path::PathBuf> = mappings
                .iter()
                .filter_map(|m| m["staged"].as_str().map(std::path::PathBuf::from))
                .collect();
            // Kits in other languages reach cxg through the endpoint, which only the native
            // runtime serves.
            let endpoint_kits: Vec<&std::path::PathBuf> = staged
                .iter()
                .filter(|path| kit_runtime::kit::is_endpoint_kit(path))
                .collect();
            let native = match requested {
                kit_runtime::select::Requested::Native => true,
                kit_runtime::select::Requested::Python if !endpoint_kits.is_empty() => {
                    for (id, path) in &sources {
                        refused.push(json!({"template": id, "path": path, "target": target,
                            "reason": "the Python probe engine does not serve the kit endpoint that templates in other languages call; run them on the native kit runtime"}));
                    }
                    exit = 4;
                    continue;
                }
                // Only the native runtime drives a program target.
                kit_runtime::select::Requested::Python if program.is_some() => {
                    for (id, path) in &sources {
                        refused.push(json!({"template": id, "path": path, "target": target,
                            "reason": "the Python probe engine cannot drive a program target; run it on the native kit runtime"}));
                    }
                    exit = 4;
                    continue;
                }
                kit_runtime::select::Requested::Python => false,
                kit_runtime::select::Requested::Auto if program.is_some() => true,
                kit_runtime::select::Requested::Auto if !endpoint_kits.is_empty() => {
                    let js: Vec<std::path::PathBuf> = staged
                        .iter()
                        .filter(|path| !endpoint_kits.contains(path))
                        .cloned()
                        .collect();
                    let unread = match &args.probe_run {
                        Some(run) => unread_option(run, &default_run()?),
                        None => None,
                    };
                    if let Some(reason) = kit_runtime::select::python_needed(
                        unread,
                        args.probe_inputs.auth_inputs.is_some(),
                        &js,
                    ) {
                        eprintln!(
                            "  · kit runtime: native runs this scan because it has kits in other languages, though its JS kits would otherwise go to the Python engine ({reason})"
                        );
                    }
                    true
                }
                kit_runtime::select::Requested::Auto => {
                    let unread = match &args.probe_run {
                        Some(run) => unread_option(run, &default_run()?),
                        None => None,
                    };
                    match kit_runtime::select::python_needed(
                        unread,
                        args.probe_inputs.auth_inputs.is_some(),
                        &staged,
                    ) {
                        None => true,
                        Some(reason) => {
                            eprintln!(
                                "  · kit runtime: the Python engine runs this scan ({reason})"
                            );
                            false
                        }
                    }
                }
            };
            // A template that plants a canary gets one, whether or not the run named one
            // with no flag. The operator's own canary always wins.
            let operator_canary = args.probe_run.as_ref().and_then(|r| {
                kit_runtime::oast::OastConfig::from_flags(
                    r.oast.as_deref(),
                    r.oast_interactsh.as_deref(),
                    r.oast_listener.as_deref(),
                    r.oast_listener_dns,
                    r.oast_redirect_location.as_deref(),
                    r.oast_redirect_status.as_deref(),
                    r.oast_dns_rebind_ip.as_deref(),
                )
            });
            let plants_canary = staged.iter().any(|path| {
                kit_runtime::kit::Kit::parse(path).is_ok_and(|kit| kit.plants_canary())
            });
            let automatic = if operator_canary.is_some() {
                kit_runtime::oast::Automatic::NotNeeded
            } else {
                kit_runtime::oast::automatic(&target, plants_canary)
            };
            let (auto_canary, oast_canary) = match automatic {
                kit_runtime::oast::Automatic::NotNeeded => (
                    None,
                    (operator_canary.is_some() && plants_canary)
                        .then(|| json!({"origin": "operator", "detail": ""})),
                ),
                kit_runtime::oast::Automatic::Listener { config, reason } => {
                    eprintln!("  · canary: {reason}");
                    (
                        Some(config),
                        Some(json!({"origin": "automatic", "detail": reason})),
                    )
                }
                kit_runtime::oast::Automatic::Unreachable { reason } => {
                    eprintln!("  · canary: {reason}");
                    (None, Some(json!({"origin": "none", "detail": reason})))
                }
            };
            let outcome = if native {
                // D15: the kit runs in Node and cxg makes every request, through the
                // scope route when one is running. Same report.json and audit.jsonl.
                let native = kit_runtime::NativeRun {
                    target: target.clone(),
                    kits: staged.clone(),
                    auth: args
                        .probe_inputs
                        .auth
                        .split(',')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(str::to_string)
                        .collect(),
                    auth_dir: args.probe_inputs.auth_dir.clone(),
                    session: session.clone(),
                    proxy: scope_route.clone().or_else(|| args.proxy.clone()),
                    template_timeout: std::time::Duration::from_secs_f64(
                        args.probe_run
                            .as_ref()
                            .and_then(|r| r.template_timeout)
                            .filter(|t| *t > 0.0)
                            .unwrap_or(900.0),
                    ),
                    destructive_ok: args.probe_run.as_ref().is_some_and(|r| r.destructive_ok),
                    scope_file: args.probe_inputs.scope_file.clone(),
                    attestation: args.probe_run.as_ref().and_then(|r| r.attestation.clone()),
                    codebase: args.probe_inputs.codebase.clone(),
                    oast: operator_canary.clone().or(auto_canary.clone()),
                    oast_canary: oast_canary.clone(),
                    program: program.clone(),
                    grpc_descriptor_set: args
                        .probe_run
                        .as_ref()
                        .and_then(|r| r.grpc_descriptor_set.as_ref())
                        .map(std::path::PathBuf::from),
                    grpc_reflection: !args
                        .probe_run
                        .as_ref()
                        .is_some_and(|r| r.no_grpc_reflection),
                };
                kit_runtime::run(&native)
                    .await
                    .map(|(code, error)| crate::PentestProcess { code, error })
            } else {
                let mut run = if let Some(run) = &args.probe_run {
                    run.as_ref().clone()
                } else {
                    let mut run = default_run()?;
                    run.target = Some(target.clone());
                    run
                };
                run.target = Some(target.clone());
                if let Some(kit_runtime::oast::OastConfig::Listener { spec, .. }) = &auto_canary {
                    run.oast_listener = Some(spec.clone());
                }
                run.probe_inputs = args.probe_inputs.clone();
                run.probe_inputs.session_dir = Some(session.clone());
                run.template_dir = Some(inputs.clone());
                run.probe_inputs.no_author = true;
                run.output = Some(report_path.clone());
                // Shared options retain scanner proxy semantics. All other controls
                // come from the engine's own parser, including its defaults.
                run.proxy = args.proxy.clone();
                crate::run_pentest_process(
                    PentestCommand {
                        action: PentestAction::Run(run),
                    },
                    true,
                )
                .await
            };
            let (code, error) = match outcome {
                Ok(result) => (result.code, result.error),
                Err(error) => (4, error.to_string()),
            };
            if code != 0 {
                exit = if code == 2 && exit == 0 {
                    2
                } else if code != 2 {
                    code
                } else {
                    exit
                };
            }
            let report: Option<Value> = fs::read_to_string(&report_path)
                .ok()
                .and_then(|text| serde_json::from_str(&text).ok());
            if let Some(report) = &report {
                let executed = report
                    .get("templates_executed")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                results.statistics.templates_executed += executed;
                if executed > 0 {
                    executed_targets.insert(target.clone());
                }
                for key in [
                    "probe_refusals",
                    "auth_skipped",
                    "chain_skipped",
                    "rejected_templates",
                    "template_errors",
                    "not_run",
                ] {
                    if let Some(entries) = report.get(key).and_then(Value::as_array) {
                        for entry in entries {
                            let id = entry
                                .get("template")
                                .or_else(|| entry.get("template_id"))
                                .or_else(|| entry.get("id"))
                                .cloned()
                                .unwrap_or(Value::Null);
                            let source = entry
                                .get("path")
                                .and_then(|path| {
                                    mappings.iter().find(|m| Some(path) == m.get("staged"))
                                })
                                .or_else(|| {
                                    let mut candidates =
                                        mappings.iter().filter(|m| m.get("template") == Some(&id));
                                    let first = candidates.next();
                                    if candidates.next().is_none() {
                                        first
                                    } else {
                                        None
                                    }
                                })
                                .and_then(|m| m.get("source"))
                                .cloned()
                                .unwrap_or(Value::Null);
                            let reason = entry.get("reason").cloned().unwrap_or_else(|| {
                                json!(entry.get("errors").unwrap_or(entry).to_string())
                            });
                            refused.push(json!({"target": target, "template": id, "path": source,
                                "status": "refused", "reason": reason, "details": entry}));
                        }
                    }
                }
                if let Some(findings) = report.get("confirmed_findings").and_then(Value::as_array) {
                    for finding in findings {
                        let converted = engine_finding(&target, finding);
                        results.add_finding(converted);
                    }
                }
            } else {
                for (id, path) in &sources {
                    refused.push(json!({"template": id, "path": path, "target": target, "reason": if error.trim().is_empty() { format!("probe engine did not produce a report (exit {code})") } else { error.chars().take(4000).collect::<String>() }}));
                }
                if exit == 0 {
                    exit = 4;
                }
            }
            let audited_requests = audited_http_requests(&session.join("audit.jsonl"));
            results.statistics.network_requests_measured += audited_requests;
            // The durable audit counts observed HTTP attempts, not arbitrary
            // networking a probe can cause. Do not present that subset as a total.
            if audited_requests > 0
                || report
                    .as_ref()
                    .and_then(|r| r.get("templates_executed"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    > 0
            {
                results.statistics.network_requests = None;
            }
            let ran = results.executions.len();
            append_executions(results, &target, &mappings, report.as_ref(), code, &refused);
            let session_ledgers = verdict_emit::Session::new(
                report.clone().unwrap_or(Value::Null),
                fs::read_to_string(session.join("audit.jsonl"))
                    .ok()
                    .as_deref(),
            );
            for (mapping, execution) in mappings.iter().zip(&results.executions[ran..]) {
                let record = verdict_emit::record(
                    &binding,
                    Some(&session_ledgers),
                    &verdict_emit::Test {
                        template_id: &execution.template_id,
                        target: &execution.target,
                        kit: std::path::Path::new(mapping["staged"].as_str().unwrap_or_default()),
                        execution_status: &execution.status.to_string(),
                        refusal: refusal_of(&refused, &target, mapping)
                            .and_then(|r| r["reason"].as_str()),
                        duplicated: duplicated(&execution.template_id),
                    },
                    &results.scan_id.to_string(),
                );
                verdict_emit::push(&mut results.verdicts, record);
            }
            reports.push(json!({"target": target, "session_dir": session, "audit_log": session.join("audit.jsonl"),
                "report_path": report_path, "exit_code": code, "templates": mappings,
                "request_counts": {"audited_http_attempts": audited_requests, "probe_budget_requests": report.as_ref().and_then(|r| r.pointer("/scope_stats/total_requests")).and_then(Value::as_u64).unwrap_or(0)},
                "report": report}));
        }
    }
    if !refused.is_empty() && !matches!(exit, 3 | 5) {
        exit = 4;
    }
    // Refusals before engine dispatch still need a gateable execution row.
    for entry in &refused {
        let target = entry.get("target").and_then(Value::as_str).unwrap_or("");
        let id = entry
            .get("template")
            .and_then(Value::as_str)
            .unwrap_or("probe");
        if !results
            .executions
            .iter()
            .any(|e| e.target == target && e.template_id == id)
        {
            results.executions.push(probe_execution(
                target,
                id,
                ExecutionStatus::Skipped,
                0,
                4,
                &format!(
                    "probe refused: {}",
                    entry.get("reason").unwrap_or(&Value::Null)
                ),
            ));
        }
    }
    // A test no engine ran for a target still gets its record.
    if asked.is_empty() {
        asked = args.scope.clone();
    }
    record_left_out(results, &binding, &asked, &left_out_kits);
    // With nothing to run, a target the engine cannot take refuses no test.
    if sources.is_empty() {
        exit = 0;
    }
    let recorded: HashSet<(String, String)> = results
        .verdicts
        .iter()
        .map(|v| (v.template_id.clone(), v.target.clone()))
        .collect();
    for target in &asked {
        for (id, path) in &sources {
            if recorded.contains(&(id.clone(), target.clone())) {
                continue;
            }
            let reason = refused
                .iter()
                .find(|r| {
                    r["template"] == json!(id)
                        && r.get("target").is_none_or(|t| t == &json!(target))
                })
                .and_then(|r| r["reason"].as_str());
            let record = verdict_emit::record(
                &binding,
                None,
                &verdict_emit::Test {
                    template_id: id,
                    target,
                    kit: path,
                    execution_status: &ExecutionStatus::Skipped.to_string(),
                    refusal: reason,
                    duplicated: duplicated(id),
                },
                &results.scan_id.to_string(),
            );
            verdict_emit::push(&mut results.verdicts, record);
        }
    }
    let mut seen_refusals = HashSet::new();
    refused.retain(|entry| {
        seen_refusals.insert(
            json!([
                entry.get("target"),
                entry.get("template"),
                entry.get("path"),
                entry.get("reason")
            ])
            .to_string(),
        )
    });
    results.statistics.targets_scanned = results
        .statistics
        .targets_scanned
        .max(executed_targets.len());
    for refusal in &refused {
        eprintln!("[REFUSED] {}", refusal);
        results.errors.push(format!("Probe refused: {refusal}"));
    }
    let mut probe_results = json!({"verdict_source": "engine-adjudicated", "authoring": {"mode": "no_author", "model_calls": 0, "ranking": false, "generation": false, "mutation_retries": 0},
        "sessions": reports, "refused_probes": refused});
    if !sources.is_empty() {
        if let Some(note) = ports_not_applied(args) {
            eprintln!("[NOT APPLIED] {note}");
            probe_results["not_applied"] = json!([note]);
        }
    }
    results.probe_results = Some(probe_results);
    Ok(exit)
}

// @comment -- "The port flags widen what detection templates try. A kit keeps to the address in --scope as written, so its credentials reach no other port; the run says so rather than ignoring the flag."
fn ports_not_applied(args: &cli::ScanArgs) -> Option<String> {
    let given: Vec<&str> = [
        ("--ports", !args.ports.is_empty()),
        ("--top-ports", args.top_ports.is_some()),
        ("--override-ports", args.override_ports.is_some()),
    ]
    .into_iter()
    .filter_map(|(flag, set)| set.then_some(flag))
    .collect();
    (!given.is_empty()).then(|| {
        format!(
            "{} not applied to kits: each kit tests the address in --scope as written",
            given.join(", ")
        )
    })
}

/// The skipped execution and the `not_run` record of every kit a mode left out, per target.
fn record_left_out(
    results: &mut ScanResults,
    binding: &verdict_emit::Binding,
    targets: &[String],
    kits: &[(Box<dyn Template>, &'static str)],
) {
    let mut seen = HashSet::new();
    for (kit, reason) in kits {
        let path = &kit.metadata().file_path;
        if !seen.insert(path.clone()) {
            continue;
        }
        for target in targets {
            let mut record = verdict_emit::record(
                binding,
                None,
                &verdict_emit::Test {
                    template_id: kit.id(),
                    target,
                    kit: path,
                    execution_status: &ExecutionStatus::Skipped.to_string(),
                    refusal: None,
                    duplicated: false,
                },
                &results.scan_id.to_string(),
            );
            record.reason = (*reason).into();
            record.evidence.summary = (*reason).into();
            verdict_emit::push(&mut results.verdicts, record);
            results.executions.push(probe_execution(
                target,
                kit.id(),
                ExecutionStatus::Skipped,
                0,
                0,
                reason,
            ));
        }
    }
}

// @comment -- "--ci (or CXG_CI=1) refuses an auth store other users can reach before either engine reads a saved session: the Python engine has this check and the native runtime, the default, never passed through it. Same rule as pentest/auth.py; Windows keeps access in ACLs and is not checked."
fn shared_auth_store(args: &cli::ScanArgs) -> Option<String> {
    let run = args.probe_run.as_deref();
    let ci = run.is_some_and(|r| r.ci)
        || std::env::var("CXG_CI").is_ok_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
    let reads_credentials = !args.probe_inputs.auth.trim().is_empty()
        || run.is_some_and(|r| r.interactive_auth > 0 || r.creds_file.is_some());
    if !(ci && reads_credentials) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let store = cert_x_gen::auth::AuthStore::new(args.probe_inputs.auth_dir.clone());
        let mode = fs::metadata(store.dir()).ok()?.permissions().mode();
        (mode & 0o007 != 0).then(|| {
            let dir = store.dir().display();
            format!(
                "auth dir {dir} is world-accessible (mode {:o}); a saved session is a credential. Run `chmod 700 {dir}` and retry, or run without CI mode to override.",
                mode & 0o777
            )
        })
    }
    #[cfg(not(unix))]
    None
}

fn audited_http_requests(path: &std::path::Path) -> usize {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|row| {
            row.get("_event").and_then(Value::as_str) == Some("request")
                && row
                    .get("url")
                    .and_then(Value::as_str)
                    .is_some_and(|url| url.starts_with("http://") || url.starts_with("https://"))
        })
        .count()
}

fn probe_execution(
    target: &str,
    id: &str,
    status: ExecutionStatus,
    findings: usize,
    _engine_code: i32,
    reason: &str,
) -> ExecutionRecord {
    ExecutionRecord {
        target: target.into(),
        target_kind: "http".into(),
        template_id: id.into(),
        status,
        declared_by_template: false,
        findings,
        // Probes execute inside a shared engine, without individual processes.
        exit_code: None,
        detail: Some(format!("engine-adjudicated: {reason}")),
        duration_ms: 0,
    }
}

fn append_executions(
    results: &mut ScanResults,
    target: &str,
    mappings: &[Value],
    report: Option<&Value>,
    code: i32,
    refusals: &[Value],
) {
    for mapping in mappings {
        let id = mapping["template"].as_str().unwrap_or("probe");
        let count = |key: &str| {
            report
                .and_then(|r| r.get(key))
                .and_then(Value::as_array)
                .map_or(0, |rows| {
                    rows.iter()
                        .filter(|r| {
                            r.get("template_id")
                                .or_else(|| r.get("hypothesis_id"))
                                .or_else(|| r.get("template"))
                                .and_then(Value::as_str)
                                == Some(id)
                        })
                        .count()
                })
        };
        let findings = count("confirmed_findings");
        let refusal = refusal_of(refusals, target, mapping);
        let native = report
            .and_then(|r| r.get("probe_executions"))
            .and_then(Value::as_array)
            .and_then(|rows| {
                rows.iter()
                    .find(|row| row.get("path") == mapping.get("staged"))
            });
        if let Some(row) = native {
            let mut execution = probe_execution(
                target,
                id,
                row.get("status")
                    .and_then(Value::as_str)
                    .and_then(ExecutionStatus::parse)
                    .unwrap_or(ExecutionStatus::Errored),
                row.get("findings").and_then(Value::as_u64).unwrap_or(0) as usize,
                code,
                row.get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("native probe execution"),
            );
            execution.duration_ms = row.get("duration_ms").and_then(Value::as_u64).unwrap_or(0);
            results.executions.push(execution);
            continue;
        }
        let (status, detail) = if let Some(refusal) = refusal {
            (
                ExecutionStatus::Skipped,
                format!(
                    "probe refused: {}",
                    refusal.get("reason").unwrap_or(&Value::Null)
                ),
            )
        } else if findings > 0 {
            (
                ExecutionStatus::Confirmed,
                format!("{findings} engine-confirmed finding(s)"),
            )
        } else if count("template_errors") > 0 {
            (
                ExecutionStatus::Errored,
                "probe runtime error; see native report".into(),
            )
        } else if count("mitigation_verifications") > 0 {
            (
                ExecutionStatus::Refuted,
                "engine verified mitigation/control".into(),
            )
        } else {
            (
                ExecutionStatus::Errored,
                "no conclusive engine verdict; see native report (silence is not refutation)"
                    .into(),
            )
        };
        results
            .executions
            .push(probe_execution(target, id, status, findings, code, &detail));
    }
}

/// The refusal, if any, of the test `mapping` staged, on `target`.
fn refusal_of<'a>(refusals: &'a [Value], target: &str, mapping: &Value) -> Option<&'a Value> {
    refusals.iter().find(|r| {
        r.get("target").and_then(Value::as_str) == Some(target)
            && if r.get("path").is_some_and(|p| !p.is_null()) {
                r.get("path") == mapping.get("source")
            } else {
                r.get("template") == mapping.get("template")
            }
    })
}

/// The probe engine's options as the parser builds them with none given.
fn default_run() -> Result<cli::PentestRunArgs> {
    let parsed = Cli::try_parse_from(["cxg", "pentest", "run", "--codebase", "."])
        .map_err(|e| Error::config(e.to_string()))?;
    let Some(Commands::Pentest(PentestCommand {
        action: PentestAction::Run(run),
    })) = parsed.command
    else {
        unreachable!()
    };
    Ok(run)
}

/// The first engine option the native runtime does not read that this run sets.
fn unread_option(run: &cli::PentestRunArgs, d: &cli::PentestRunArgs) -> Option<&'static str> {
    macro_rules! unread {
        ($($field:ident => $flag:literal),* $(,)?) => {
            $(if format!("{:?}", run.$field) != format!("{:?}", d.$field) {
                return Some($flag);
            })*
        };
    }
    unread!(
        interactive_auth => "--interactive-auth",
        auth_profile => "--auth-profile",
        auth_numbers => "--auth-numbers",
        creds_file => "--creds-file",
        headed => "--headed",
        mitigation_mode => "--mitigation-mode",
        me_path => "--me-path",
        skip_health_check => "--skip-health-check",
        insecure_tls => "--insecure-tls",
        client_cert => "--client-cert",
        client_key => "--client-key",
        target_type => "--target-type",
        app_cmd => "--app-cmd",
        app_binary => "--app-binary",
        host_scan_path => "--host-scan-path",
        attacker_origin => "--attacker-origin",
        enable_chaining => "--enable-chaining",
        discover_routes => "--discover-routes",
        capture_http => "--capture-http",
        stall_timeout => "--stall-timeout",
        no_restart => "--no-restart",
    );
    None
}

// @comment -- "One engine-confirmed probe finding as a scan Finding: severity, the engine's own description, verdict_source engine-adjudicated, the raw engine finding under evidence, and the engine's claim key lifted to the top level, where guardlink hypothesis confirm --from-scan reads a stamp."
fn engine_finding(target: &str, finding: &Value) -> Finding {
    let severity = match finding
        .get("severity")
        .and_then(Value::as_str)
        .unwrap_or("info")
    {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    };
    let mut converted = Finding::new(
        target.to_string(),
        // A configuration or host check has no template, so its keys are null.
        ["template_id", "hypothesis_id", "id"]
            .iter()
            .find_map(|key| finding.get(key).and_then(Value::as_str))
            .unwrap_or("probe")
            .to_string(),
        severity,
        format!(
            "[engine-adjudicated] {}",
            finding
                .get("vuln_class")
                .and_then(Value::as_str)
                .unwrap_or("probe finding")
        ),
        finding
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("Engine-confirmed probe finding")
            .to_string(),
    );
    converted.verdict_source = Some("engine-adjudicated".into());
    converted.claim_key = finding
        .get("claim_key")
        .and_then(Value::as_str)
        .filter(|k| !k.trim().is_empty())
        .map(str::to_string);
    converted
        .evidence
        .add_data("engine_finding", finding.clone());
    converted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_check_that_has_no_template_is_named_by_its_own_id() {
        let check = json!({"template_id": null, "hypothesis_id": null,
            "id": "electron-config-sandbox", "vuln_class": "misconfiguration"});
        assert_eq!(
            engine_finding("t", &check).template_id,
            "electron-config-sandbox"
        );
        let kit = json!({"template_id": "orders-idor", "id": "finding-1"});
        assert_eq!(engine_finding("t", &kit).template_id, "orders-idor");
    }
    // @comment -- "Pins the stamp guardlink's --from-scan joins on: a confirmed engine finding's claim key appears at the top level of the serialized scan finding, and a finding the engine stamped nothing on serializes no key at all."
    #[test]
    fn a_confirmed_engine_finding_carries_its_claim_key_at_the_top_level() {
        let key = "033054ec09734a263e1e9b76c4168f19d05ed395f5cce0339b748a57fcae4a0a:0";
        let stamped = serde_json::to_value(engine_finding(
            "http://127.0.0.1:1",
            &json!({"template_id": "k", "severity": "high", "claim_key": key}),
        ))
        .unwrap();
        assert_eq!(stamped["claim_key"], json!(key), "{stamped:#}");
        assert_eq!(stamped["verdict_source"], json!("engine-adjudicated"));
        for bare in [
            json!({"template_id": "k"}),
            json!({"template_id": "k", "claim_key": " "}),
        ] {
            let unstamped =
                serde_json::to_value(engine_finding("http://127.0.0.1:1", &bare)).unwrap();
            assert!(unstamped.get("claim_key").is_none(), "{unstamped:#}");
        }
    }
    #[test]
    fn probe_verdicts_are_gateable_and_silence_is_never_refutation() {
        for (report, expected) in [
            (
                json!({"confirmed_findings":[{"template_id":"p"}]}),
                ExecutionStatus::Confirmed,
            ),
            (
                json!({"mitigation_verifications":[{"template_id":"p"}]}),
                ExecutionStatus::Refuted,
            ),
            (
                json!({"ambiguous":[{"template_id":"p"}]}),
                ExecutionStatus::Errored,
            ),
            (json!({}), ExecutionStatus::Errored),
        ] {
            let mut results = ScanResults::new(uuid::Uuid::new_v4());
            append_executions(
                &mut results,
                "http://target",
                &[json!({"template":"p","source":"probe.js"})],
                Some(&report),
                0,
                &[],
            );
            assert_eq!(results.executions.len(), 1);
            assert_eq!(results.executions[0].status, expected);
            assert!(!results.executions[0].declared_by_template);
            assert!(results.executions[0]
                .detail
                .as_ref()
                .unwrap()
                .starts_with("engine-adjudicated:"));
        }
    }
    #[test]
    fn audit_counts_engine_and_probe_http_attempts_without_budget_or_event_rows() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("audit.jsonl");
        let rows = [
            json!({"_event":"request","actor":"engine","url":"http://target/","method":"GET"}),
            json!({"_event":"request","actor":"engine","url":"http://target/api/me","method":"GET"}),
            json!({"_event":"request","template_id":"probe","url":"http://target/check","method":"POST"}),
            json!({"_event":"blocked","url":"http://target/blocked"}),
            json!({"_event":"request","method":"TEMPLATE_START","url":""}),
        ];
        fs::write(
            &file,
            rows.iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();
        assert_eq!(audited_http_requests(&file), 3);
    }
}
