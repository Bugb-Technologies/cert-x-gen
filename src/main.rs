// CERT-X-GEN: Advanced Multi-Language Security Scanning Engine
// Copyright (c) 2024 CERT-X-GEN Core Team

use cert_x_gen::pentest_install::{Bundle, Installer};
use cert_x_gen::{
    config::Config,
    core::CertXGen,
    error::{Error, Result},
    output::OutputManager,
    progress::{get_progress, init_progress},
    template::{Template, TemplateFilter},
    types::{Protocol, Target, TemplateLanguage},
    utils,
};
use std::io::IsTerminal;
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

mod auth_command;
mod cli;
mod scan_probes;
use cli::{Cli, Commands};

fn main() {
    // Clap's full command tree can exceed the native Windows main-thread stack
    // in debug builds. Give parsing and dispatch the same stack on every platform.
    std::thread::Builder::new()
        .name(cert_x_gen::BINARY.into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("build CLI runtime")
                .block_on(cli_main());
        })
        .expect("start CLI thread")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

async fn cli_main() {
    // Display the banner first (before parsing CLI), but never onto machine-readable
    // stdout. The default rule is a TTY check: suppress the banner whenever stdout is
    // not a terminal (pipes, redirects, CI, JSON-RPC over stdio for `mcp`, etc.).
    // Explicit escapes still force suppression even on a terminal.
    // CXG_NO_BANNER also suppresses it.
    let args: Vec<String> = std::env::args().collect();
    let suppress_banner = std::env::var("CXG_NO_BANNER").is_ok()
        || args.iter().any(|arg| arg == "--quiet" || arg == "-q")
        || args
            .iter()
            .any(|arg| arg == "--version" || arg == "-V" || arg == "--json")
        || !std::io::stdout().is_terminal();

    if !suppress_banner {
        cert_x_gen::banner::display_banner();
    }

    // Parse CLI arguments
    let cli = Cli::parse();

    // Initialize logging
    if let Err(e) = init_logging(&cli) {
        eprintln!("Failed to initialize logging: {}", e);
        std::process::exit(1);
    }

    // Run the command
    if let Err(e) = run(cli).await {
        tracing::error!("Error: {}", e);
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}

/// Initialize logging system based on verbosity level
/// - 0: No logging (progress bar mode) - only errors logged internally
/// - 1 (-v): INFO + WARN logs
/// - 2 (-vv): INFO + WARN + TRACE logs  
/// - 3+ (-vvv): INFO + WARN + TRACE + DEBUG logs (everything)
fn init_logging(cli: &Cli) -> Result<()> {
    // Initialize progress tracker (enabled only when verbose=0)
    let progress_enabled = cli.verbose == 0;
    init_progress(progress_enabled);

    // Build filter - for verbose modes, we want cert_x_gen logs at the right level
    // When progress bar is enabled (verbose=0), suppress all logs except errors
    let filter_str = match cli.verbose {
        0 => "error".to_string(),
        1 => "cert_x_gen=info".to_string(),
        2 => "cert_x_gen=trace".to_string(),
        _ => "cert_x_gen=trace,debug".to_string(),
    };

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&filter_str));

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_target(true)
        .with_thread_ids(true)
        .with_writer(std::io::stderr);

    tracing_subscriber::registry()
        .with(env_filter)
        .with(fmt_layer)
        .init();

    Ok(())
}

/// Run the CLI command
async fn run(cli: Cli) -> Result<()> {
    // This engine never fetches or updates templates: every template it runs is
    // one the caller wrote and passed in. The old update flags are accepted and
    // ignored so existing callers keep working.
    // If no command provided, show help
    let command = match cli.command {
        Some(cmd) => cmd,
        None => {
            // No command and no -ut flag - show help
            use clap::CommandFactory;
            let mut cmd = Cli::command();
            cmd.print_help().ok();
            println!();
            return Ok(());
        }
    };

    match command {
        Commands::Scan(args) => {
            if run_scan(args, cli.config).await? {
                std::process::exit(2);
            }
        }
        Commands::Build(cmd) => {
            run_build_command(cmd)?;
        }
        Commands::Template(cmd) => {
            run_template_command(cmd).await?;
        }
        Commands::Config(cmd) => {
            run_config_command(cmd)?;
        }
        Commands::Mcp(cmd) => {
            match cmd.action {
                None => {
                    // Default: start MCP server (stdio)
                    cert_x_gen::mcp::run_mcp().await?;
                }
                Some(cli::McpAction::Install { client }) => {
                    cert_x_gen::mcp::installer::run_install(client).await?;
                }
                Some(cli::McpAction::Uninstall { client }) => {
                    cert_x_gen::mcp::installer::run_uninstall(client).await?;
                }
                Some(cli::McpAction::Status) => {
                    cert_x_gen::mcp::installer::run_status().await?;
                }
            }
        }
        Commands::Pentest(cmd) => {
            run_pentest_command(cmd).await?;
        }
        Commands::Capabilities { json } => {
            use clap::CommandFactory;
            let root = Cli::command();
            let commands: Vec<String> = root
                .get_subcommands()
                .filter(|c| !c.is_hide_set())
                .map(|c| c.get_name().to_string())
                .collect();
            let scan_flags: Vec<String> = root
                .find_subcommand("scan")
                .map(|scan| {
                    scan.get_arguments()
                        .filter(|a| !a.is_hide_set())
                        .filter_map(|a| a.get_long().map(|l| format!("--{l}")))
                        .collect()
                })
                .unwrap_or_default();
            let report = cert_x_gen::capabilities::collect(commands, scan_flags).await;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| Error::config(e.to_string()))?
                );
            } else {
                print!("{}", cert_x_gen::capabilities::render_text(&report));
            }
        }
        Commands::Auth(cmd) => {
            let code = auth_command::run(cmd).await?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Version => {
            print_version();
        }
    }

    Ok(())
}

/// Handle `bravos-cxg build --instrument` — produce an instrumented build, or say
/// honestly why one could not be produced.
///
/// Prints one JSON manifest on stdout and nothing else (or, with `-q`, just
/// the binary's path). The exit status carries the same answer for a shell:
/// **0** the binary exists and was verified, **3** the build was skipped. A
/// skip is not an error -- nothing went wrong, cxg simply refuses to hand back
/// an artefact it could not vouch for -- so it does not take the error path,
/// which is reserved for cxg itself failing.
// @comment -- "drives the target project's own build system, which executes that project's build scripts as the invoking user"
// @g.sink Commands.Build -- "executes `cargo build` in the operator-named project directory"
fn run_build_command(cmd: cli::BuildCommand) -> Result<()> {
    use cert_x_gen::build::{self, InstrumentRequest, Manifest};
    use std::io::Write;

    if !cmd.instrument {
        return Err(Error::config(
            "bravos-cxg build needs --instrument: it has no other mode".to_string(),
        ));
    }

    let sanitizers: Vec<String> = cmd
        .sanitizer
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if sanitizers.is_empty() {
        return Err(Error::config(
            "--sanitizer needs at least one sanitizer, e.g. --sanitizer address".to_string(),
        ));
    }

    let manifest = build::instrument(&InstrumentRequest {
        project: cmd.project.clone(),
        bin: cmd.bin.clone(),
        sanitizers,
        out_dir: cmd.out.clone(),
        build_std: cmd.build_std,
    });

    let rendered =
        serde_json::to_string_pretty(&manifest).map_err(|e| Error::Serialization(e.to_string()))?;
    if let Some(ref path) = cmd.manifest {
        std::fs::write(path, format!("{rendered}\n")).map_err(|e| {
            Error::config(format!("cannot write --manifest '{}': {e}", path.display()))
        })?;
    }

    match &manifest {
        Manifest::Instrumented(built) => {
            if cmd.quiet {
                println!("{}", built.binary.display());
            } else {
                println!("{rendered}");
            }
            Ok(())
        }
        Manifest::Skipped(skipped) => {
            if cmd.quiet {
                // Nothing on stdout: `cli://$(bravos-cxg build ... -q)` must not be
                // handed a reason string as if it were a path.
                eprintln!("bravos-cxg build: skipped: {}", skipped.reason);
            } else {
                println!("{rendered}");
            }
            let _ = std::io::stdout().flush();
            std::process::exit(3);
        }
    }
}

/// Resolve the pipeline through the existing cross-platform home override.
fn pentest_home() -> PathBuf {
    cert_x_gen::template::PathResolver::user_config_dir().join("pentest")
}

/// Dispatch for `bravos-cxg pentest …` — shells out to the Python orchestrator installed under
/// ~/.cert-x-gen/pentest/. The orchestrator is a Python module that handles auth capture,
/// codebase ingest, AI generation, browser execution, scope enforcement, and reporting.
#[derive(Debug, Default)]
struct PentestProcess {
    code: i32,
    error: String,
}

async fn run_pentest_command(cmd: cli::PentestCommand) -> Result<()> {
    let result = run_pentest_process(cmd, false).await?;
    if result.code != 0 {
        std::process::exit(result.code);
    }
    Ok(())
}

async fn run_pentest_process(
    cmd: cli::PentestCommand,
    scan_dispatch: bool,
) -> Result<PentestProcess> {
    use std::process::Command as SysCommand;
    let process_log = if scan_dispatch {
        match &cmd.action {
            cli::PentestAction::Run(run) => run
                .probe_inputs
                .session_dir
                .as_ref()
                .map(|dir| dir.join("engine.stderr.log")),
            _ => None,
        }
    } else {
        None
    };
    if !scan_dispatch && matches!(cmd.action, cli::PentestAction::Run(_)) {
        return Err(Error::config(
            "`pentest run` is not part of bravos-cxg: it writes no probe itself. Run reviewed probes with `bravos-cxg scan --scope <target> --templates <dir> --no-author`",
        ));
    }
    let home = pentest_home();

    let source_override = std::env::var_os("CXG_SOURCE").is_some();
    let installer = Installer::new(home.parent().unwrap().to_path_buf(), Bundle::embedded());
    let install_error = |e: anyhow::Error| {
        Error::Config(format!("pentest pipeline: {e:#}. No stale pipeline was launched; check writable home/disk space and retry `bravos-cxg pentest update`."))
    };
    match &cmd.action {
        cli::PentestAction::Status(cli::PentestStatusArgs { json }) => {
            let status = installer.status();
            if *json {
                println!("{}", serde_json::to_string(&status).unwrap());
            } else {
                println!(
                    "Pentest pipeline: {} at {}",
                    status.freshness,
                    home.display()
                );
            }
            return Ok(PentestProcess::default());
        }
        cli::PentestAction::Update(cli::PentestUpdateArgs {
            json,
            from_embedded,
        }) => {
            let result = installer
                .update(false, *from_embedded, source_override)
                .map_err(install_error)?;
            if *json {
                println!("{}", serde_json::to_string(&result).unwrap());
            }
            return Ok(PentestProcess::default());
        }
        cli::PentestAction::Install { force } => {
            // Source discovery is confined to this explicit development action.
            let bundle = match find_pentest_source() {
                Ok(source) => Bundle::source(&source).map_err(install_error)?,
                Err(e) if source_override => return Err(e),
                Err(_) => Bundle::embedded(),
            };
            Installer::new(home.parent().unwrap().to_path_buf(), bundle)
                .update(*force, false, source_override)
                .map_err(install_error)?;
            // Materialization works before Python or pip is installed.
            if let Err(e) = check_pentest_dependencies(&home) {
                eprintln!("{e}");
            }
            return Ok(PentestProcess::default());
        }
        _ => {}
    }
    let _lease = installer
        .execution_lease(source_override)
        .map_err(install_error)?;
    let orchestrator = home.join("cxg_pentest.py");

    // Build argv for the Python orchestrator.
    let mut args: Vec<String> = vec![orchestrator.to_string_lossy().to_string()];
    match cmd.action {
        cli::PentestAction::Install { .. }
        | cli::PentestAction::Update(_)
        | cli::PentestAction::Status(_) => unreachable!(),
        cli::PentestAction::Capabilities => {
            args.push("capabilities".into());
        }
        cli::PentestAction::Auth {
            target,
            profile,
            auth_numbers,
            creds,
            creds_file,
            login_path,
            label,
            verify_url,
            headers,
            tier,
            persona,
            cohort,
            tags,
            target_type,
            app_cmd,
            app_binary,
            auth_sub,
            auth_dir: parent_auth_dir,
        } => match auth_sub {
            // @comment -- "A subcommand routes to auth.py's browser-free CI paths (import/verify) instead of the interactive `auth login` capture. The capture path's --target/--profile are Option at the clap layer (clap derive won't negate a required parent arg for a subcommand — see cli.rs), and the import/verify subcommands carry their own --profile/--target, so the parent-level bindings are simply unused in these two branches."
            Some(cli::AuthSubcommand::Import {
                profile,
                target,
                storage_state,
                label,
                tier,
                persona,
                cohort,
                tags,
                headers,
                auth_dir,
                liveness_path,
                liveness_status,
                service,
                ci,
            }) => {
                args.extend([
                    "auth".into(),
                    "import".into(),
                    "--profile".into(),
                    profile,
                    "--target".into(),
                    target,
                ]);
                // @g.sink #operator_storage_state -- "hands the operator-supplied storage_state source (a path, '-' for stdin, or omitted for the env-var fallback) to auth.py, which resolves and REDACTS it; cxg never reads or echoes the session contents"
                if let Some(s) = storage_state {
                    args.extend(["--storage-state".into(), s]);
                }
                if let Some(l) = label {
                    args.extend(["--label".into(), l]);
                }
                if let Some(t) = tier {
                    args.extend(["--tier".into(), t]);
                }
                if let Some(p) = persona {
                    args.extend(["--persona".into(), p]);
                }
                if let Some(c) = cohort {
                    args.extend(["--cohort".into(), c]);
                }
                for t in tags {
                    args.extend(["--tag".into(), t]);
                }
                for h in headers {
                    args.extend(["--header".into(), h]);
                }
                if let Some(path) = liveness_path {
                    args.extend(["--liveness-path".into(), path]);
                }
                for status in liveness_status {
                    args.extend(["--liveness-status".into(), status.to_string()]);
                }
                if let Some(name) = service {
                    args.extend(["--service".into(), name]);
                }
                if let Some(d) = auth_dir.or(parent_auth_dir) {
                    args.extend(["--auth-dir".into(), d.to_string_lossy().to_string()]);
                }
                if ci {
                    args.push("--ci".into());
                }
            }
            Some(cli::AuthSubcommand::Verify {
                profile,
                target,
                me_path,
                auth_dir,
            }) => {
                args.extend([
                    "auth".into(),
                    "verify".into(),
                    "--profile".into(),
                    profile,
                    "--me-path".into(),
                    me_path,
                ]);
                if let Some(t) = target {
                    args.extend(["--target".into(), t]);
                }
                if let Some(d) = auth_dir.or(parent_auth_dir) {
                    args.extend(["--auth-dir".into(), d.to_string_lossy().to_string()]);
                }
            }
            None => {
                // @comment -- "--target/--profile are Option at the clap layer (see cli.rs: clap derive won't negate a required parent arg for the import/verify subcommands), so the interactive-capture path enforces them here. This reproduces the pre-change 'required argument' guard for bare `bravos-cxg pentest auth` without a subcommand; the happy path is unchanged."
                let (target, profile) = match (target, profile) {
                    (Some(t), Some(p)) => (t, p),
                    _ => {
                        eprintln!(
                            "error: `bravos-cxg pentest auth` (interactive capture) requires --target and --profile"
                        );
                        eprintln!("       (use `bravos-cxg pentest auth import`/`auth verify` for the non-interactive CI paths)");
                        return Err(Error::Config(
                            "missing --target/--profile for auth capture".to_string(),
                        ));
                    }
                };
                args.extend([
                    "auth".into(),
                    "login".into(),
                    "--target".into(),
                    target,
                    "--profile".into(),
                    profile,
                    "--auth-numbers".into(),
                    auth_numbers.to_string(),
                    "--login-path".into(),
                    login_path,
                ]);
                // The outer Python parser starts its REMAINDER at `login`;
                // capture options must follow that positional subcommand.
                if let Some(d) = parent_auth_dir {
                    args.extend(["--auth-dir".into(), d.to_string_lossy().to_string()]);
                }
                if let Some(c) = creds {
                    args.extend(["--creds".into(), c]);
                }
                if let Some(f) = creds_file {
                    args.extend(["--creds-file".into(), f.to_string_lossy().to_string()]);
                }
                if let Some(l) = label {
                    args.extend(["--label".into(), l]);
                }
                if let Some(v) = verify_url {
                    args.extend(["--verify-url".into(), v]);
                }
                for h in headers {
                    args.extend(["--header".into(), h]);
                }
                // @comment -- "Forward the operator identity-metadata flags to the Python orchestrator so tier/persona/cohort/tags reach the auth capture and are persisted with the profile"
                if let Some(t) = tier {
                    args.extend(["--tier".into(), t]);
                }
                if let Some(p) = persona {
                    args.extend(["--persona".into(), p]);
                }
                if let Some(c) = cohort {
                    args.extend(["--cohort".into(), c]);
                }
                for t in tags {
                    args.extend(["--tag".into(), t]);
                }
                // @comment -- "forwards desktop target selection and launch configuration to the Python orchestrator, which owns substrate construction"
                args.push("--target-type".into());
                args.push(target_type);
                // @g.sink #operator_app_cmd -- "hands the operator-supplied launch command to the Python orchestrator, which splits and executes it as a child process; cxg itself never executes it"
                if let Some(v) = app_cmd {
                    args.push("--app-cmd".into());
                    args.push(v);
                }
                if let Some(v) = app_binary {
                    args.push("--app-binary".into());
                    args.push(v);
                }
            }
        },
        cli::PentestAction::AuthList { auth_dir } => {
            args.extend(["auth".into(), "list".into()]);
            if let Some(d) = auth_dir {
                args.extend(["--auth-dir".into(), d.to_string_lossy().to_string()]);
            }
        }
        cli::PentestAction::ScopeInit { output } => {
            args.extend([
                "scope".into(),
                "init".into(),
                "--output".into(),
                output.to_string_lossy().to_string(),
            ]);
        }
        cli::PentestAction::Run(cli::PentestRunArgs {
            probe_inputs:
                cli::ProbeInputs {
                    codebase,
                    auth,
                    scope_file,
                    session_dir,
                    auth_dir,
                    auth_inputs,
                    no_author,
                    // scan writes the verdict records, so the engine is not told.
                    commit: _,
                },
            target,
            interactive_auth,
            auth_profile,
            auth_numbers,
            creds_file,
            template_lang,
            template_dir,
            headed,
            destructive_ok,
            attestation,
            output,
            mitigation_mode,
            me_path,
            skip_health_check,
            insecure_tls,
            proxy,
            client_cert,
            client_key,
            oast,
            oast_interactsh,
            oast_listener,
            oast_listener_dns,
            oast_redirect_location,
            oast_redirect_status,
            oast_dns_rebind_ip,
            target_type,
            app_cmd,
            app_binary,
            host_scan_path,
            attacker_origin,
            allow_raw_socket,
            capture_http,
            allow_grpc,
            grpc_descriptor_set,
            no_grpc_reflection,
            discover_routes,
            no_code_graph,
            enable_chaining,
            template_timeout,
            stall_timeout,
            no_restart,
            ci,
        }) => {
            args.push("pentest".into());
            args.extend(["--codebase".into(), codebase.to_string_lossy().to_string()]);
            // @comment -- "Forwarded only when present. scan supplies it from --scope; a run with no --target is refused by the Python preflight, not here, so this never silently drops a target a live probe needed."
            if let Some(t) = target {
                args.extend(["--target".into(), t]);
            }
            args.extend(["--auth".into(), auth]);
            args.extend(["--interactive-auth".into(), interactive_auth.to_string()]);
            args.extend(["--auth-profile".into(), auth_profile]);
            if let Some(n) = auth_numbers {
                args.extend(["--auth-numbers".into(), n.to_string()]);
            }
            if let Some(f) = creds_file {
                args.extend(["--creds-file".into(), f.to_string_lossy().to_string()]);
            }
            args.extend(["--template-lang".into(), template_lang]);
            if let Some(d) = template_dir {
                args.extend(["--template-dir".into(), d.to_string_lossy().to_string()]);
            }
            if no_author {
                args.push("--no-author".into());
            }
            if headed {
                args.push("--headed".into());
            }
            if let Some(s) = scope_file {
                args.extend(["--scope-file".into(), s.to_string_lossy().to_string()]);
            }
            if destructive_ok {
                args.push("--destructive-ok".into());
            }
            if let Some(a) = attestation {
                args.extend(["--attestation".into(), a]);
            }
            if let Some(s) = session_dir {
                args.extend(["--session-dir".into(), s.to_string_lossy().to_string()]);
            }
            if let Some(o) = output {
                args.extend(["--output".into(), o.to_string_lossy().to_string()]);
            }
            args.extend(["--mitigation-mode".into(), mitigation_mode]);
            args.extend(["--me-path".into(), me_path]);
            if insecure_tls {
                args.push("--insecure-tls".into());
            }
            if let Some(proxy) = proxy {
                args.extend(["--proxy".into(), proxy]);
            }
            if let Some(cert) = client_cert {
                args.extend(["--client-cert".into(), cert.to_string_lossy().to_string()]);
            }
            if let Some(key) = client_key {
                args.extend(["--client-key".into(), key.to_string_lossy().to_string()]);
            }
            if skip_health_check {
                args.push("--skip-health-check".into());
            }
            if let Some(h) = oast {
                args.extend(["--oast".into(), h]);
            }
            // @comment -- "forwards the OAST mode, not a session: which factory in pentest/oast.py builds it (external_session vs interactsh_session) is decided on the Python side, so the two CLIs cannot end up disagreeing about whether a canary is pollable"
            // @g.sink #operator_oast_server -- "hands the operator-supplied interactsh server URL to the Python orchestrator, which registers the session against it; cxg itself opens no connection here"
            // @comment -- "the bare form is forwarded as the flag ALONE, with no argument, because that is precisely what 'use interactsh's defaults' means downstream — passing an empty string as the value would instead register against a server named '' and fail; clap's empty default_missing_value is a marker for this branch, never a value to relay"
            if let Some(server) = oast_interactsh {
                args.push("--oast-interactsh".into());
                if !server.is_empty() {
                    args.push(server);
                }
            }
            // @comment -- "forwards the built-in-listener mode the same way as --oast-interactsh: the bare form is the flag alone (meaning 'bind the docker bridge' downstream), and an empty string as a value would instead be read as an operator address of '' and misparsed, so clap's empty default_missing_value is a branch marker, never a relayed value. pentest/oast_listener.py binds the socket and owns reachability, so the two CLIs cannot disagree about whether this canary is pollable"
            if let Some(bind) = oast_listener {
                args.push("--oast-listener".into());
                if !bind.is_empty() {
                    args.push(bind);
                }
            }
            if oast_listener_dns {
                args.push("--oast-listener-dns".into());
            }
            for (flag, value) in [
                ("--oast-redirect-location", oast_redirect_location),
                ("--oast-redirect-status", oast_redirect_status),
                ("--oast-dns-rebind-ip", oast_dns_rebind_ip),
            ] {
                if let Some(value) = value {
                    args.push(flag.into());
                    args.push(value);
                }
            }
            // @comment -- "forwards desktop target selection and launch configuration to the Python orchestrator, which owns substrate construction"
            args.push("--target-type".into());
            args.push(target_type);
            // @g.sink #operator_app_cmd -- "hands the operator-supplied launch command to the Python orchestrator, which splits and executes it as a child process per identity; cxg itself never executes it"
            if let Some(v) = app_cmd {
                args.push("--app-cmd".into());
                args.push(v);
            }
            if let Some(v) = app_binary {
                args.push("--app-binary".into());
                args.push(v);
            }
            if let Some(v) = host_scan_path {
                args.push("--host-scan-path".into());
                args.push(v);
            }
            // @comment -- "Both are pushed only when set, matching every other boolean here: an absent flag leaves the orchestrator's own default in force rather than this layer restating it, so the two CLIs cannot drift apart on what 'off' means."
            if attacker_origin {
                args.push("--attacker-origin".into());
            }
            if allow_raw_socket {
                args.push("--allow-raw-socket".into());
            }
            if capture_http {
                args.push("--capture-http".into());
            }
            // @comment -- "Pushed only when set, like every other boolean here, so an absent flag leaves the orchestrator's own default in force rather than this layer restating it. --no-grpc-reflection matters most for that rule: reflection defaults ON in the orchestrator, so forwarding a false here would silently disable a default this layer does not own."
            if allow_grpc {
                args.push("--allow-grpc".into());
            }
            if let Some(v) = grpc_descriptor_set {
                args.push("--grpc-descriptor-set".into());
                args.push(v);
            }
            if no_grpc_reflection {
                args.push("--no-grpc-reflection".into());
            }
            if discover_routes {
                args.push("--discover-routes".into());
            }
            if no_code_graph {
                args.push("--no-code-graph".into());
            }
            if enable_chaining {
                args.push("--enable-chaining".into());
            }
            if let Some(path) = auth_inputs {
                args.push("--auth-inputs".into());
                args.push(path.display().to_string());
            }
            // @comment -- "forwards the two dispatch bounds and the recovery opt-out only when the operator actually set them, so an unset flag leaves the orchestrator's own default in force rather than this layer restating it — one default, in one place, that the two CLIs cannot drift apart on"
            if let Some(v) = template_timeout {
                args.push("--template-timeout".into());
                args.push(v.to_string());
            }
            if let Some(v) = stall_timeout {
                args.push("--stall-timeout".into());
                args.push(v.to_string());
            }
            if no_restart {
                args.push("--no-restart".into());
            }
            // @comment -- "forward the CI auth-store redirect and CI-mode selector only when the operator set them, so an unset flag leaves the orchestrator's ~/.cert-x-gen/auth store and warn-on-dead-session default in force. CXG_CI=1 still reaches the orchestrator through the inherited environment even when --ci is absent."
            if let Some(d) = auth_dir {
                args.push("--auth-dir".into());
                args.push(d.to_string_lossy().to_string());
            }
            if ci {
                args.push("--ci".into());
            }
        }
    }

    let python = check_pentest_dependencies(&home)?;
    let mut process = SysCommand::new(&python);
    process.args(&args);
    // The engine prints check marks and warning signs and reads files that are UTF-8. On
    // Windows a redirected stream and an open() with no encoding use the ANSI code page
    // instead, and the first mark printed to the session log crashed the run. UTF-8 mode, on
    // every platform.
    process
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8");
    if scan_dispatch {
        process.arg("--scan-dispatch");
        let log = process_log
            .ok_or_else(|| Error::config("automatic probes require an engine session directory"))?;
        process.stderr(std::fs::File::create(&log)?);
        process.stdin(std::process::Stdio::inherit());
        let status = process
            .status()
            .map_err(|e| Error::Config(format!("failed to spawn python orchestrator: {e}")))?;
        let error = std::fs::read_to_string(log).unwrap_or_default();
        use std::io::Write;
        std::io::stderr().write_all(error.as_bytes())?;
        return Ok(PentestProcess {
            code: status.code().unwrap_or(1),
            error,
        });
    }
    let status = process
        .status()
        .map_err(|e| Error::Config(format!("failed to spawn python orchestrator: {e}")))?;
    Ok(PentestProcess {
        code: status.code().unwrap_or(1),
        error: String::new(),
    })
}

/// Find a usable python3 binary. Tries CXG_PYTHON env var first.
fn which_python() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("CXG_PYTHON") {
        return Ok(PathBuf::from(p));
    }
    for candidate in &["python3", "python"] {
        if std::process::Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
        {
            return Ok(PathBuf::from(candidate));
        }
    }
    Err(Error::Config(
        "python3 not found on PATH (set CXG_PYTHON env var to override)".into(),
    ))
}

/// Check imports before any Python dispatch can contact a target. Never installs deps.
fn check_pentest_dependencies(home: &Path) -> Result<PathBuf> {
    let python = which_python()?;
    let check = std::process::Command::new(&python)
        .args(["-c", "import playwright, yaml"])
        .output();
    if !check.is_ok_and(|out| out.status.success()) {
        return Err(Error::Config(format!(
            "Python dependency check failed for {}. Run: \"{}\" -m pip install -r \"{}\"; then \"{}\" -m playwright install chromium. No target was contacted.",
            python.display(), python.display(), home.join("requirements.txt").display(), python.display()
        )));
    }
    Ok(python)
}

fn find_pentest_source() -> Result<PathBuf> {
    if let Ok(s) = std::env::var("CXG_SOURCE") {
        let p = PathBuf::from(s).join("pentest");
        if p.join("cxg_pentest.py").is_file() {
            return Ok(p);
        }
        return Err(Error::Config(format!(
            "CXG_SOURCE has no pentest bundle at {}",
            p.display()
        )));
    }
    // 1) sibling to current_exe (release install layout)
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            for rel in &["pentest", "../pentest", "../share/cert-x-gen/pentest"] {
                let p = parent.join(rel);
                if p.join("cxg_pentest.py").exists() {
                    return Ok(p);
                }
            }
        }
    }
    // 2) source tree (development): cwd/pentest or ./pentest from cargo's manifest dir
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let cwd_p = cwd.join("pentest");
    if cwd_p.join("cxg_pentest.py").exists() {
        return Ok(cwd_p);
    }
    Err(Error::Config(
        "could not locate pentest source dir. Set CXG_SOURCE=<cxg-repo> to override.".into(),
    ))
}

const SAFE_REASON: &str = "left out by --safe: the kit is tagged dos, resource-exhaustion, \
                           intrusive, destructive, brute-force or exploit";
const PASSIVE_REASON: &str =
    "left out by --passive: the kit is tagged active, probe, intrusive or exploit";

/// A JS kit, or a template in another language that calls the kit endpoint: both run on
/// the kit runtime and are judged by what cxg did for them.
fn is_kit(template: &dyn Template) -> bool {
    template.is_js_probe()
        || cert_x_gen::kit_runtime::kit::is_endpoint_kit(&template.metadata().file_path)
}

/// The kits among the templates a mode left out, each with the reason its record gives.
fn kits_left_out(
    templates: Vec<Box<dyn Template>>,
    reason: &'static str,
) -> impl Iterator<Item = (Box<dyn Template>, &'static str)> {
    templates
        .into_iter()
        .filter(|t| is_kit(t.as_ref()))
        .map(move |t| (t, reason))
}

/// Run a security scan
async fn run_scan(args: cli::ScanArgs, config_path: Option<PathBuf>) -> Result<bool> {
    // Load configuration
    let mut config = if let Some(path) = config_path {
        Config::from_file(path)?
    } else {
        Config::default()
    };

    // Override config with CLI arguments
    apply_scan_args_to_config(&mut config, &args);

    tracing::info!("Starting CERT-X-GEN v{}", env!("CARGO_PKG_VERSION"));
    tracing::info!("Configuration loaded and validated");

    // The scope route has to exist before the engine, because the in-process
    // YAML client takes its proxy from the config the engine is built with.
    let (scope_route, egress_off) = start_scope_route(&args, &mut config).await?;

    // Create CERT-X-GEN engine (template engines are auto-registered)
    let engine = CertXGen::new(config.clone()).await?;

    // Check for direct template file paths in --templates argument
    let (direct_template_paths, filter_ids) = if !args.templates.is_empty() {
        tracing::debug!("Processing --templates argument: {:?}", args.templates);
        separate_template_entries(&args.templates, &config.templates.directories)?
    } else {
        (Vec::new(), Vec::new())
    };

    // Determine loading strategy
    let has_direct_paths = !direct_template_paths.is_empty();
    let has_filter_ids = !filter_ids.is_empty();

    // Load templates based on what user specified
    tracing::info!("Loading templates...");

    let mut discovery_issues = Vec::new();
    let mut selection_error = None;
    let templates: Vec<Box<dyn Template>> = if has_direct_paths {
        // CASE 1: User specified direct file paths - load ONLY those (most efficient)
        tracing::info!(
            "Loading {} template(s) from direct paths",
            direct_template_paths.len()
        );
        let mut direct_templates: Vec<Box<dyn Template>> = Vec::new();

        for path in &direct_template_paths {
            tracing::debug!("Loading template from: {}", path.display());
            match engine.template_loader().load_template(path).await {
                Ok(template) => {
                    tracing::info!(
                        "Loaded template: {} ({}) from {}",
                        template.id(),
                        template.metadata().language,
                        path.display()
                    );
                    direct_templates.push(template);
                }
                Err(e) => {
                    tracing::error!("Failed to load template from {}: {}", path.display(), e);
                    return Err(Error::config(format!(
                        "Failed to load template '{}': {}",
                        path.display(),
                        e
                    )));
                }
            }
        }

        if direct_templates.is_empty() {
            return Err(Error::config(
                "No templates could be loaded from the specified paths.",
            ));
        }

        direct_templates
    } else {
        let mut discovered = engine.load_templates_with_report().await?;
        discovery_issues = discovered.issues;
        if has_filter_ids {
            let mut matched_selectors = HashSet::new();
            discovered.templates.retain(|template| {
                let metadata = template.metadata();
                let mut matched = false;
                for filter_id in &filter_ids {
                    if metadata.id.eq_ignore_ascii_case(filter_id)
                        || metadata.name.eq_ignore_ascii_case(filter_id)
                        || metadata.file_path.to_string_lossy().contains(filter_id)
                        || metadata
                            .file_path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .is_some_and(|s| s.eq_ignore_ascii_case(filter_id))
                    {
                        matched_selectors.insert(filter_id);
                        matched = true;
                    }
                }
                matched
            });
            for filter_id in &filter_ids {
                if !matched_selectors.contains(filter_id) {
                    tracing::warn!("Template not found: {}", filter_id);
                }
            }
            if discovered.templates.is_empty() {
                selection_error = Some(Error::config(format!(
                    "No templates found matching: {:?}. Use 'bravos-cxg template list' to see available templates.",
                    filter_ids
                )));
            }
        }
        discovered.templates
    };

    tracing::info!("Total templates to use: {}", templates.len());

    // Debug: Print all loaded template IDs
    for template in &templates {
        let metadata = template.metadata();
        tracing::debug!(
            "Available template: {} ({})",
            metadata.id,
            metadata.language
        );
    }

    if templates.is_empty() && discovery_issues.is_empty() {
        return Err(selection_error.unwrap_or_else(|| {
            Error::config("No templates loaded. Please add templates to the templates directory.")
        }));
    }
    let no_templates_loaded =
        templates.is_empty() && discovery_issues.iter().any(|issue| issue.error.is_some());

    // Parse targets
    let mut targets = parse_targets(&args)?;
    if targets.is_empty() {
        return Err(Error::config(
            "No scope provided. Use --scope (aliases: --target, --targets, --target-file, --domain, --cidr, etc.).",
        ));
    }
    tracing::info!("Parsed {} targets", targets.len());

    // Expand targets for additional ports
    let mut additional_ports = Vec::new();
    if !args.ports.is_empty() {
        additional_ports = parse_port_entries(&args.ports)?;
        if !additional_ports.is_empty() {
            targets = expand_targets_for_ports(targets, &additional_ports);
            tracing::info!(
                "Expanded to {} targets with additional ports: {:?}",
                targets.len(),
                additional_ports
            );
        }
    }

    let mut top_ports = Vec::new();
    if let Some(count) = args.top_ports {
        top_ports = select_top_ports(count);
        if !top_ports.is_empty() {
            targets = expand_targets_for_ports(targets, &top_ports);
            tracing::info!(
                "Expanded to {} targets with top ports: {:?}",
                targets.len(),
                top_ports
            );
        }
    }

    // Create template filter
    // When we've already done targeted loading (direct paths or filter_ids), skip ID filtering
    let skip_id_filter = has_direct_paths || has_filter_ids;
    let filter = create_template_filter(&args, skip_id_filter)?;

    // Debug: Print filter details
    if !filter.ids.is_empty() {
        tracing::info!("Filtering templates by IDs: {:?}", filter.ids);
    }
    if !filter.tags.is_empty() {
        tracing::info!("Filtering templates by tags: {:?}", filter.tags);
    }
    if !filter.severities.is_empty() {
        tracing::info!("Filtering templates by severities: {:?}", filter.severities);
    }
    if !filter.languages.is_empty() {
        tracing::info!("Filtering templates by languages: {:?}", filter.languages);
    }
    if !filter.exclude_ids.is_empty() {
        tracing::info!("Excluding templates: {:?}", filter.exclude_ids);
    }

    // Create scan job
    let mut job = engine.create_scan_job(targets, templates);
    let templates_before = job.templates.len();
    job.filter_templates(&filter);

    // Apply mode-based template filtering. A kit a mode leaves out still owes its record.
    let mut left_out_kits: Vec<(Box<dyn Template>, &'static str)> = Vec::new();
    if args.safe {
        // Safe mode: Exclude dangerous templates
        let dangerous_tags = [
            "dos",
            "resource-exhaustion",
            "intrusive",
            "destructive",
            "brute-force",
            "exploit",
        ];
        let before_safe = job.templates.len();
        let (kept, left_out): (Vec<_>, Vec<_>) = std::mem::take(&mut job.templates)
            .into_iter()
            .partition(|template| {
                let metadata = template.metadata();
                !dangerous_tags
                    .iter()
                    .any(|tag| metadata.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)))
            });
        job.templates = kept;
        left_out_kits.extend(kits_left_out(left_out, SAFE_REASON));
        let after_safe = job.templates.len();
        if before_safe != after_safe {
            tracing::info!(
                "Safe mode: Excluded {} dangerous templates (DoS, resource-exhaustion, etc.)",
                before_safe - after_safe
            );
        }
    }

    if args.passive {
        // Passive mode: Only include passive templates or exclude active ones
        let active_tags = ["active", "probe", "intrusive", "exploit"];
        let before_passive = job.templates.len();
        let (kept, left_out): (Vec<_>, Vec<_>) = std::mem::take(&mut job.templates)
            .into_iter()
            .partition(|template| {
                let metadata = template.metadata();
                // Include if tagged as passive, exclude if tagged as active
                let has_passive_tag = metadata
                    .tags
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case("passive"));
                let has_active_tag = active_tags
                    .iter()
                    .any(|tag| metadata.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)));
                has_passive_tag || !has_active_tag
            });
        job.templates = kept;
        left_out_kits.extend(kits_left_out(left_out, PASSIVE_REASON));
        let after_passive = job.templates.len();
        if before_passive != after_passive {
            tracing::info!(
                "Passive mode: Excluded {} active probe templates",
                before_passive - after_passive
            );
        }
    }

    let templates_after = job.templates.len();

    tracing::info!(
        "Templates selected: {} (total available: {})",
        templates_after,
        templates_before
    );

    // List selected templates in verbose mode
    if templates_after > 0 && templates_after <= 10 {
        for template in &job.templates {
            tracing::info!(
                "  - {} ({})",
                template.metadata().id,
                template.metadata().language
            );
        }
    }

    if !additional_ports.is_empty() || !top_ports.is_empty() {
        let mut combined = additional_ports.clone();
        combined.extend(top_ports.iter().copied());
        combined.sort_unstable();
        combined.dedup();
        job.context.additional_ports = combined;
        tracing::info!(
            "Adding {} additional ports to scan (custom + top): {:?}",
            job.context.additional_ports.len(),
            job.context.additional_ports
        );
    }

    if let Some(ref override_ports) = args.override_ports {
        let override_ports = parse_ports(override_ports)?;
        job.context.override_ports = Some(override_ports.clone());
        tracing::info!(
            "Overriding template default ports with: {:?}",
            override_ports
        );
    }

    // Apply --context JSON to template execution context
    if let Some(ref context_json) = args.context {
        match serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(context_json) {
            Ok(map) => {
                for (key, value) in map {
                    job.context.variables.insert(key, value);
                }
                tracing::info!(
                    "Injected {} context variables from --context flag",
                    job.context.variables.len()
                );
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to parse --context JSON '{}': {}. Context variables not set.",
                    context_json,
                    e
                );
            }
        }
    }

    apply_probe_input(&args, &mut job.context)?;

    let (probe_templates, scanner_templates): (Vec<_>, Vec<_>) = std::mem::take(&mut job.templates)
        .into_iter()
        .partition(|template| is_kit(template.as_ref()));
    job.templates = scanner_templates;
    let has_probes = !probe_templates.is_empty() || !left_out_kits.is_empty();
    if !has_probes
        && (args.probe_inputs.scope_file.is_some() || args.probe_inputs.auth_inputs.is_some())
    {
        return Err(Error::config(
            "--auth-inputs and --scope-file apply to JS probes; no probe-contract templates were selected",
        ));
    }
    // Scanner templates in every language test as the profiles named here,
    // through CERT_X_GEN_IDENTITIES; JS probes keep reading them as before.
    job.context.auth_profiles = args
        .probe_inputs
        .auth
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    job.context.auth_dir = args.probe_inputs.auth_dir.clone();
    // The route's address, or else the operator's own --proxy: the route is off when one is
    // set, and a code template given no proxy variables would connect to the target directly.
    job.context.egress_proxy = config.network.proxy.clone();

    tracing::info!(
        "Scan job created: {} targets × {} templates = {} total checks",
        job.targets.len(),
        job.templates.len(),
        job.total_work_units()
    );

    // Initialize progress bar
    if let Some(progress) = get_progress().filter(|_| !job.templates.is_empty()) {
        progress.init(job.targets.len(), job.templates.len());
    }

    // Execute scan
    tracing::info!("Starting scan execution...");
    let start = std::time::Instant::now();
    let mut results = if job.templates.is_empty() {
        let mut results = cert_x_gen::types::ScanResults::new(job.id);
        results.statistics.network_requests = Some(0);
        results.complete();
        results
    } else {
        engine.execute_scan(job).await?
    };
    results.add_discovery_issues(discovery_issues);
    let probe_exit = if has_probes {
        for finding in &mut results.findings {
            finding.verdict_source = Some("template-reported".into());
        }
        let code = scan_probes::execute(
            &args,
            probe_templates,
            left_out_kits,
            &mut results,
            scope_route.as_ref().map(|route| route.url()),
        )
        .await?;
        results.complete();
        code
    } else {
        0
    };
    let duration = start.elapsed();
    results.egress = match scope_route {
        Some(route) => {
            route.stop();
            Some(route.report())
        }
        None => egress_off,
    };

    // Finish progress bar
    if let Some(progress) = get_progress() {
        progress.finish();
    }

    tracing::info!("Scan completed in {:.2}s", duration.as_secs_f64());
    tracing::info!("Found {} total findings", results.findings.len());

    // Output results
    let output_manager = OutputManager::new();
    let mut formats: Vec<String> = args
        .output_format
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    if has_probes && !formats.iter().any(|format| format == "json") {
        formats.push("json".into());
    }

    let output_path = PathBuf::from(&args.output);
    output_manager.write_results(&results, &output_path, &formats)?;

    // Print summary
    print_scan_summary(&results);

    if let Some(error) = selection_error {
        return Err(error);
    }

    if probe_exit != 0 {
        use std::io::Write;
        std::io::stdout().flush()?;
        std::process::exit(probe_exit);
    }

    let gate_failed = results.executions.iter().any(|execution| {
        args.fail_on
            .iter()
            .any(|status| status.status() == execution.status)
    });
    if no_templates_loaded && !gate_failed {
        return Err(Error::config(
            "No templates could be loaded from the specified directories.",
        ));
    }
    Ok(gate_failed)
}

/// Apply scan arguments to configuration
fn apply_scan_args_to_config(config: &mut Config, args: &cli::ScanArgs) {
    config.execution.parallel_targets = args.parallel_targets;
    config.execution.parallel_templates = args.parallel_templates;
    config.execution.max_retries = args.retry;
    config.execution.aggressive_mode = args.aggressive;
    config.execution.stealth_mode = args.stealth;

    // Apply mode-specific optimizations
    if args.aggressive {
        // Aggressive mode: Increase concurrency, remove rate limits, increase retries
        config.execution.parallel_targets *= 2;
        config.execution.parallel_templates *= 2;
        config.execution.max_retries *= 2;
        config.network.rate_limit = None; // Remove rate limits
        tracing::info!("Aggressive mode: Increased concurrency and retries, removed rate limits");
    }

    if args.stealth {
        // Stealth mode: Reduce concurrency, enforce rate limits, use browser user agent
        config.execution.parallel_targets = std::cmp::max(1, config.execution.parallel_targets / 3);
        config.execution.parallel_templates =
            std::cmp::max(1, config.execution.parallel_templates / 2);
        // Enforce rate limiting (default to 10 req/s if not set)
        if config.network.rate_limit.is_none() {
            config.network.rate_limit = Some(10);
        }
        // Use browser-like user agent if not already set
        if args.user_agent.is_none() {
            config.network.user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36".to_string();
        }
        tracing::info!(
            "Stealth mode: Reduced concurrency, enforced rate limiting, using browser user agent"
        );
    }

    if args.passive {
        // Passive mode: Minimal concurrency
        config.execution.parallel_targets = std::cmp::max(1, config.execution.parallel_targets / 5);
        config.execution.parallel_templates = 1; // Sequential templates
        tracing::info!("Passive mode: Minimal concurrency, sequential template execution");
    }

    if args.safe {
        // Safe mode: Slightly reduce concurrency, keep rate limiting
        config.execution.parallel_targets =
            std::cmp::max(1, (config.execution.parallel_targets * 3) / 4);
        config.execution.parallel_templates =
            std::cmp::max(1, (config.execution.parallel_templates * 3) / 4);
        // Ensure rate limiting is enabled
        if config.network.rate_limit.is_none() {
            config.network.rate_limit = Some(50);
        }
        tracing::info!("Safe mode: Reduced concurrency, rate limiting enabled");
    }

    // Parse and apply timeout
    match utils::parse_duration(&args.timeout) {
        Ok(duration) => {
            config.network.timeout_secs = duration.as_secs();
            // Also apply to template timeout if reasonable
            if duration.as_secs() > 0 {
                config.templates.timeout_secs = duration.as_secs();
            }
        }
        Err(e) => {
            tracing::warn!(
                "Failed to parse timeout '{}': {}. Using default.",
                args.timeout,
                e
            );
        }
    }

    if let Some(proxy) = &args.proxy {
        config.network.proxy = Some(proxy.clone());
    }

    if let Some(user_agent) = &args.user_agent {
        config.network.user_agent = user_agent.clone();
    }

    config.network.follow_redirects = args.follow_redirects;
    config.network.max_redirects = args.max_redirects;

    if let Some(rate_limit) = args.rate_limit {
        config.network.rate_limit = Some(rate_limit);
    }

    // Apply template directory if specified
    if let Some(template_dir) = &args.template_dir {
        config.templates.directories = vec![template_dir.clone()];
    }

    // Apply custom headers
    if let Some(headers) = &args.header {
        for header in headers {
            if let Some((key, value)) = header.split_once(':') {
                config
                    .network
                    .headers
                    .push((key.trim().to_string(), value.trim().to_string()));
            }
        }
    }

    // Apply cookies for authenticated scans
    if let Some(cookies) = &args.cookie {
        for cookie in cookies {
            if let Some((key, value)) = cookie.split_once('=') {
                config
                    .network
                    .cookies
                    .push((key.trim().to_string(), value.trim().to_string()));
            }
        }
        if !config.network.cookies.is_empty() {
            tracing::info!(
                "Using {} cookie(s) for authenticated scanning",
                config.network.cookies.len()
            );
        }
    }
}

/// Expand targets to create one target per port
/// This enables testing multiple ports on the same host
fn expand_targets_for_ports(targets: Vec<Target>, ports: &[u16]) -> Vec<Target> {
    if ports.is_empty() {
        return targets;
    }

    let mut expanded = Vec::new();

    for target in targets {
        // If target already has a port, keep it and add additional ports
        if target.port.is_some() {
            expanded.push(target.clone());
        }

        // Create a target for each additional port
        for &port in ports {
            // Skip if this port is already the target's port
            if target.port == Some(port) {
                continue;
            }

            let mut new_target = target.clone();
            new_target.port = Some(port);
            expanded.push(new_target);
        }
    }

    expanded
}

/// Move the probe-input flags onto the scan context.
///
/// Every one of these is optional and each is delivered to the template as its
/// own environment variable, absent unless the flag was passed. Paths are
/// validated here and canonicalised, so a template never receives a path that
/// does not resolve or that depends on cxg's working directory -- a probe
/// silently reading nothing is exactly the kind of quiet wrong answer the
/// execution ledger exists to prevent.
fn apply_probe_input(args: &cli::ScanArgs, context: &mut cert_x_gen::types::Context) -> Result<()> {
    if !args.arg.is_empty() {
        context.probe_argv = args.arg.clone();
        tracing::info!(
            "Probe argv: {} argument(s) delivered as CERT_X_GEN_ARGV",
            context.probe_argv.len()
        );
    }

    if let Some(ref path) = args.stdin_file {
        if !path.is_file() {
            return Err(Error::config(format!(
                "--stdin-file '{}' is not a readable file",
                path.display()
            )));
        }
        let resolved = path.canonicalize().unwrap_or_else(|_| path.clone());
        tracing::info!("Probe stdin file: {}", resolved.display());
        context.probe_stdin_file = Some(resolved);
    }

    if let Some(ref path) = args.input {
        if !path.is_dir() {
            return Err(Error::config(format!(
                "--input '{}' is not a directory",
                path.display()
            )));
        }
        let resolved = path.canonicalize().unwrap_or_else(|_| path.clone());
        tracing::info!("Probe input dir: {}", resolved.display());
        context.probe_input_dir = Some(resolved);
    }

    for kv in &args.target_env {
        // Only the FIRST '=' separates key from value, so a value that is
        // itself a k=v list (ASAN_OPTIONS=abort_on_error=1) survives intact.
        let Some((key, value)) = kv.split_once('=') else {
            return Err(Error::config(format!(
                "--target-env '{}' is not KEY=VALUE",
                kv
            )));
        };
        if key.is_empty() {
            return Err(Error::config(format!(
                "--target-env '{}' has an empty key",
                kv
            )));
        }
        context.probe_env.push((key.to_string(), value.to_string()));
    }
    if !context.probe_env.is_empty() {
        tracing::info!(
            "Probe target environment: {} variable(s) delivered as CERT_X_GEN_TARGET_ENV",
            context.probe_env.len()
        );
    }

    context.require_instrumentation = args.require_instrumentation;
    if context.require_instrumentation {
        tracing::info!(
            "Instrumentation preflight enabled: against a cli:// target with no detectable \
             instrumentation, a template whose oracles needed it is skipped rather than \
             reported as no-findings"
        );
    }

    for path in &args.instrumented_manifest {
        let (binary, instrumentation) = read_instrumented_manifest(path)?;
        tracing::info!(
            "Instrumentation provenance for {}: {} (from {})",
            binary,
            instrumentation.join(","),
            path.display()
        );
        context
            .instrumentation_provenance
            .insert(binary, instrumentation);
    }

    Ok(())
}

/// Read one `bravos-cxg build --instrument` manifest into a (binary, instrumentation)
/// pair.
///
/// A manifest recording a **skipped** build is an error rather than a silent
/// no-op. It names a build that did not happen, so a scan that accepted it and
/// carried on would be inspecting some older artefact while the operator
/// believed they had handed over provenance -- and the reason the build was
/// skipped is exactly what they need to see.
fn read_instrumented_manifest(path: &std::path::Path) -> Result<(String, Vec<String>)> {
    use cert_x_gen::build::Manifest;

    let raw = std::fs::read_to_string(path).map_err(|e| {
        Error::config(format!(
            "--instrumented-manifest '{}' is not readable: {e}",
            path.display()
        ))
    })?;
    let manifest: Manifest = serde_json::from_str(&raw).map_err(|e| {
        Error::config(format!(
            "--instrumented-manifest '{}' is not a bravos-cxg build manifest: {e}",
            path.display()
        ))
    })?;

    match manifest {
        Manifest::Instrumented(built) => {
            let binary = built
                .binary
                .canonicalize()
                .unwrap_or_else(|_| built.binary.clone());
            if built.instrumentation.is_empty() {
                return Err(Error::config(format!(
                    "--instrumented-manifest '{}' records no instrumentation for {}",
                    path.display(),
                    built.binary.display()
                )));
            }
            Ok((binary.to_string_lossy().to_string(), built.instrumentation))
        }
        Manifest::Skipped(skipped) => Err(Error::config(format!(
            "--instrumented-manifest '{}' records a build that was SKIPPED ({}); there is no \
             instrumented binary to trust",
            path.display(),
            skipped.reason
        ))),
    }
}

/// Resolve a `cli://` path to its canonical form, falling back to the literal.
///
/// `cli://toy`, `cli://./toy` and `cli:///abs/path/toy` all name the same
/// binary, and without this they would be three distinct targets producing
/// three separate sets of ledger rows for one artifact. A path that does not
/// resolve is kept verbatim, so the operator sees back what they typed --
/// the preflight reports that case as `target-not-found`.
///
/// On Windows the URL form `cli:///C:/build/toy.exe` leaves `/C:/build/toy.exe`, which is read as
/// `C:/build/toy.exe`, and the resolved path is spelled without the `\\?\` prefix
/// `std::fs::canonicalize` adds there, so the target reads back as the operator would write it.
fn canonical_cli_path(path: &str) -> String {
    #[cfg(windows)]
    let path = without_slash_before_drive(path);
    dunce::canonicalize(path)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| path.to_string())
}

/// `/C:/x` as `C:/x`: the slash a `cli:///` URL leaves in front of a Windows drive letter.
#[cfg_attr(not(windows), allow(dead_code))]
fn without_slash_before_drive(path: &str) -> &str {
    let b = path.as_bytes();
    if b.len() >= 3 && (b[0] == b'/' || b[0] == b'\\') && b[1].is_ascii_alphabetic() && b[2] == b':'
    {
        &path[1..]
    } else {
        path
    }
}

/// Parse a single target string (supports host:port format)
fn parse_target_string(target_str: &str) -> Target {
    // Local CLI/binary target: `cli://<path>` or `cli:<path>` carries a
    // filesystem path to a locally-built executable, not a network host. Kept
    // ahead of URL parsing so arbitrary paths (leading slash, no authority)
    // survive into `Target::address`.
    if let Some(rest) = target_str
        .strip_prefix("cli://")
        .or_else(|| target_str.strip_prefix("cli:"))
    {
        return Target::new(canonical_cli_path(rest), Protocol::Cli);
    }

    if let Ok(url) = url::Url::parse(target_str) {
        if let Some(host) = url.host_str() {
            let protocol = match url.scheme().to_lowercase().as_str() {
                "http" => Protocol::Http,
                "https" => Protocol::Https,
                "tcp" => Protocol::Tcp,
                "udp" => Protocol::Udp,
                other => Protocol::Custom(other.to_string()),
            };

            let mut target = Target::new(host, protocol);
            if let Some(port) = url.port() {
                target.port = Some(port);
            }
            return target;
        }
    }

    match utils::parse_target(target_str) {
        Ok((host, port)) => {
            if let Some(port) = port {
                let protocol = match port {
                    80 | 8000 | 8080 => Protocol::Http,
                    443 | 8443 => Protocol::Https,
                    _ => Protocol::Https,
                };
                Target::with_port(host, port, protocol)
            } else {
                Target::new(host, Protocol::Https)
            }
        }
        Err(_) => Target::new(target_str, Protocol::Https),
    }
}

/// Parse targets from CLI scope arguments
/// Start the scope route for a scan with network targets (D7: a run reaches
/// only the hosts declared for it). Returns the route, or, when none runs, the
/// report's `egress` block saying why.
// @comment -- "egress scope for every template: the run's network targets plus --egress-allow hosts are the only ones the route lets through"
async fn start_scope_route(
    args: &cli::ScanArgs,
    config: &mut Config,
) -> Result<(
    Option<cert_x_gen::scope_route::ScopeRoute>,
    Option<serde_json::Value>,
)> {
    // A scope the parser refuses is reported later, where it always was.
    let Ok(targets) = parse_targets(args) else {
        return Ok((None, None));
    };
    let mut declared: Vec<String> = targets
        .iter()
        .filter(|t| t.protocol != Protocol::Cli)
        .map(|t| t.address.clone())
        .collect();
    if declared.is_empty() {
        return Ok((None, None));
    }
    if let Some(proxy) = config.network.proxy.as_ref() {
        tracing::warn!(
            "network.proxy is configured ({proxy}); the scope route is off for this run"
        );
        return Ok((
            None,
            Some(serde_json::json!({
                "route": null,
                "off": "network.proxy is configured, so templates use that proxy and cxg cannot say which hosts they reached",
            })),
        ));
    }
    // A host, or a URL whose host is meant (`https://sso.example.com/login`).
    declared.extend(args.egress_allow.iter().map(|entry| {
        url::Url::parse(entry)
            .ok()
            .filter(|u| u.has_host() && entry.contains("://"))
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| entry.clone())
    }));
    let route = cert_x_gen::scope_route::ScopeRoute::start(&declared).await?;
    tracing::info!("Scope route listening on {}", route.url());
    config.network.proxy = Some(route.url());
    Ok((Some(route), None))
}

fn parse_targets(args: &cli::ScanArgs) -> Result<Vec<Target>> {
    let mut expanded_entries = Vec::new();
    let mut in_progress_files = HashSet::new();

    for entry in &args.scope {
        expand_scope_entry(entry, &mut expanded_entries, &mut in_progress_files)?;
    }

    let mut seen = HashSet::new();
    let mut targets = Vec::new();

    for raw in expanded_entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }

        if !seen.insert(trimmed.to_string()) {
            continue;
        }

        targets.push(parse_target_string(trimmed));
    }

    Ok(targets)
}

fn expand_scope_entry(
    entry: &str,
    acc: &mut Vec<String>,
    file_stack: &mut HashSet<PathBuf>,
) -> Result<()> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    // A `cli:` entry is a filesystem path, not a list and not a file of
    // targets. Taken verbatim before any of the splitting below, so a binary
    // whose path contains a comma is not cut in half, and one that happens to
    // sit next to a readable file is not read as a target list.
    if trimmed.starts_with("cli://")
        || trimmed.starts_with("cli:")
        || trimmed.starts_with("android://")
    {
        acc.push(trimmed.to_string());
        return Ok(());
    }

    // Allow comma-separated lists inside scope values (e.g., from files)
    if trimmed.contains(',') {
        for part in trimmed.split(',') {
            expand_scope_entry(part, acc, file_stack)?;
        }
        return Ok(());
    }

    let (candidate, forced_file) = if let Some(rest) = trimmed.strip_prefix('@') {
        (rest, true)
    } else if let Some(rest) = trimmed.strip_prefix("file://") {
        (rest, true)
    } else if let Some(rest) = trimmed.strip_prefix("file:") {
        (rest, true)
    } else {
        (trimmed, false)
    };

    let path = Path::new(candidate);
    if forced_file || path.exists() {
        if !path.exists() {
            return Err(Error::config(format!(
                "Scope file not found: {}",
                candidate
            )));
        }

        let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());

        if !file_stack.insert(canonical.clone()) {
            return Err(Error::config(format!(
                "Recursive scope file reference detected: {}",
                canonical.display()
            )));
        }

        let content = fs::read_to_string(path).map_err(|e| {
            Error::config(format!("Failed to read scope file '{}': {}", candidate, e))
        })?;

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            expand_scope_entry(line, acc, file_stack)?;
        }

        file_stack.remove(&canonical);
        return Ok(());
    }

    if trimmed.contains('/') && !trimmed.contains("://") {
        if let Ok(addresses) = utils::parse_cidr(trimmed) {
            for ip in addresses {
                acc.push(ip.to_string());
            }
            return Ok(());
        }
    }

    acc.push(trimmed.to_string());
    Ok(())
}

/// Create template filter from CLI arguments
/// When skip_id_filter is true, ID filtering is skipped (used when templates were already loaded by path/ID)
fn create_template_filter(args: &cli::ScanArgs, skip_id_filter: bool) -> Result<TemplateFilter> {
    let mut filter = TemplateFilter::new();

    // Smart template selector entries - skip if we already did targeted loading
    if !skip_id_filter && !args.templates.is_empty() {
        let template_entries = parse_template_entries(&args.templates)?;
        filter.ids.extend(template_entries);
    }

    // Filter by tags
    if let Some(tags) = &args.tags {
        filter.tags = tags.split(',').map(|s| s.trim().to_string()).collect();
    }

    // Filter by severity
    if let Some(severities) = &args.severity {
        filter.severities = severities.iter().map(|s| (*s).into()).collect();
    }

    // Filter by language
    if let Some(languages) = &args.template_language {
        filter.languages = languages.iter().map(|l| (*l).into()).collect();
    }

    // Exclude templates (supports comma-separated patterns)
    if let Some(exclude) = &args.exclude_templates {
        for pattern in exclude.split(',') {
            filter.exclude_ids.push(pattern.trim().to_string());
        }
    }

    // Filter by batch group
    if let Some(bg) = &args.batch_group {
        filter.batch_group = Some(bg.clone());
    }

    Ok(filter)
}

/// Parse port specification string (supports individual ports and ranges)
/// Examples: "80,443,8000-9000" -> [80, 443, 8000, 8001, ..., 9000]
fn parse_ports(port_spec: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();

    for part in port_spec.split(',') {
        let part = part.trim();

        if part.contains('-') {
            // Handle range (e.g., "8000-9000")
            let range_parts: Vec<&str> = part.split('-').collect();
            if range_parts.len() != 2 {
                return Err(Error::config(format!("Invalid port range: {}", part)));
            }

            let start: u16 = range_parts[0]
                .trim()
                .parse()
                .map_err(|_| Error::config(format!("Invalid port number: {}", range_parts[0])))?;
            let end: u16 = range_parts[1]
                .trim()
                .parse()
                .map_err(|_| Error::config(format!("Invalid port number: {}", range_parts[1])))?;

            if start > end {
                return Err(Error::config(format!(
                    "Invalid port range: {} > {}",
                    start, end
                )));
            }

            for port in start..=end {
                ports.push(port);
            }
        } else {
            // Handle single port
            let port: u16 = part
                .parse()
                .map_err(|_| Error::config(format!("Invalid port number: {}", part)))?;
            ports.push(port);
        }
    }

    // Remove duplicates and sort
    ports.sort_unstable();
    ports.dedup();

    Ok(ports)
}

fn parse_port_entries(entries: &[String]) -> Result<Vec<u16>> {
    let mut collected = Vec::new();
    let mut file_stack = HashSet::new();

    for entry in entries {
        expand_port_entry(entry, &mut collected, &mut file_stack)?;
    }

    collected.sort_unstable();
    collected.dedup();
    Ok(collected)
}

fn expand_port_entry(
    entry: &str,
    acc: &mut Vec<u16>,
    file_stack: &mut HashSet<PathBuf>,
) -> Result<()> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    if trimmed.contains(',') {
        for part in trimmed.split(',') {
            expand_port_entry(part, acc, file_stack)?;
        }
        return Ok(());
    }

    let (candidate, forced_file) = if let Some(rest) = trimmed.strip_prefix('@') {
        (rest, true)
    } else if let Some(rest) = trimmed.strip_prefix("file://") {
        (rest, true)
    } else if let Some(rest) = trimmed.strip_prefix("file:") {
        (rest, true)
    } else {
        (trimmed, false)
    };

    let path = Path::new(candidate);
    if forced_file || path.exists() {
        if !path.exists() {
            return Err(Error::config(format!("Port file not found: {}", candidate)));
        }

        let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());

        if !file_stack.insert(canonical.clone()) {
            return Err(Error::config(format!(
                "Recursive port file reference detected: {}",
                canonical.display()
            )));
        }

        let content = fs::read_to_string(path).map_err(|e| {
            Error::config(format!("Failed to read port file '{}': {}", candidate, e))
        })?;

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            expand_port_entry(line, acc, file_stack)?;
        }

        file_stack.remove(&canonical);
        return Ok(());
    }

    acc.extend(parse_ports(trimmed)?);
    Ok(())
}

fn select_top_ports(count: u16) -> Vec<u16> {
    utils::top_ports(count)
}

/// Check if a path is a template source file (actual template, not a list file)
fn is_template_source_file(path: &Path) -> bool {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) => matches!(
            ext.to_ascii_lowercase().as_str(),
            "yaml" | "yml" |  // YAML templates
            "py" |            // Python
            "js" |            // JavaScript
            "rs" |            // Rust
            "c" |             // C
            "cpp" | "cc" | "cxx" | // C++
            "java" |          // Java
            "go" |            // Go
            "rb" |            // Ruby
            "pl" |            // Perl
            "php" |           // PHP
            "sh" | "bash" // Shell
        ),
        None => false,
    }
}

/// Separate template entries into direct file paths and filter IDs
/// Returns (direct_template_paths, filter_ids)
///
/// When a relative path is provided, it will be resolved against the template directories.
fn separate_template_entries(
    entries: &[String],
    template_dirs: &[PathBuf],
) -> Result<(Vec<PathBuf>, Vec<String>)> {
    let mut direct_paths = Vec::new();
    let mut filter_ids = Vec::new();

    tracing::debug!(
        "Separating {} template entries (template_dirs: {:?})",
        entries.len(),
        template_dirs
    );

    for entry in entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Handle comma-separated entries
        if trimmed.contains(',') {
            for part in trimmed.split(',') {
                let (mut paths, mut ids) =
                    separate_template_entries(&[part.to_string()], template_dirs)?;
                direct_paths.append(&mut paths);
                filter_ids.append(&mut ids);
            }
            continue;
        }

        let path = Path::new(trimmed);
        let exists = path.exists();
        let is_file = path.is_file();
        let is_template = is_template_source_file(path);
        let is_abs = path.is_absolute();

        tracing::debug!(
            "Entry '{}': exists={}, is_file={}, is_template={}, is_absolute={}",
            trimmed,
            exists,
            is_file,
            is_template,
            is_abs
        );

        // Check if it's a direct path to a template file (absolute or relative that exists)
        if exists && is_file && is_template {
            tracing::info!("Detected direct template path: {}", trimmed);
            direct_paths.push(path.to_path_buf());
        } else if is_abs && is_template && !exists {
            // Absolute path that looks like a template but doesn't exist - report error
            return Err(Error::config(format!(
                "Template file not found: {}",
                trimmed
            )));
        } else if !is_abs && (trimmed.contains('/') || trimmed.contains('\\')) && is_template {
            // Relative path that looks like a template - try resolving against template directories
            let mut found = false;

            for template_dir in template_dirs {
                let resolved_path = template_dir.join(trimmed);
                tracing::debug!(
                    "Trying to resolve relative path: {} -> {}",
                    trimmed,
                    resolved_path.display()
                );

                if resolved_path.exists() && resolved_path.is_file() {
                    tracing::info!(
                        "Resolved relative template path: {} -> {}",
                        trimmed,
                        resolved_path.display()
                    );
                    direct_paths.push(resolved_path);
                    found = true;
                    break;
                }
            }

            if !found {
                // Couldn't find the template in any directory
                let searched_dirs: Vec<String> = template_dirs
                    .iter()
                    .map(|d| d.display().to_string())
                    .collect();
                return Err(Error::config(format!(
                    "Template file not found: {} (searched in: {})",
                    trimmed,
                    if searched_dirs.is_empty() {
                        "current directory".to_string()
                    } else {
                        searched_dirs.join(", ")
                    }
                )));
            }
        } else {
            // Treat as template ID for filtering
            tracing::debug!("Treating as filter ID: {}", trimmed);
            filter_ids.push(trimmed.to_string());
        }
    }

    tracing::info!(
        "Separated template entries: {} direct paths, {} filter IDs",
        direct_paths.len(),
        filter_ids.len()
    );

    Ok((direct_paths, filter_ids))
}

fn parse_template_entries(entries: &[String]) -> Result<Vec<String>> {
    let mut collected = Vec::new();
    let mut file_stack = HashSet::new();

    for entry in entries {
        expand_template_entry(entry, &mut collected, &mut file_stack)?;
    }

    let mut seen = HashSet::new();
    let mut unique = Vec::new();

    for entry in collected {
        if seen.insert(entry.clone()) {
            unique.push(entry);
        }
    }

    Ok(unique)
}

fn expand_template_entry(
    entry: &str,
    acc: &mut Vec<String>,
    file_stack: &mut HashSet<PathBuf>,
) -> Result<()> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    if trimmed.contains(',') {
        for part in trimmed.split(',') {
            expand_template_entry(part, acc, file_stack)?;
        }
        return Ok(());
    }

    let (candidate, forced_file) = if let Some(rest) = trimmed.strip_prefix('@') {
        (rest, true)
    } else if let Some(rest) = trimmed.strip_prefix("file://") {
        (rest, true)
    } else if let Some(rest) = trimmed.strip_prefix("file:") {
        (rest, true)
    } else {
        (trimmed, false)
    };

    let path = Path::new(candidate);

    if forced_file || (path.exists() && path.is_file() && is_template_list_file(path)) {
        if !path.exists() {
            return Err(Error::config(format!(
                "Template list file not found: {}",
                candidate
            )));
        }

        let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());

        if !file_stack.insert(canonical.clone()) {
            return Err(Error::config(format!(
                "Recursive template file reference detected: {}",
                canonical.display()
            )));
        }

        let content = fs::read_to_string(path).map_err(|e| {
            Error::config(format!(
                "Failed to read template list '{}': {}",
                candidate, e
            ))
        })?;

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            expand_template_entry(line, acc, file_stack)?;
        }

        file_stack.remove(&canonical);
        return Ok(());
    }

    acc.push(trimmed.to_string());
    Ok(())
}

fn is_template_list_file(path: &Path) -> bool {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) => matches!(
            ext.to_ascii_lowercase().as_str(),
            "txt" | "list" | "lst" | "cfg"
        ),
        None => false,
    }
}

/// Run template validation command
async fn run_validate_command(
    path: PathBuf,
    recursive: bool,
    _show_score: bool,
    strict: bool,
    format: String,
    _summary: bool,
    _language: Option<cli::LanguageArg>,
    _min_score: u8,
) -> Result<()> {
    use cert_x_gen::template::validator::{DiagnosticSeverity, TemplateDiagnostic};
    use console::style;
    use std::fs;

    println!("{}", style("═".repeat(80)).dim());
    println!("{}", style("CERT-X-GEN Template Validator").bold().cyan());
    println!("{}", style("═".repeat(80)).dim());
    println!();

    // Create validator
    let validator = cert_x_gen::template::validator::TemplateValidator::new();

    // Collect template files
    let mut template_files = Vec::new();

    if path.is_file() {
        template_files.push(path.clone());
    } else if path.is_dir() {
        if recursive {
            for entry in walkdir::WalkDir::new(&path)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                let entry_path = entry.path();
                if entry_path.is_file() {
                    if let Some(ext) = entry_path.extension() {
                        let ext_str = ext.to_string_lossy();
                        if [
                            "py", "js", "sh", "rb", "pl", "php", "rs", "c", "cpp", "go", "java",
                            "yaml", "yml",
                        ]
                        .contains(&ext_str.as_ref())
                        {
                            template_files.push(entry_path.to_path_buf());
                        }
                    }
                }
            }
        } else if let Ok(entries) = fs::read_dir(&path) {
            for entry in entries.filter_map(|e| e.ok()) {
                let entry_path = entry.path();
                if entry_path.is_file() {
                    if let Some(ext) = entry_path.extension() {
                        let ext_str = ext.to_string_lossy();
                        if [
                            "py", "js", "sh", "rb", "pl", "php", "rs", "c", "cpp", "go", "java",
                            "yaml", "yml",
                        ]
                        .contains(&ext_str.as_ref())
                        {
                            template_files.push(entry_path);
                        }
                    }
                }
            }
        }
    }

    if template_files.is_empty() {
        println!("{}", style("No template files found!").red().bold());
        return Ok(());
    }

    println!(
        "Found {} template(s) to validate",
        style(template_files.len()).cyan().bold()
    );
    println!();

    // Simple validation results
    #[derive(serde::Serialize)]
    struct ValidationResult {
        template_path: String,
        language: Option<TemplateLanguage>,
        passed: bool,
        diagnostics: Vec<TemplateDiagnostic>,
        error: Option<String>,
    }

    // Validate each template
    let mut results = Vec::new();
    let mut passed_count = 0;
    let mut failed_count = 0;

    for template_path in &template_files {
        // Read template content
        let content = match fs::read_to_string(template_path) {
            Ok(c) => c,
            Err(e) => {
                let msg = format!("Failed to read file: {}", e);
                let diag = TemplateDiagnostic {
                    code: "io.read_error".to_string(),
                    message: msg.clone(),
                    severity: DiagnosticSeverity::Error,
                    line: None,
                    column: None,
                };
                let result = ValidationResult {
                    template_path: template_path.display().to_string(),
                    language: None,
                    passed: false,
                    diagnostics: vec![diag],
                    error: Some(msg),
                };
                results.push(result);
                failed_count += 1;
                continue;
            }
        };

        // Determine language from extension
        let language = match template_path.extension().and_then(|e| e.to_str()) {
            Some("py") => TemplateLanguage::Python,
            Some("js") => TemplateLanguage::JavaScript,
            Some("sh") => TemplateLanguage::Shell,
            Some("rb") => TemplateLanguage::Ruby,
            Some("pl") => TemplateLanguage::Perl,
            Some("php") => TemplateLanguage::Php,
            Some("rs") => TemplateLanguage::Rust,
            Some("c") => TemplateLanguage::C,
            Some("cpp") | Some("cc") | Some("cxx") => TemplateLanguage::Cpp,
            Some("go") => TemplateLanguage::Go,
            Some("java") => TemplateLanguage::Java,
            Some("yaml") | Some("yml") => TemplateLanguage::Yaml,
            _ => {
                let msg = "Unknown file extension".to_string();
                let diag = TemplateDiagnostic {
                    code: "template.unknown_extension".to_string(),
                    message: msg.clone(),
                    severity: DiagnosticSeverity::Error,
                    line: None,
                    column: None,
                };
                let result = ValidationResult {
                    template_path: template_path.display().to_string(),
                    language: None,
                    passed: false,
                    diagnostics: vec![diag],
                    error: Some(msg),
                };
                results.push(result);
                failed_count += 1;
                continue;
            }
        };

        // Validate template with structured diagnostics
        let mut diagnostics =
            match validator.validate_with_diagnostics(&content, language, Some(template_path)) {
                Ok(diags) => diags,
                Err(e) => {
                    vec![TemplateDiagnostic {
                        code: "validator.internal_error".to_string(),
                        message: e.to_string(),
                        severity: DiagnosticSeverity::Error,
                        line: None,
                        column: None,
                    }]
                }
            };

        // YAML-specific best-practice: id should match filename stem
        if let TemplateLanguage::Yaml = language {
            if let Ok(yaml_value) = serde_yaml::from_str::<serde_yaml::Value>(&content) {
                if let Some(id_val) = yaml_value.get("id").and_then(|v| v.as_str()) {
                    if let Some(stem) = template_path.file_stem().and_then(|s| s.to_str()) {
                        if id_val != stem {
                            let line = content
                                .lines()
                                .enumerate()
                                .find(|(_, line)| line.contains("id:"))
                                .map(|(idx, _)| idx + 1);

                            diagnostics.push(TemplateDiagnostic {
                                code: "yaml.id_filename_mismatch".to_string(),
                                message: format!(
                                    "YAML template id '{}' does not match filename '{}'. For best results, keep them aligned.",
                                    id_val, stem
                                ),
                                severity: DiagnosticSeverity::Warning,
                                line,
                                column: None,
                            });
                        }
                    }
                }
            }
        }

        let has_error = diagnostics
            .iter()
            .any(|d| matches!(d.severity, DiagnosticSeverity::Error));

        let error_summary = if has_error {
            let messages: Vec<String> = diagnostics
                .iter()
                .filter(|d| matches!(d.severity, DiagnosticSeverity::Error))
                .map(|d| format!("{}: {}", d.code, d.message))
                .collect();
            if messages.is_empty() {
                None
            } else {
                Some(messages.join(" | "))
            }
        } else {
            None
        };

        let result = ValidationResult {
            template_path: template_path.display().to_string(),
            language: Some(language),
            passed: !has_error,
            diagnostics,
            error: error_summary,
        };

        if result.passed {
            passed_count += 1;
        } else {
            failed_count += 1;
        }

        results.push(result);
    }

    // Output results based on format
    match format.as_str() {
        "json" => {
            println!("{}", serde_json::to_string_pretty(&results)?);
        }
        "table" | "text" => {
            for result in &results {
                let filename = PathBuf::from(&result.template_path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .to_string();

                if result.passed {
                    println!("{} {}", style("✓").green().bold(), style(&filename).green());
                } else {
                    println!("{} {}", style("✗").red().bold(), style(&filename).red());
                }

                for diag in &result.diagnostics {
                    let sev_label = match diag.severity {
                        DiagnosticSeverity::Error => style("error").red().bold(),
                        DiagnosticSeverity::Warning => style("warning").yellow().bold(),
                        DiagnosticSeverity::Info => style("info").blue().bold(),
                    };

                    let location = match (diag.line, diag.column) {
                        (Some(line), Some(col)) => format!("{}:{}: ", line, col),
                        (Some(line), None) => format!("{}: ", line),
                        _ => String::new(),
                    };

                    println!(
                        "    [{}] {}{}: {}",
                        sev_label, location, diag.code, diag.message
                    );
                }

                if !result.diagnostics.is_empty() {
                    println!();
                }
            }

            println!();

            // Print summary
            println!("{}", style("═".repeat(80)).dim());
            println!("{}", style("Validation Summary").bold().cyan());
            println!("{}", style("═".repeat(80)).dim());
            println!();
            println!("  Total Templates: {}", style(results.len()).bold());
            println!(
                "  {} {}",
                style("✓").green().bold(),
                style(format!("Passed: {}", passed_count)).green()
            );
            println!(
                "  {} {}",
                style("✗").red().bold(),
                style(format!("Failed: {}", failed_count)).red()
            );
            if !results.is_empty() {
                println!(
                    "  Success Rate: {}%",
                    style(passed_count * 100 / results.len()).bold()
                );
            }
            println!();
        }
        _ => {
            eprintln!("Unknown format: {}", format);
            return Err(Error::Validation(format!("Invalid format: {}", format)));
        }
    }

    // Exit with error if any failed and strict mode
    if strict && failed_count > 0 {
        return Err(Error::Validation(format!(
            "{} template(s) failed validation",
            failed_count
        )));
    }

    Ok(())
}

/// Run template management commands
async fn run_template_command(cmd: cli::TemplateCommand) -> Result<()> {
    use cli::TemplateAction;

    match cmd.action {
        TemplateAction::List {
            language,
            severity,
            tags,
            batch_group,
        } => {
            // Load configuration
            let config = Config::default();

            // Create CERT-X-GEN engine
            let engine = CertXGen::new(config).await?;

            // Load all templates
            let templates = engine.load_templates().await?;

            // Filter templates based on criteria
            let mut filtered_templates = templates;

            if let Some(lang) = language {
                let target_language: cert_x_gen::types::TemplateLanguage = lang.into();
                filtered_templates
                    .retain(|template| template.metadata().language == target_language);
            }

            if let Some(sev) = severity {
                let target_severity: cert_x_gen::types::Severity = sev.into();
                filtered_templates
                    .retain(|template| template.metadata().severity == target_severity);
            }

            if let Some(tag_filter) = tags {
                let target_tags: Vec<String> = tag_filter
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .collect();
                filtered_templates.retain(|template| {
                    target_tags
                        .iter()
                        .any(|tag| template.metadata().tags.contains(tag))
                });
            }

            if let Some(bg) = batch_group {
                filtered_templates.retain(|template| {
                    template
                        .metadata()
                        .batch_group
                        .as_deref()
                        .map(|g| g.eq_ignore_ascii_case(&bg))
                        .unwrap_or(false)
                });
            }

            // Display templates
            println!("Found {} templates:", filtered_templates.len());
            println!();

            for template in filtered_templates {
                let metadata = template.metadata();
                println!("ID: {}", metadata.id);
                println!("Name: {}", metadata.name);
                println!("Language: {:?}", metadata.language);
                println!("Severity: {:?}", metadata.severity);
                println!("Author: {}", metadata.author.name);
                println!("Description: {}", metadata.description);
                println!("Tags: {}", metadata.tags.join(", "));
                println!("File: {}", metadata.file_path.display());
                println!("---");
            }

            Ok(())
        }
        TemplateAction::Validate {
            path,
            recursive,
            json,
        } => {
            // Call the validation function with default parameters
            let format = if json {
                "json".to_string()
            } else {
                "text".to_string()
            };
            run_validate_command(
                path, recursive, false,  // show_score
                true,   // strict
                format, // format
                false,  // summary
                None,   // language
                0,      // min_score
            )
            .await?;
            Ok(())
        }
        TemplateAction::Info { template_id } => {
            // Use the same template loading as search command
            let config = Config::default();
            let engine = CertXGen::new(config).await?;
            let templates = engine.load_templates().await?;

            // Find template by ID (case-insensitive partial match)
            let matching: Vec<_> = templates
                .iter()
                .filter(|t| t.id().to_lowercase().contains(&template_id.to_lowercase()))
                .collect();

            if matching.is_empty() {
                println!("❌ No template found matching: {}", template_id);
                println!("\nTry: bravos-cxg template list");
                return Ok(());
            }

            if matching.len() > 1 {
                println!(
                    "Found {} templates matching '{}':\n",
                    matching.len(),
                    template_id
                );
                for t in &matching {
                    println!("  • {} ({:?})", t.id(), t.metadata().language);
                }
                println!("\nPlease specify a more exact template ID.");
                return Ok(());
            }

            // Show detailed info for the single match
            let template = matching[0];
            let meta = template.metadata();

            println!("\n╔════════════════════════════════════════════════════════════════╗");
            println!("║  Template Information                                          ║");
            println!("╚════════════════════════════════════════════════════════════════╝\n");

            println!("  ID:          {}", template.id());
            println!("  Name:        {}", meta.name);
            println!("  Language:    {:?}", meta.language);
            println!("  Severity:    {:?}", meta.severity);
            println!("  Author:      {}", meta.author.name);
            println!("  Description: {}", meta.description);

            if !meta.tags.is_empty() {
                println!("  Tags:        {}", meta.tags.join(", "));
            }

            if let Some(ref vc) = meta.vuln_class {
                println!("  Vuln Class:  {}", vc);
            }

            if !meta.hypothesis_tags.is_empty() {
                println!("  Hyp. Tags:   {}", meta.hypothesis_tags.join(", "));
            }

            if let Some(ref bg) = meta.batch_group {
                println!("  Batch Group: {}", bg);
            }

            if meta.auto_probe {
                println!("  Auto-Probe:  yes (template can self-acquire missing context)");
            }

            if !meta.context_vars.is_empty() {
                println!("\n  Context Variables:");
                for cv_str in &meta.context_vars {
                    // cv_str format: "name:required" or "name[]:optional"
                    let parts: Vec<&str> = cv_str.splitn(2, ':').collect();
                    let (name, qualifier) = if parts.len() == 2 {
                        (parts[0], parts[1])
                    } else {
                        (cv_str.as_str(), "optional")
                    };
                    let marker = if qualifier == "required" {
                        "✓"
                    } else {
                        "○"
                    };
                    println!("    {} {:<30} [{}]", marker, name, qualifier);
                }
            }

            if !meta.file_path.as_os_str().is_empty() {
                println!("  File:        {}", meta.file_path.display());

                // Show file size
                if let Ok(file_meta) = std::fs::metadata(&meta.file_path) {
                    let size = file_meta.len();
                    if size > 1024 {
                        println!("  Size:        {:.1} KB", size as f64 / 1024.0);
                    } else {
                        println!("  Size:        {} bytes", size);
                    }
                }
            }

            println!();
            Ok(())
        }
        TemplateAction::Create {
            id,
            language,
            name,
            output,
        } => {
            use cli::LanguageArg;

            // Map language to file extension and skeleton name
            let (ext, skeleton_name) = match language {
                LanguageArg::Python => ("py", "python-template-skeleton.py"),
                LanguageArg::Rust => ("rs", "rust-template-skeleton.rs"),
                LanguageArg::C => ("c", "c-template-skeleton.c"),
                LanguageArg::Cpp => ("cpp", "cpp-template-skeleton.cpp"),
                LanguageArg::Java => ("java", "java-template-skeleton.java"),
                LanguageArg::Go => ("go", "go-template-skeleton.go"),
                LanguageArg::JavaScript => ("js", "javascript-template-skeleton.js"),
                LanguageArg::Ruby => ("rb", "ruby-template-skeleton.rb"),
                LanguageArg::Perl => ("pl", "perl-template-skeleton.pl"),
                LanguageArg::Php => ("php", "php-template-skeleton.php"),
                LanguageArg::Shell => ("sh", "shell-template-skeleton.sh"),
                LanguageArg::Yaml => ("yaml", "yaml-template-skeleton.yaml"),
            };

            let skeleton_content = cert_x_gen::template::skeletons::skeleton(skeleton_name)
                .ok_or_else(|| {
                    Error::config(format!("Skeleton template '{}' not found.", skeleton_name))
                })?
                .to_string();

            // Replace placeholders
            let template_name = if name.is_empty() {
                // Convert kebab-case to Title Case
                id.split('-')
                    .map(|word| {
                        let mut chars = word.chars();
                        match chars.next() {
                            Some(c) => c.to_uppercase().chain(chars).collect(),
                            None => String::new(),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                name.clone()
            };

            let content = skeleton_content
                .replace("template-skeleton", &id)
                .replace("Template Skeleton", &template_name);

            // Determine output path
            let output_path = output.join(format!("{}.{}", id, ext));

            // Write template
            std::fs::write(&output_path, &content)
                .map_err(|e| Error::config(format!("Failed to write template: {}", e)))?;

            println!("✅ Created template: {}", output_path.display());
            println!("   Language: {:?}", language);
            println!("   ID: {}", id);
            println!("\nNext steps:");
            println!("   1. Edit the template to add your detection logic");
            println!(
                "   2. Validate: bravos-cxg template validate {}",
                output_path.display()
            );
            println!(
                "   3. Test: bravos-cxg scan --scope <target> --templates {}",
                output_path.display()
            );

            Ok(())
        }
        TemplateAction::Test {
            template,
            target,
            debug: _,
        } => {
            println!("Testing template {} against {}", template.display(), target);
            // TODO: Implement template testing
            Ok(())
        }

        // @comment -- "Prints all template directory paths with existence status"
        TemplateAction::Pwd => {
            use cert_x_gen::template::PathResolver;

            println!("\n📂 Template Directories (priority order):\n");

            let dirs = vec![
                ("Local (project)", PathResolver::local_template_dir()),
                ("User", PathResolver::user_template_dir()),
                ("System", PathResolver::system_template_dir()),
            ];

            for (label, dir) in &dirs {
                let exists = dir.exists();
                let marker = if exists { "✓" } else { "✗" };
                let abs_path = if dir.is_relative() {
                    let stripped = dir.strip_prefix("./").unwrap_or(dir);
                    let joined = std::env::current_dir()
                        .map(|cwd| cwd.join(stripped))
                        .unwrap_or_else(|_| dir.clone());
                    joined.canonicalize().unwrap_or(joined)
                } else {
                    dir.clone()
                };
                println!("  [{}] {:<18} {}", marker, label, abs_path.display());
            }

            println!();
            Ok(())
        }

        // @comment -- "Reads and prints the skeleton scaffold file for a given language"
        TemplateAction::Skeleton { language } => {
            use cli::LanguageArg;

            let skeleton_name = match language {
                LanguageArg::Python => "python-template-skeleton.py",
                LanguageArg::Rust => "rust-template-skeleton.rs",
                LanguageArg::C => "c-template-skeleton.c",
                LanguageArg::Cpp => "cpp-template-skeleton.cpp",
                LanguageArg::Java => "java-template-skeleton.java",
                LanguageArg::Go => "go-template-skeleton.go",
                LanguageArg::JavaScript => "javascript-template-skeleton.js",
                LanguageArg::Ruby => "ruby-template-skeleton.rb",
                LanguageArg::Perl => "perl-template-skeleton.pl",
                LanguageArg::Php => "php-template-skeleton.php",
                LanguageArg::Shell => "shell-template-skeleton.sh",
                LanguageArg::Yaml => "yaml-template-skeleton.yaml",
            };

            let content =
                cert_x_gen::template::skeletons::skeleton(skeleton_name).ok_or_else(|| {
                    Error::config(format!("Skeleton template '{}' not found.", skeleton_name))
                })?;
            println!(
                "📄 Skeleton template for {:?} ({})\n",
                language, skeleton_name
            );
            println!("{}", content);

            Ok(())
        }

        // @comment -- "Copies a researcher-authored template file into the user template directory"
        TemplateAction::Add { file, dest } => {
            use cert_x_gen::template::PathResolver;

            if !file.exists() {
                eprintln!("❌ File not found: {}", file.display());
                return Err(Error::config(format!(
                    "Template file does not exist: {}",
                    file.display()
                )));
            }

            let file_name = file
                .file_name()
                .ok_or_else(|| Error::config("Invalid file path".to_string()))?;

            let user_dir = PathResolver::user_template_dir();
            let target_dir = match &dest {
                Some(sub) => user_dir.join(sub),
                None => user_dir.clone(),
            };

            std::fs::create_dir_all(&target_dir).map_err(|e| {
                Error::config(format!(
                    "Failed to create directory {}: {}",
                    target_dir.display(),
                    e
                ))
            })?;

            let target_path = target_dir.join(file_name);

            if target_path.exists() {
                println!("⚠️  File already exists: {}", target_path.display());
                println!("   Overwriting...");
            }

            std::fs::copy(&file, &target_path).map_err(|e| {
                Error::config(format!(
                    "Failed to copy {} → {}: {}",
                    file.display(),
                    target_path.display(),
                    e
                ))
            })?;

            println!("✅ Template added: {}", target_path.display());
            println!("   Source: {}", file.display());
            println!("\nNext steps:");
            println!(
                "   1. Validate: bravos-cxg template validate {}",
                target_path.display()
            );
            println!("   2. List:     bravos-cxg template list");

            Ok(())
        }
    }
}

/// Run configuration commands
fn run_config_command(cmd: cli::ConfigCommand) -> Result<()> {
    use cli::ConfigAction;

    match cmd.action {
        ConfigAction::Generate { output, format: _ } => {
            let config = Config::default();
            config.save(&output)?;
            println!("Configuration generated: {}", output.display());
            Ok(())
        }
        ConfigAction::Validate { config } => {
            // `from_file_reporting_obsolete` prints the detail for each obsolete
            // section; a file carrying one must not come back as simply valid.
            let (cfg, obsolete) = Config::from_file_reporting_obsolete(&config)?;
            cfg.validate()?;

            if obsolete.is_empty() {
                println!("Configuration is valid");
            } else {
                println!(
                    "Configuration is loadable, but contains {} obsolete section(s) with no \
                     effect: {}. See the warning above; remove them.",
                    obsolete.len(),
                    obsolete.join(", ")
                );
            }
            Ok(())
        }
        ConfigAction::Show => {
            let config = Config::default();
            let yaml =
                serde_yaml::to_string(&config).map_err(|e| Error::Serialization(e.to_string()))?;
            println!("{}", yaml);
            Ok(())
        }
    }
}

/// Print version information
fn print_version() {
    println!("CERT-X-GEN v{}", env!("CARGO_PKG_VERSION"));
    println!("Advanced Multi-Language Security Scanning Engine");
    println!();
    println!("Build Information:");
    println!("  Version: {}", env!("CARGO_PKG_VERSION"));
    println!(
        "  Target:  {}-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    println!();
    println!("Links:");
    println!("  Repository:    https://github.com/Bugb-Technologies/cert-x-gen");
    println!("  Documentation: https://docs.bugb.io/cxg/");
    println!("  Issues:        https://github.com/Bugb-Technologies/cert-x-gen/issues");
}

/// Print scan summary
fn print_scan_summary(results: &cert_x_gen::types::ScanResults) {
    use console::{style, Term};

    let _term = Term::stdout();

    println!();
    println!("{}", style("═".repeat(80)).dim());
    println!("{}", style("Scan Summary").bold().cyan());
    println!("{}", style("═".repeat(80)).dim());
    println!();

    println!("  Scan ID: {}", style(&results.scan_id).yellow());
    println!(
        "  Duration: {:.2}s",
        results.statistics.duration.as_secs_f64()
    );
    println!("  Targets Scanned: {}", results.statistics.targets_scanned);
    println!(
        "  Templates Executed: {}",
        results.statistics.templates_executed
    );
    println!();

    println!("{}", style("Findings by Severity:").bold());

    let critical = results
        .statistics
        .findings_by_severity
        .get(&cert_x_gen::types::Severity::Critical)
        .unwrap_or(&0);
    let high = results
        .statistics
        .findings_by_severity
        .get(&cert_x_gen::types::Severity::High)
        .unwrap_or(&0);
    let medium = results
        .statistics
        .findings_by_severity
        .get(&cert_x_gen::types::Severity::Medium)
        .unwrap_or(&0);
    let low = results
        .statistics
        .findings_by_severity
        .get(&cert_x_gen::types::Severity::Low)
        .unwrap_or(&0);
    let info = results
        .statistics
        .findings_by_severity
        .get(&cert_x_gen::types::Severity::Info)
        .unwrap_or(&0);

    println!(
        "  {} {}",
        style("CRITICAL:").red().bold(),
        style(critical).red().bold()
    );
    println!("  {} {}", style("HIGH:    ").red(), style(high).red());
    println!(
        "  {} {}",
        style("MEDIUM:  ").yellow(),
        style(medium).yellow()
    );
    println!("  {} {}", style("LOW:     ").blue(), style(low).blue());
    println!("  {} {}", style("INFO:    ").cyan(), style(info).cyan());
    println!();

    println!(
        "  {} {}",
        style("TOTAL:").bold(),
        style(results.findings.len()).bold()
    );
    println!();

    print_execution_ledger(results);

    println!("{}", style("═".repeat(80)).dim());
}

/// Rows of the execution ledger printed under the summary before it is elided.
const LEDGER_ROW_LIMIT: usize = 25;

fn execution_verdict_source(record: &cert_x_gen::types::ExecutionRecord) -> &'static str {
    if record.declared_by_template {
        "template-declared"
    } else if record
        .detail
        .as_deref()
        .is_some_and(|detail| detail.starts_with("engine-adjudicated:"))
    {
        "engine-adjudicated"
    } else {
        "cxg-inferred"
    }
}

/// Print the per-(template, target) execution ledger.
///
/// Findings tell you what was confirmed. This tells you what was *refuted*,
/// *skipped* or *errored* -- distinctions a scan reporting zero findings
/// otherwise cannot express. The full ledger is always in the JSON output;
/// the terminal shows counts plus a bounded sample of the rows.
fn print_execution_ledger(results: &cert_x_gen::types::ScanResults) {
    use cert_x_gen::types::ExecutionStatus;
    use console::style;

    if results.executions.is_empty() {
        return;
    }

    println!("{}", style("Execution Status:").bold());
    for status in ExecutionStatus::ALL {
        let count = results
            .executions
            .iter()
            .filter(|e| e.status == status)
            .count();
        let declared = results
            .executions
            .iter()
            .filter(|e| e.status == status && e.declared_by_template)
            .count();
        let engine = results
            .executions
            .iter()
            .filter(|e| e.status == status && execution_verdict_source(e) == "engine-adjudicated")
            .count();
        let mut value = format!(
            "{} ({} declared, {} inferred)",
            count,
            declared,
            count - declared - engine
        );
        if engine > 0 {
            value.pop();
            value.push_str(&format!(", {} engine-adjudicated)", engine));
        }
        let label = format!("{}:", status.to_string().to_uppercase());
        let styled = match status {
            ExecutionStatus::Confirmed => style(format!("{:<11}{}", label, value)).red(),
            ExecutionStatus::Refuted => style(format!("{:<11}{}", label, value)).green(),
            ExecutionStatus::Skipped => style(format!("{:<11}{}", label, value)).yellow(),
            ExecutionStatus::Errored | ExecutionStatus::TimedOut => {
                style(format!("{:<11}{}", label, value)).magenta()
            }
        };
        println!("  {}", styled);
    }
    println!();

    for e in results.executions.iter().take(LEDGER_ROW_LIMIT) {
        println!(
            "  {:<10} {} → {}{}{}",
            style(e.status.to_string()).bold(),
            e.template_id,
            e.target,
            e.detail
                .as_ref()
                .map(|d| format!("  [{}]", d))
                .unwrap_or_default(),
            style(format!("  ({})", execution_verdict_source(e))).dim()
        );
    }
    if results.executions.len() > LEDGER_ROW_LIMIT {
        println!(
            "  {}",
            style(format!(
                "… and {} more execution(s); the full ledger is in the JSON output",
                results.executions.len() - LEDGER_ROW_LIMIT
            ))
            .dim()
        );
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_adjudication_is_not_labelled_as_scanner_inference() {
        let mut record: cert_x_gen::types::ExecutionRecord =
            serde_json::from_value(serde_json::json!({
                "target": "127.0.0.1", "template_id": "probe", "status": "confirmed", "findings": 1,
                "detail": "engine-adjudicated: engine-confirmed finding"
            }))
            .unwrap();
        assert_eq!(execution_verdict_source(&record), "engine-adjudicated");
        record.detail = None;
        assert_eq!(execution_verdict_source(&record), "cxg-inferred");
        record.declared_by_template = true;
        assert_eq!(execution_verdict_source(&record), "template-declared");
    }

    #[test]
    fn parse_target_string_accepts_cli_scheme_with_authority() {
        let target = parse_target_string("cli:///opt/build/toy");
        assert_eq!(target.protocol, Protocol::Cli);
        assert_eq!(target.address, "/opt/build/toy");
        assert_eq!(target.port, None);
    }

    #[test]
    fn a_slash_before_a_windows_drive_letter_is_dropped() {
        assert_eq!(
            without_slash_before_drive("/C:/build/toy.exe"),
            "C:/build/toy.exe"
        );
        assert_eq!(without_slash_before_drive("\\d:\\toy.exe"), "d:\\toy.exe");
        assert_eq!(without_slash_before_drive("C:\\toy.exe"), "C:\\toy.exe");
        assert_eq!(
            without_slash_before_drive("/opt/build/toy"),
            "/opt/build/toy"
        );
        assert_eq!(without_slash_before_drive("/C"), "/C");
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_cli_target_reads_back_without_the_verbatim_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("toy.exe");
        std::fs::write(&exe, b"").unwrap();
        let plain = dunce::canonicalize(&exe)
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(!plain.starts_with(r"\\?\"), "{plain}");
        let url = format!("cli:///{}", plain.replace('\\', "/"));
        for spelled in [format!("cli://{plain}"), url] {
            let target = parse_target_string(&spelled);
            assert_eq!(target.protocol, Protocol::Cli);
            assert_eq!(target.address, plain, "{spelled}");
        }
    }

    #[test]
    fn parse_target_string_accepts_bare_cli_scheme() {
        let target = parse_target_string("cli:/opt/build/toy");
        assert_eq!(target.protocol, Protocol::Cli);
        assert_eq!(target.address, "/opt/build/toy");
    }

    fn scan_args(extra: &[&str]) -> cli::ScanArgs {
        let mut argv = vec!["scan"];
        argv.extend_from_slice(extra);
        <cli::ScanArgs as clap::Parser>::parse_from(argv)
    }

    /// A probe argument must be able to be the target's own flag, which means
    /// clap has to stop treating a hyphen-leading value as a flag of its own.
    #[test]
    fn probe_arguments_accept_hyphen_leading_values() {
        let args = scan_args(&["--arg", "--label", "--arg", "AAAA"]);
        assert_eq!(args.arg, vec!["--label", "AAAA"]);

        let mut context = cert_x_gen::types::Context::default();
        apply_probe_input(&args, &mut context).unwrap();
        assert_eq!(context.probe_argv, vec!["--label", "AAAA"]);
    }

    /// Only the first '=' separates key from value, so a sanitizer option list
    /// (which is itself k=v) survives intact.
    #[test]
    fn target_env_splits_on_the_first_equals_only() {
        let args = scan_args(&["--target-env", "ASAN_OPTIONS=abort_on_error=1"]);
        let mut context = cert_x_gen::types::Context::default();
        apply_probe_input(&args, &mut context).unwrap();
        assert_eq!(
            context.probe_env,
            vec![("ASAN_OPTIONS".to_string(), "abort_on_error=1".to_string())]
        );
    }

    #[test]
    fn target_env_without_an_equals_is_an_error_not_a_silent_drop() {
        let args = scan_args(&["--target-env", "NOEQUALS"]);
        let mut context = cert_x_gen::types::Context::default();
        let err = apply_probe_input(&args, &mut context)
            .unwrap_err()
            .to_string();
        assert!(err.contains("NOEQUALS"), "error was {err}");
    }

    #[test]
    fn a_missing_stdin_file_is_rejected_before_the_scan_starts() {
        let args = scan_args(&["--stdin-file", "/definitely/not/here.bin"]);
        let mut context = cert_x_gen::types::Context::default();
        let err = apply_probe_input(&args, &mut context)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a readable file"), "error was {err}");
    }

    #[test]
    fn an_input_path_that_is_not_a_directory_is_rejected() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let args = scan_args(&["--input", file.path().to_str().unwrap()]);
        let mut context = cert_x_gen::types::Context::default();
        let err = apply_probe_input(&args, &mut context)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a directory"), "error was {err}");
    }

    /// Probe paths are canonicalised so the template never depends on cxg's
    /// working directory to resolve them.
    #[test]
    fn probe_paths_are_canonicalised() {
        let dir = tempfile::tempdir().unwrap();
        let stdin_file = dir.path().join("case.bin");
        std::fs::write(&stdin_file, b"probe").unwrap();
        let indirect = dir.path().join(".").join("case.bin");

        let args = scan_args(&["--stdin-file", indirect.to_str().unwrap()]);
        let mut context = cert_x_gen::types::Context::default();
        apply_probe_input(&args, &mut context).unwrap();

        assert_eq!(
            context.probe_stdin_file.unwrap(),
            stdin_file.canonicalize().unwrap()
        );
    }

    /// With no probe flags the context is untouched, which is what keeps a
    /// network scan's template environment byte-identical to before.
    #[test]
    fn no_probe_flags_leaves_the_context_empty() {
        let args = scan_args(&[]);
        let mut context = cert_x_gen::types::Context::default();
        apply_probe_input(&args, &mut context).unwrap();

        assert!(context.probe_argv.is_empty());
        assert!(context.probe_stdin_file.is_none());
        assert!(context.probe_input_dir.is_none());
        assert!(context.probe_env.is_empty());
    }

    /// A1: three spellings of one binary must be one target, not three.
    #[test]
    fn cli_target_paths_are_canonicalised_so_spellings_deduplicate() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("toy");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        // dunce, as `canonical_cli_path` does: on Windows the target is spelled without the
        // `\\?\` prefix std's canonicalize adds, the way the operator would write it.
        let canonical = dunce::canonicalize(&bin)
            .unwrap()
            .to_string_lossy()
            .to_string();

        let dotted = dir.path().join(".").join("toy");
        for spelling in [
            format!("cli://{}", bin.display()),
            format!("cli:{}", bin.display()),
            format!("cli://{}", dotted.display()),
        ] {
            let target = parse_target_string(&spelling);
            assert_eq!(target.protocol, Protocol::Cli);
            assert_eq!(
                target.address, canonical,
                "spelling {spelling} did not canonicalise"
            );
        }
    }

    /// A path that does not resolve is kept verbatim, so the operator sees
    /// back what they typed rather than a rewritten guess.
    #[test]
    fn an_unresolvable_cli_path_is_kept_verbatim() {
        let target = parse_target_string("cli:///definitely/not/here");
        assert_eq!(target.address, "/definitely/not/here");
    }

    /// A2: a `cli:` scope entry is a path, not a comma list and not a file of
    /// targets, so none of the scope splitting may touch it.
    #[test]
    fn a_cli_scope_entry_with_a_comma_is_not_split_in_half() {
        let mut acc = Vec::new();
        let mut stack = HashSet::new();
        expand_scope_entry("cli:///opt/my,build/toy", &mut acc, &mut stack).unwrap();
        assert_eq!(acc, vec!["cli:///opt/my,build/toy".to_string()]);
    }

    /// ...and a `cli:` entry that happens to name a readable file is still a
    /// target, not a list of targets to read.
    #[test]
    fn a_cli_scope_entry_is_never_read_as_a_target_file() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("toy");
        std::fs::write(&bin, b"example.com\nother.example\n").unwrap();

        let mut acc = Vec::new();
        let mut stack = HashSet::new();
        let entry = format!("cli://{}", bin.display());
        expand_scope_entry(&entry, &mut acc, &mut stack).unwrap();
        assert_eq!(acc, vec![entry]);
    }

    /// The exemption is narrow: ordinary scope entries still split.
    #[test]
    fn ordinary_scope_entries_still_split_on_commas() {
        let mut acc = Vec::new();
        let mut stack = HashSet::new();
        expand_scope_entry("example.com,other.example", &mut acc, &mut stack).unwrap();
        assert_eq!(acc, vec!["example.com", "other.example"]);
    }

    #[test]
    fn parse_target_string_leaves_network_targets_alone() {
        let target = parse_target_string("https://example.com:8443");
        assert_eq!(target.protocol, Protocol::Https);
        assert_eq!(target.address, "example.com");
        assert_eq!(target.port, Some(8443));
    }
}
