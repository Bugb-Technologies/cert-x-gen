//! CXG MCP server: four jobs for GuardLink, Bravos and the developer's agent.
//!
//! - `cxg_capabilities`: what this build supports (contract version, languages
//!   and installed runtimes, target kinds, verdicts, template headers and
//!   environment, auth providers, scan flags).
//! - `cxg_template_validate`: static validation of template source or a file.
//! - `cxg_run`: run reviewed template files against a declared target. The
//!   run goes through the same `bravos-cxg scan` the CLI runs, so the scope route,
//!   identities and verdict ledger are identical.
//! - `cxg_result`: read a run's result back by its id.
//!
//! The server writes no template, downloads nothing and calls no model.

use crate::template::PathResolver;
use crate::types::TemplateLanguage;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::*;
use rmcp::{tool, tool_handler, tool_router, ServerHandler};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

// ─── Request types ───────────────────────────────────────────────────────────

/// Parameters for `cxg_capabilities`.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct CapabilitiesRequest {}

/// Parameters for `cxg_template_validate`. Give `path`, or `code` with `language`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct TemplateValidateRequest {
    /// A template file or directory to validate (runs `bravos-cxg template validate --json`)
    pub path: Option<String>,
    /// Template source code to validate
    pub code: Option<String>,
    /// Language of `code`: yaml, python, javascript, shell, go, rust, ruby, perl, php, java, c, cpp
    pub language: Option<String>,
    /// Optional filename for `code` (helps detect language mismatches)
    pub filename: Option<String>,
}

/// Parameters for `cxg_run`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct RunRequest {
    /// The target the person declared for this run: a URL, host, host:port or cli:///path
    pub target: String,
    /// Template files to run (paths). Only these run.
    pub templates: Vec<String>,
    /// Saved `bravos-cxg auth` profiles the templates may test as
    pub auth: Option<Vec<String>>,
    /// Profile store directory (default ~/.cert-x-gen/auth)
    pub auth_dir: Option<String>,
    /// Other hosts the person declared for this run (for example the target's sign-in service)
    pub egress_allow: Option<Vec<String>>,
    /// JSON object of `--context` values for parameterised templates
    pub context: Option<Value>,
    /// Per-template timeout in seconds (default 30)
    pub timeout_secs: Option<u64>,
}

/// Parameters for `cxg_result`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ResultRequest {
    /// The `run_id` cxg_run returned
    pub run_id: String,
    /// Return the whole report instead of the summary
    pub full: Option<bool>,
}

#[derive(Debug, Serialize)]
struct DiagnosticEntry {
    severity: String,
    code: String,
    message: String,
    line: Option<usize>,
    column: Option<usize>,
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn runs_dir() -> PathBuf {
    PathResolver::user_config_dir().join("mcp-runs")
}

/// A run id is a UUID this server minted, so it can never name a path outside
/// the runs directory.
fn run_dir(run_id: &str) -> Result<PathBuf, ErrorData> {
    let id = uuid::Uuid::parse_str(run_id)
        .map_err(|_| ErrorData::invalid_params("run_id is not one this server issued", None))?;
    Ok(runs_dir().join(id.to_string()))
}

fn parse_language(s: &str) -> Option<TemplateLanguage> {
    match s.to_lowercase().as_str() {
        "yaml" | "yml" => Some(TemplateLanguage::Yaml),
        "python" | "py" => Some(TemplateLanguage::Python),
        "javascript" | "js" => Some(TemplateLanguage::JavaScript),
        "rust" | "rs" => Some(TemplateLanguage::Rust),
        "shell" | "sh" | "bash" => Some(TemplateLanguage::Shell),
        "c" => Some(TemplateLanguage::C),
        "cpp" | "c++" => Some(TemplateLanguage::Cpp),
        "java" => Some(TemplateLanguage::Java),
        "go" | "golang" => Some(TemplateLanguage::Go),
        "ruby" | "rb" => Some(TemplateLanguage::Ruby),
        "perl" | "pl" => Some(TemplateLanguage::Perl),
        "php" => Some(TemplateLanguage::Php),
        _ => None,
    }
}

fn text(value: &Value) -> CallToolResult {
    CallToolResult::success(vec![Content::text(
        serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string()),
    )])
}

/// Run this same binary with `args`, returning (exit code, stdout, stderr).
// @comment -- "the MCP server runs cxg's own CLI as a child, so a tool call gets exactly the CLI's scope route, identity handling and verdict ledger; arguments are passed as a vector, never through a shell"
async fn cxg(args: &[String]) -> Result<(i32, String, String), ErrorData> {
    let exe = std::env::current_exe().map_err(|e| {
        ErrorData::internal_error(format!("cannot find the bravos-cxg binary: {e}"), None)
    })?;
    let output = tokio::process::Command::new(exe)
        .args(["--disable-update-check", "--no-color"])
        .args(args)
        .env("CXG_NO_BANNER", "1")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| ErrorData::internal_error(format!("bravos-cxg did not start: {e}"), None))?;
    Ok((
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

/// The first JSON value in `text` (cxg may print a line before it).
fn first_json(text: &str) -> Option<Value> {
    let start = text.find(['{', '['])?;
    serde_json::from_str(&text[start..]).ok()
}

/// What an agent needs from a report: each verdict, the findings, what the
/// run touched and anything that went wrong.
fn summary(run_id: &str, report: &Value) -> Value {
    let executions: Vec<Value> = report["executions"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|r| {
                    json!({
                        "template": r["template_id"], "target": r["target"],
                        "status": r["status"], "detail": r["detail"], "findings": r["findings"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let findings: Vec<Value> = report["findings"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|f| {
                    json!({
                        "template": f["template_id"], "target": f["target"],
                        "severity": f["severity"], "title": f["title"],
                        "description": f["description"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "run_id": run_id,
        "executions": executions,
        "findings": findings,
        "egress": report.get("egress").cloned().unwrap_or(Value::Null),
        "errors": report["errors"],
        "note": "confirmed means the template proved the issue; refuted means it ran and found it held; skipped, errored and timed-out mean it could not test.",
    })
}

// ─── MCP Server ──────────────────────────────────────────────────────────────

/// bravos-cxg MCP server.
#[derive(Debug, Clone)]
pub struct CxgMcpServer {
    tool_router: ToolRouter<Self>,
}

impl Default for CxgMcpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl CxgMcpServer {
    /// Create the server with its four tools.
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }
}

#[tool_router]
impl CxgMcpServer {
    #[tool(
        description = "What this bravos-cxg build supports: template contract version, the 12 languages and whether each runtime is installed, target kinds, verdicts and which mean 'could not test', template headers and environment, auth providers and scan flags, and what each kind of target proves (kit_runtime.what_each_kind_proves: web app, callback, WebSocket, SSE, gRPC, raw socket, DNS, SSH, program, smart contract, desktop or Android app, LLM feature). Read this before deciding a threat cannot be tested, instead of guessing."
    )]
    async fn cxg_capabilities(
        &self,
        Parameters(_req): Parameters<CapabilitiesRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let (code, stdout, stderr) = cxg(&["capabilities".into(), "--json".into()]).await?;
        let report = first_json(&stdout).ok_or_else(|| {
            ErrorData::internal_error(format!("capabilities failed (exit {code}): {stderr}"), None)
        })?;
        Ok(text(&report))
    }

    #[tool(
        description = "Validate a template statically: give `path` (a file or directory) or `code` with `language`. Returns diagnostics. Validation is not execution and proves nothing about the target."
    )]
    async fn cxg_template_validate(
        &self,
        Parameters(req): Parameters<TemplateValidateRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Some(path) = req.path {
            let (code, stdout, stderr) = cxg(&[
                "template".into(),
                "validate".into(),
                path,
                "--recursive".into(),
                "--json".into(),
            ])
            .await?;
            let report = first_json(&stdout).unwrap_or_else(
                || json!({"valid": false, "exit_code": code, "stderr": stderr.chars().take(4000).collect::<String>()}),
            );
            return Ok(text(&report));
        }
        use crate::template::validator::{DiagnosticSeverity, TemplateValidator};
        let (Some(code), Some(language)) = (req.code, req.language) else {
            return Err(ErrorData::invalid_params(
                "give `path`, or `code` with `language`",
                None,
            ));
        };
        let language = parse_language(&language).ok_or_else(|| {
            ErrorData::invalid_params(
                format!("Unknown language '{language}'. Supported: yaml, python, javascript, shell, go, rust, ruby, perl, php, java, c, cpp"),
                None,
            )
        })?;
        let filename = req.filename.as_deref().map(Path::new);
        let diagnostics = TemplateValidator::new()
            .validate_with_diagnostics(&code, language, filename)
            .map_err(|e| ErrorData::internal_error(format!("Validation failed: {e}"), None))?;
        let entries: Vec<DiagnosticEntry> = diagnostics
            .iter()
            .map(|d| DiagnosticEntry {
                severity: match d.severity {
                    DiagnosticSeverity::Error => "error",
                    DiagnosticSeverity::Warning => "warning",
                    DiagnosticSeverity::Info => "info",
                }
                .to_string(),
                code: d.code.clone(),
                message: d.message.clone(),
                line: d.line,
                column: d.column,
            })
            .collect();
        let errors = entries.iter().filter(|d| d.severity == "error").count();
        let warnings = entries.iter().filter(|d| d.severity == "warning").count();
        Ok(text(&json!({
            "valid": errors == 0, "errors": errors, "warnings": warnings, "diagnostics": entries,
        })))
    }

    #[tool(
        description = "Run reviewed template files against the target the person declared for this run, exactly as `bravos-cxg scan` does: templates reach only the declared hosts (plus egress_allow), test as the given bravos-cxg auth profiles, and each gets a verdict (confirmed, refuted, or could not test with a reason). Returns a run_id and a summary; read it again with cxg_result."
    )]
    async fn cxg_run(
        &self,
        Parameters(req): Parameters<RunRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        if req.templates.is_empty() {
            return Err(ErrorData::invalid_params(
                "name at least one template file",
                None,
            ));
        }
        for t in &req.templates {
            if t.contains(',') {
                return Err(ErrorData::invalid_params(
                    format!("template path contains a comma: {t}"),
                    None,
                ));
            }
            if !Path::new(t).is_file() {
                return Err(ErrorData::invalid_params(
                    format!("not a template file: {t}"),
                    None,
                ));
            }
        }
        let run_id = uuid::Uuid::new_v4().to_string();
        let dir = run_dir(&run_id)?;
        std::fs::create_dir_all(&dir).map_err(|e| {
            ErrorData::internal_error(format!("cannot create {}: {e}", dir.display()), None)
        })?;
        let mut args: Vec<String> = vec![
            "scan".into(),
            "--scope".into(),
            req.target.clone(),
            "--templates".into(),
            req.templates.join(","),
            "--output".into(),
            dir.join("result").to_string_lossy().into_owned(),
            "--output-format".into(),
            "json".into(),
            "--timeout".into(),
            format!("{}s", req.timeout_secs.unwrap_or(30)),
            "--quiet".into(),
        ];
        if let Some(auth) = req.auth.filter(|a| !a.is_empty()) {
            args.extend(["--auth".into(), auth.join(",")]);
        }
        if let Some(d) = req.auth_dir {
            args.extend(["--auth-dir".into(), d]);
        }
        for host in req.egress_allow.unwrap_or_default() {
            args.extend(["--egress-allow".into(), host]);
        }
        if let Some(context) = req.context {
            if !context.is_object() {
                return Err(ErrorData::invalid_params(
                    "context must be a JSON object",
                    None,
                ));
            }
            args.extend(["--context".into(), context.to_string()]);
        }
        let (code, _stdout, stderr) = cxg(&args).await?;
        let report: Option<Value> = std::fs::read_to_string(dir.join("result.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok());
        let Some(report) = report else {
            return Ok(text(&json!({
                "run_id": run_id, "exit_code": code,
                "error": "bravos-cxg wrote no report",
                "stderr": stderr.chars().rev().take(4000).collect::<String>().chars().rev().collect::<String>(),
            })));
        };
        let mut out = summary(&run_id, &report);
        out["exit_code"] = json!(code);
        Ok(text(&out))
    }

    #[tool(
        description = "Read a run's result by the run_id cxg_run returned: verdict per template, findings, what the run touched (egress) and errors. Pass full=true for the whole report."
    )]
    async fn cxg_result(
        &self,
        Parameters(req): Parameters<ResultRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let dir = run_dir(&req.run_id)?;
        let raw = std::fs::read_to_string(dir.join("result.json")).map_err(|_| {
            ErrorData::invalid_params(format!("no result for run {}", req.run_id), None)
        })?;
        let report: Value = serde_json::from_str(&raw)
            .map_err(|e| ErrorData::internal_error(format!("unreadable result: {e}"), None))?;
        if req.full.unwrap_or(false) {
            Ok(text(&report))
        } else {
            Ok(text(&summary(&req.run_id, &report)))
        }
    }
}

// ─── ServerHandler ───────────────────────────────────────────────────────────

#[tool_handler]
impl ServerHandler for CxgMcpServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            instructions: Some(
                "bravos-cxg runs security test templates (in any of 12 languages) that you or GuardLink \
                 translate wrote, against a target the person declared, and returns an honest \
                 verdict for each: confirmed, refuted, or could not test with a reason. It calls \
                 no model and writes no template. Start with cxg_capabilities. Check a template \
                 with cxg_template_validate (static only). Run reviewed files with cxg_run: \
                 traffic reaches only the declared target and egress_allow hosts, and the report \
                 says what was touched. Read results again with cxg_result. The same run from \
                 a shell is `bravos-cxg scan --scope <target> --templates .guardlink/cxg-templates/reviewed-check.py`. \
                 A result is not recorded in a Bravos ledger; Bravos replay does that."
                    .to_string(),
            ),
            capabilities: ServerCapabilities::builder().enable_tools().build(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_id_never_names_a_path_outside_the_runs_directory() {
        assert!(run_dir("../../etc").is_err());
        assert!(run_dir("not-a-uuid").is_err());
        let id = uuid::Uuid::new_v4().to_string();
        assert_eq!(run_dir(&id).unwrap(), runs_dir().join(&id));
    }

    #[test]
    fn the_summary_keeps_each_verdict_and_what_the_run_touched() {
        let report = json!({
            "executions": [{"template_id": "t", "target": "127.0.0.1", "status": "skipped",
                            "detail": "runtime-unavailable(go)", "findings": 0}],
            "findings": [], "errors": [], "egress": {"touched": []},
        });
        let s = summary("id", &report);
        assert_eq!(s["executions"][0]["status"], "skipped");
        assert_eq!(s["executions"][0]["detail"], "runtime-unavailable(go)");
        assert_eq!(s["egress"]["touched"], json!([]));
    }
}
