//! Which engine runs a set of JS kits (D15, D16).
//!
//! The native runtime is the default. A run it cannot do the way the Python engine does goes
//! to the Python engine instead, with the reason printed, so turning native on loses no kit a
//! run used to execute: a kit that calls a namespace native has not ported (the browser ones,
//! `sse`, `socket`, `grpc`, `mail`, `totp`, `ask`, `ipc`, `artifacts`), declares a
//! capability native lacks, or is a destructive class native always skips; or an engine option
//! native does not read. `CXG_KIT_RUNTIME=native` forces native (unported kits are then
//! skipped by name), and `CXG_KIT_RUNTIME=python` forces the Python engine.
//!
//! @comment -- "The fallback is decided BEFORE anything runs and from the run's own inputs, so one run is never split across two engines and its report has one author. Every option scan_probes' unread_option names is one the native runtime ignores; reading a run with one set as native would quietly drop what the operator asked for."

use super::kit::{Kit, NATIVE_CAPABILITIES};
use super::triage::SANDBOX_GATED_CLASSES;
use std::path::PathBuf;

/// What `CXG_KIT_RUNTIME` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requested {
    /// Unset: native unless the run needs the Python engine.
    Auto,
    /// `native`: always native.
    Native,
    /// `python`: always the Python engine.
    Python,
}

/// Read `CXG_KIT_RUNTIME`. Any other value is refused, so a typo cannot select an engine.
pub fn requested() -> Result<Requested, String> {
    match std::env::var(super::SWITCH) {
        Err(_) => Ok(Requested::Auto),
        Ok(v) if v.is_empty() => Ok(Requested::Auto),
        Ok(v) if v == "native" => Ok(Requested::Native),
        Ok(v) if v == "python" => Ok(Requested::Python),
        Ok(v) => Err(format!(
            "{}={v:?} is not a kit runtime: use `native` or `python`, or leave it unset",
            super::SWITCH
        )),
    }
}

/// Why this run needs the Python engine, or `None` when native can run it as Python would.
/// `unread_option` names the first engine option the run sets that the native runtime does
/// not read (the caller holds the parsed options).
pub fn python_needed(
    unread_option: Option<&str>,
    auth_inputs: bool,
    kits: &[PathBuf],
) -> Option<String> {
    let node = std::env::var("CXG_NODE").unwrap_or_else(|_| "node".into());
    if kits.iter().any(|path| super::kit::is_js_path(path))
        && std::process::Command::new(&node)
            .arg("--version")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
    {
        return Some(format!("{node} is not installed"));
    }
    if auth_inputs {
        return Some(
            "--auth-inputs (cxg.mail, cxg.totp, cxg.ask) is not in the native runtime yet".into(),
        );
    }
    if let Some(option) = unread_option {
        return Some(format!("{option} is not read by the native runtime yet"));
    }
    for path in kits {
        let Ok(kit) = Kit::parse(path) else {
            continue;
        };
        let id = kit.id();
        let missing: Vec<String> = kit
            .capabilities()
            .into_iter()
            .filter(|c| !NATIVE_CAPABILITIES.contains(&c.as_str()))
            .collect();
        if !missing.is_empty() {
            return Some(format!("kit {id} requires {}", missing.join(", ")));
        }
        let unported = kit.unported_namespace_uses();
        if !unported.is_empty() {
            let names: Vec<String> = unported.iter().map(|ns| format!("cxg.{ns}")).collect();
            return Some(format!("kit {id} calls {}", names.join(", ")));
        }
        if SANDBOX_GATED_CLASSES.contains(&kit.vuln_class().trim().to_lowercase().as_str()) {
            return Some(format!(
                "kit {id} is a destructive class ({}) and the sandbox gate is not in the native runtime yet",
                kit.vuln_class()
            ));
        }
    }
    None
}
