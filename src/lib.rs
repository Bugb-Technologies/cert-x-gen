// CERT-X-GEN: Advanced Multi-Language Security Scanning Engine
// Copyright (c) 2024 CERT-X-GEN Core Team

//! # CERT-X-GEN Library
//!
//! A next-generation security scanning engine supporting multiple programming languages
//! for template creation with unprecedented flexibility and power in security testing.

#![warn(
    missing_docs,
    rust_2018_idioms,
    unused_qualifications,
    missing_debug_implementations
)]
#![forbid(unsafe_code)]

// Core modules
pub mod auth;
pub mod banner;
pub mod build;
pub mod capabilities;
pub mod config;
pub mod core;
pub mod csrf;
pub mod engine;
pub mod error;
pub mod executor;
pub mod flows;
pub mod kit_runtime;
pub mod matcher;
pub mod mcp;
pub mod network;
pub mod output;
mod pentest_bundle;
pub mod pentest_install;
pub mod progress;
pub mod scheduler;
pub mod scope_route;
pub mod session;
pub mod template;
pub mod types;
pub mod utils;
pub mod verdict_emit;
pub mod verdict_record;

// Re-exports for convenience
pub use crate::config::Config;
pub use crate::core::{CertXGen, ScanJob};
pub use crate::error::{Error, Result};
pub use crate::template::{Template, TemplateEngine};
pub use crate::types::{Finding, Severity, Target, TemplateMetadata};

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The command this build installs as. The Bravos edition is `bravos-cxg`,
/// so it never shadows a `cxg` from the upstream release on the same PATH.
pub const BINARY: &str = "bravos-cxg";

/// What `--version` and `capabilities` call this build.
pub const EDITION: &str = "Bravos edition";

/// Prelude module for common imports
pub mod prelude {
    pub use crate::config::Config;
    pub use crate::core::{CertXGen, ScanJob};
    pub use crate::error::{Error, Result};
    pub use crate::matcher::{Matcher, MatcherType};
    pub use crate::template::{Template, TemplateEngine};
    pub use crate::types::{
        Context, Evidence, Finding, Protocol, Severity, Target, TemplateLanguage, TemplateMetadata,
    };
    pub use async_trait::async_trait;
}
