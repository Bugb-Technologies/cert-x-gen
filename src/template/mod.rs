//! Template system for CERT-X-GEN
//!
//! Provides multi-source template discovery, management, and execution.

// Module declarations
mod engine;
mod manager;
mod paths;
pub mod skeletons;
mod stats;
pub mod validator;

// Re-export all template engine types (backward compatibility)
pub use engine::*;

// Export new template management types
pub use manager::{TemplateLocation, TemplateManager, TemplateSource};
pub use paths::PathResolver;
pub use stats::TemplateStats;
