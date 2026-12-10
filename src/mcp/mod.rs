//! MCP (Model Context Protocol) server for CERT-X-GEN
//!
//! Four tools on the scan contract: `cxg_capabilities`, `cxg_template_validate`,
//! `cxg_run` and `cxg_result`. A run is the `bravos-cxg scan` binary itself.
//! Run with: `bravos-cxg mcp` (stdio transport)
//! Install with: `bravos-cxg mcp install`

pub mod installer;
pub mod server;

pub use server::CxgMcpServer;

use crate::error::Result;

/// Run the MCP server over stdio transport
pub async fn run_mcp() -> Result<()> {
    use rmcp::ServiceExt;
    use tokio::io::{stdin, stdout};

    // Suppress all non-MCP output (banner, progress, logs go to stderr)
    eprintln!("bravos-cxg MCP server starting...");

    let server = CxgMcpServer::new();
    let transport = (stdin(), stdout());

    let service = server
        .serve(transport)
        .await
        .map_err(|e| crate::error::Error::config(format!("MCP server failed to start: {}", e)))?;

    eprintln!("bravos-cxg MCP server running (stdio)");

    // Wait for the service to complete
    let _quit_reason = service
        .waiting()
        .await
        .map_err(|e| crate::error::Error::config(format!("MCP server error: {}", e)))?;

    eprintln!("bravos-cxg MCP server stopped");
    Ok(())
}
