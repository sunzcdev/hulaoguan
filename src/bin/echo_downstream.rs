//! Test downstream for stage 0 only: a stdio MCP server with a single tool.
//!
//! Tool `echo`: input `{"text": string}` -> text `echo: <text>`.
//! It is a fixture, not a product: it exists so the gateway has one real
//! downstream to pass through. Never pointed at production.

use serde::Deserialize;
use tower_mcp::{BoxError, CallToolResult, McpRouter, StdioTransport, ToolBuilder};

#[derive(Debug, Deserialize, tower_mcp::schemars::JsonSchema)]
#[schemars(crate = "tower_mcp::schemars")]
struct EchoInput {
    /// Text to echo back.
    text: String,
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let echo = ToolBuilder::new("echo")
        .title("Echo")
        .description("Echoes the input text back, prefixed with 'echo: '. Stage 0 test downstream only.")
        .read_only()
        .handler(|input: EchoInput| async move {
            Ok(CallToolResult::text(format!("echo: {}", input.text)))
        })
        .build();

    let router = McpRouter::new()
        .server_info("echo-downstream", "0.1.0")
        .tool(echo);

    StdioTransport::new(router).run().await?;
    Ok(())
}
