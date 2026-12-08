//! Stage 1 stub downstream: a stdio MCP server serving a fixed tool list
//! from a JSON file (`--tools <file>`).
//!
//! The file shape is `{"server": "<name>", "tools": [{"name", "description",
//! "inputSchema"}]}` (see `tools/gen_stub_tools.py`). A call to any tool
//! returns a JSON text payload naming the serving stub and the tool, so the
//! acceptance test can prove the call reached the right downstream.
//! It is a fixture, not a product. Never pointed at production.

use std::path::PathBuf;

use serde::Deserialize;
use tower_mcp::{BoxError, CallToolResult, McpRouter, StdioTransport, ToolBuilder};

#[derive(Debug, Deserialize)]
struct ToolsFile {
    server: String,
    tools: Vec<ToolDef>,
}

#[derive(Debug, Deserialize)]
struct ToolDef {
    name: String,
    description: Option<String>,
    #[serde(rename = "inputSchema")]
    input_schema: serde_json::Value,
}

fn parse_args() -> Result<PathBuf, BoxError> {
    let mut tools: Option<PathBuf> = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--tools" => tools = Some(PathBuf::from(it.next().ok_or("--tools needs a path")?)),
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    tools.ok_or("--tools <file> is required".into())
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let path = parse_args()?;
    let text = std::fs::read_to_string(&path)?;
    let file: ToolsFile = serde_json::from_str(&text)?;
    let server_name = file.server.clone();

    let mut router = McpRouter::new().server_info(format!("stub-{server_name}"), "0.1.0");
    for def in file.tools {
        let tool_name = def.name.clone();
        let server = server_name.clone();
        let mut builder = ToolBuilder::try_new(def.name.clone())?;
        if let Some(desc) = def.description {
            builder = builder.description(desc);
        }
        builder = builder.input_schema(def.input_schema);
        let tool = builder
            .handler(move |input: serde_json::Value| {
                let server = server.clone();
                let tool_name = tool_name.clone();
                async move {
                    Ok(CallToolResult::text(
                        serde_json::json!({
                            "stub_server": server,
                            "tool": tool_name,
                            "args": input,
                        })
                        .to_string(),
                    ))
                }
            })
            .build();
        router = router.tool(tool);
    }

    StdioTransport::new(router).run().await?;
    Ok(())
}
