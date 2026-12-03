//! Real end-to-end MCP client test: spawn the minimal Node echo server
//! (tests/fixtures/mcp_echo_server.js), run the full rmcp stdio handshake, and
//! confirm tool discovery. Ignored by default (needs `node` on PATH); run with:
//!
//! ```text
//! cargo test -p cn_core --test mcp_integration -- --ignored --nocapture
//! ```

use std::collections::HashMap;

use cn_core::mcp::{probe, McpServerConfig};

fn echo_server_cfg() -> McpServerConfig {
    let script = format!("{}/tests/fixtures/mcp_echo_server.js", env!("CARGO_MANIFEST_DIR"));
    McpServerConfig {
        name: "echo".to_string(),
        transport: "stdio".to_string(),
        command: Some("node".to_string()),
        args: vec![script],
        env: HashMap::new(),
        enabled: true,
        description: None,
    }
}

#[tokio::test]
#[ignore = "needs node on PATH; run explicitly"]
async fn probe_lists_echo_tool() {
    let tools = probe(&echo_server_cfg())
        .await
        .expect("probe should connect + list tools");
    assert!(
        tools.iter().any(|t| t == "echo"),
        "expected the echo tool, got: {tools:?}"
    );
}

#[tokio::test]
#[ignore = "needs node on PATH; run explicitly"]
async fn probe_bad_command_errors_cleanly() {
    let mut cfg = echo_server_cfg();
    cfg.command = Some("definitely-not-a-real-binary-xyz".to_string());
    let r = probe(&cfg).await;
    assert!(r.is_err(), "a missing command should error, not hang");
}
