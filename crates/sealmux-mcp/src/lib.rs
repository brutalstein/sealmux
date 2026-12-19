//! `sealmux-mcp`: Universal Zero-Exposure MCP server (`stdio` + Streamable HTTP) using `rmcp`.

pub mod error;
pub mod http;
pub mod security;
pub mod server;

pub use error::{McpServerError, Result};
pub use http::{McpHttpAuthState, build_mcp_http_router};
pub use security::validate_loopback_host_and_origin;
pub use server::{
    ACCESS_REQUEST_PROVIDER, MAX_BODY_BYTES, McpAppContext, RECORD_REQUEST_PROVIDER,
    SERVER_SCOPE_PREFIX, SSH_REQUEST_PROVIDER, SealMuxMcpServer, read_bounded_reqwest_text,
    run_stdio_server, serve_mcp_io,
};
