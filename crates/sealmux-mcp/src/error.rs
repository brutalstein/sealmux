use thiserror::Error;

/// Unified error type for `sealmux-mcp`.
#[derive(Debug, Error)]
pub enum McpServerError {
    /// Policy, authorization, or SSRF guard violation.
    #[error("policy denied: {0}")]
    Policy(#[from] sealmux_policy::PolicyError),

    /// Lifecycle error (OAuth, Mail, Browser sidecar).
    #[error("lifecycle error: {0}")]
    Lifecycle(#[from] sealmux_lifecycle::LifecycleError),

    /// Core vault failure.
    #[error("vault error: {0}")]
    Vault(#[from] sealmux_core::CoreError),

    /// Outbound HTTP error.
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    /// JSON error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// MCP runtime or transport error.
    #[error("mcp transport error: {0}")]
    Transport(String),
}

/// Convenience result alias for `sealmux-mcp`.
pub type Result<T> = std::result::Result<T, McpServerError>;
