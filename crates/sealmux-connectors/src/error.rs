use thiserror::Error;

/// Result alias for `sealmux-connectors`.
pub type Result<T> = std::result::Result<T, ConnectorError>;

/// Errors returned while discovering, patching, or restoring AI agent configurations.
#[derive(Debug, Error)]
pub enum ConnectorError {
    /// Underlying filesystem error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or parse failure.
    #[error("JSON parse/serialize error: {0}")]
    Json(#[from] serde_json::Error),

    /// JSONC parse or manipulation failure.
    #[error("JSONC error: {0}")]
    Jsonc(String),

    /// TOML parse or manipulation failure.
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml_edit::TomlError),

    /// Core vault error.
    #[error("vault error: {0}")]
    Core(#[from] sealmux_core::CoreError),

    /// Policy / token minting error.
    #[error("policy error: {0}")]
    Policy(#[from] sealmux_policy::PolicyError),

    /// Unknown agent identifier requested by CLI/API.
    #[error("unknown agent target '{0}'")]
    UnknownAgent(String),

    /// Config validation or safety precondition error.
    #[error("connector validation error: {0}")]
    Validation(String),
}
