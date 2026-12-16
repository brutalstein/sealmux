use thiserror::Error;

/// Unified error type for `sealmux-importers`.
#[derive(Debug, Error)]
pub enum ImporterError {
    /// Failed to parse the input format.
    #[error("parse error: {0}")]
    Parse(String),

    /// Unsupported import format string.
    #[error("unsupported import format '{0}'")]
    UnsupportedFormat(String),

    /// CSV parsing failure.
    #[error("csv error: {0}")]
    Csv(#[from] csv::Error),

    /// JSON parsing failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Core vault failure.
    #[error("vault error: {0}")]
    Vault(#[from] sealmux_core::CoreError),

    /// Policy / domain validation failure.
    #[error("policy error: {0}")]
    Policy(#[from] sealmux_policy::PolicyError),
}

/// Convenience result alias for `sealmux-importers`.
pub type Result<T> = std::result::Result<T, ImporterError>;
