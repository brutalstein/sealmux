use thiserror::Error;

/// Unified error type for `sealmux-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Cryptographic operation or authentication tag failure.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// SQLite database or migration error.
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// Key unsealing or sealing failure.
    #[error("unsealer error: {0}")]
    Unsealer(String),

    /// Recovery kit export or restore failure.
    #[error("recovery kit error: {0}")]
    Recovery(String),

    /// Audit log hash-chain error.
    #[error("audit chain error: {0}")]
    AuditChain(String),

    /// Requested item was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Conflicting entity already exists.
    #[error("already exists: {0}")]
    AlreadyExists(String),

    /// Input validation failure.
    #[error("validation error: {0}")]
    Validation(String),

    /// Filesystem I/O failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Compressed encrypted blob error.
    #[error("blob error: {0}")]
    Blob(String),
}

/// Convenience result alias for `sealmux-core`.
pub type Result<T> = std::result::Result<T, CoreError>;
