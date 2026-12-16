use thiserror::Error;

/// Unified error type for `sealmux-proxy`.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// TLS certificate or CA generation failure.
    #[error("CA / TLS error: {0}")]
    Tls(String),

    /// HTTP / proxy runtime failure.
    #[error("proxy error: {0}")]
    Proxy(String),

    /// Process execution failure (`sealmux run`).
    #[error("process runner error: {0}")]
    Runner(String),

    /// Core vault failure.
    #[error("vault error: {0}")]
    Vault(#[from] sealmux_core::CoreError),

    /// Policy failure.
    #[error("policy error: {0}")]
    Policy(#[from] sealmux_policy::PolicyError),

    /// Filesystem or network I/O failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `sealmux-proxy`.
pub type Result<T> = std::result::Result<T, ProxyError>;
