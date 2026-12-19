use thiserror::Error;

/// Unified error type for `sealmux-lifecycle`.
#[derive(Debug, Error)]
pub enum LifecycleError {
    /// OAuth 2.0 / 2.1 authorization or token exchange failure.
    #[error("oauth error: {0}")]
    OAuth(String),

    /// Session requires human intervention (`invalid_grant`, revoked session, CAPTCHA).
    #[error("human re-authentication required for '{handle}': {reason}")]
    NeedsHuman {
        /// Credential handle.
        handle: String,
        /// Non-secret explanation.
        reason: String,
    },

    /// IMAP / SMTP or OTP extraction failure.
    #[error("mail error: {0}")]
    Mail(String),

    /// SSH connection, login or command failure.
    #[error("ssh error: {0}")]
    Ssh(String),

    /// RFC 6238 TOTP parsing or generation failure.
    #[error("totp error: {0}")]
    Totp(String),

    /// Browser sidecar is unavailable (Node/Playwright/dist missing).
    #[error("sidecar_unavailable: {0}")]
    SidecarUnavailable(String),

    /// Browser sidecar protocol or execution error.
    #[error("sidecar error ({code}): {message}")]
    Sidecar {
        /// Sidecar protocol error code.
        code: String,
        /// Non-secret error message.
        message: String,
    },

    /// Deterministic policy violation (e.g. `approval_tier=block` or domain lock failure).
    #[error("policy denied: {0}")]
    PolicyDenied(String),

    /// Requested credential or recipe was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Core vault failure.
    #[error("vault error: {0}")]
    Vault(#[from] sealmux_core::CoreError),

    /// Policy error.
    #[error("policy error: {0}")]
    Policy(#[from] sealmux_policy::PolicyError),

    /// HTTP client error.
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    /// YAML parse error.
    #[error("yaml error: {0}")]
    Yaml(#[from] serde_norway::Error),

    /// JSON parse error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `sealmux-lifecycle`.
pub type Result<T> = std::result::Result<T, LifecycleError>;
