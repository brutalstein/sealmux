use thiserror::Error;

/// Unified error type for deterministic policy enforcement.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Target host or URL is not permitted by credential domain allowlist.
    #[error("domain denied for handle '{handle}': {reason}")]
    DomainDenied {
        /// Handle evaluated.
        handle: String,
        /// Denial reason.
        reason: String,
    },

    /// Request blocked by SSRF guard.
    #[error("ssrf guard blocked target '{host}': {reason}")]
    SsrfBlocked {
        /// Normalized host.
        host: String,
        /// Block reason.
        reason: String,
    },

    /// Missing or invalid bearer/proxy credential.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Valid token but missing scope or revoked.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Per-token rate limit exceeded.
    #[error("rate limit exceeded for agent '{0}'")]
    RateLimited(String),

    /// Global emergency kill-switch is active.
    #[error("SEALMUX_KILL_SWITCH_ACTIVE")]
    KillSwitchActive,

    /// HTTP method or URL path denied by credential injection policy.
    #[error("policy denied: {0}")]
    PolicyDenied(String),

    /// Referenced handle does not exist or lacks requested field.
    #[error("credential error: {0}")]
    Credential(String),

    /// Input validation error.
    #[error("validation error: {0}")]
    Validation(String),

    /// Vault backend error.
    #[error("vault error: {0}")]
    Vault(#[from] sealmux_core::CoreError),
}

/// Convenience result alias for `sealmux-policy`.
pub type Result<T> = std::result::Result<T, PolicyError>;
