//! `sealmux-policy`: Deterministic policy engine, Domain-Lock, SSRF guard, scoped tokens,
//! multi-encoding DLP scrubber, and kill-switch.

pub mod dlp;
pub mod domain;
pub mod error;
pub mod killswitch;
pub mod placeholder;
pub mod token;

pub use dlp::{DlpEngine, DlpScrubber, ScrubReport};
pub use domain::{
    DomainPolicy, ValidatedTarget, host_matches_pattern, normalize_host, ssrf_block_reason,
    validate_domain_pattern,
};
pub use error::{PolicyError, Result};
pub use killswitch::KillSwitch;
pub use placeholder::{PlaceholderRef, extract_placeholders, substitute_placeholders};
pub use token::{
    AgentRateLimiter, AuthenticatedAgent, MintedAgentToken, authenticate_agent_token,
    issue_and_store_agent_token, mask_token, mint_agent_token,
};
