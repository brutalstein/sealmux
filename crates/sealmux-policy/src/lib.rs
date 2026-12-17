//! `sealmux-policy`: Deterministic policy engine, Domain-Lock, SSRF guard, scoped tokens,
//! multi-encoding DLP scrubber, and kill-switch.

pub mod dlp;
pub mod domain;
pub mod error;
pub mod howto;
pub mod killswitch;
pub mod placeholder;
pub mod providers;
pub mod token;

pub use dlp::{DlpEngine, DlpScrubber, ScrubReport};
pub use domain::{
    DomainPolicy, ValidatedTarget, host_matches_pattern, normalize_host, resolved_ip_ssrf_reason,
    ssrf_block_reason, validate_domain_pattern, validate_resolved_ips,
};
pub use error::{PolicyError, Result};
pub use howto::{
    HowtoOption, HowtoResponse, ShellCommandStep, ShellKind, render_mcp_server_instructions,
    resolve_howto,
};
pub use killswitch::{KillSwitch, sync_external_vault_changes};
pub use placeholder::{
    PlaceholderLocation, PlaceholderRef, extract_placeholders, extract_url_placeholder_locations,
    substitute_placeholders, validate_placeholder_location,
};
pub use providers::{
    Confidence, DetectionCandidate, DetectionResult, DomainTemplate, InjectRule, KeyPatternSpec,
    ProviderLoadWarning, ProviderRegistry, ProviderSpec, ScopePreset, VerifySpec, propose_handle,
};
pub use token::{
    AgentRateLimiter, AuthenticatedAgent, MintedAgentToken, authenticate_agent_token,
    issue_and_store_agent_token, mask_token, mint_agent_token,
};
