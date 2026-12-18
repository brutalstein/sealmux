//! `sealmux-policy`: Deterministic policy engine, Domain-Lock, SSRF guard, scoped tokens,
//! multi-encoding DLP scrubber, and kill-switch.

pub mod dlp;
pub mod domain;
pub mod error;
pub mod howto;
pub mod killswitch;
pub mod placeholder;
pub mod proposals;
pub mod provider_validation;
pub mod providers;
pub mod token;

pub use dlp::{DlpEngine, DlpScrubber, DlpStream, ScrubReport};
pub use domain::{
    DomainPolicy, SsrfSafeResolver, ValidatedTarget, check_resolved_addrs, host_matches_pattern,
    normalize_host, resolve_ssrf_safe, resolved_ip_ssrf_reason, ssrf_block_reason,
    validate_domain_pattern, validate_resolved_ips,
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
pub use proposals::{
    MAX_PROPOSAL_BYTES, ProposalReport, approve_pending, list_pending, read_pending,
    reject_pending, stage_proposal, validate_proposal,
};
pub use provider_validation::{
    PROVIDER_CATEGORIES, RecipeIssue, RecipeOrigin, Severity, validate_provider_spec,
    validate_registry_collisions,
};
pub use providers::{
    BasicAuthSpec, Confidence, DetectionCandidate, DetectionResult, DomainTemplate, InjectRule,
    KeyPatternSpec, PROVIDER_SCHEMA_VERSION, ProviderLoadWarning, ProviderRegistry, ProviderSpec,
    ScopePreset, SupportLevel, VerificationInfo, VerificationStatus, VerifySpec, propose_handle,
    render_secret_template, template_secret_field,
};
pub use token::{
    AgentRateLimiter, AuthenticatedAgent, MintedAgentToken, authenticate_agent_token,
    issue_and_store_agent_token, mask_token, mint_agent_token,
};
