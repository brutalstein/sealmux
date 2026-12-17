use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use globset::{Glob, GlobSetBuilder};
use sealmux_core::crypto::sha256_hex;
use sealmux_core::{AgentTokenRecord, VaultRepository, now_rfc3339};
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;

use crate::error::{PolicyError, Result};

/// Newly minted agent token pairing the persisted hashed record with the one-time bearer string.
#[derive(Debug, Clone)]
pub struct MintedAgentToken {
    /// Metadata and SHA-256 hash stored in `agent_tokens`.
    pub record: AgentTokenRecord,
    /// Raw bearer token (`smx_<hex>`) returned once to the caller / connector config.
    pub token: SecretString,
}

/// Verified caller identity attached to authenticated MCP and proxy requests.
#[derive(Debug, Clone)]
pub struct AuthenticatedAgent {
    /// Persisted token record.
    pub record: AgentTokenRecord,
}

impl AuthenticatedAgent {
    /// Check whether this token grants access to `handle`.
    pub fn allows_handle(&self, handle: &str) -> Result<()> {
        if matches_glob_list(handle, &self.record.allowed_handles)? {
            Ok(())
        } else {
            Err(PolicyError::Forbidden(format!(
                "agent '{}' is not permitted to access handle '{handle}'",
                self.record.agent_name
            )))
        }
    }

    /// Check whether this token grants execution of MCP tool `tool_name`.
    pub fn allows_tool(&self, tool_name: &str) -> Result<()> {
        if matches_glob_list(tool_name, &self.record.allowed_tools)? {
            Ok(())
        } else {
            Err(PolicyError::Forbidden(format!(
                "agent '{}' is not permitted to invoke tool '{tool_name}'",
                self.record.agent_name
            )))
        }
    }
}

fn matches_glob_list(value: &str, patterns: &[String]) -> Result<bool> {
    if patterns.is_empty() {
        return Ok(false);
    }
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat)
            .map_err(|e| PolicyError::Validation(format!("invalid scope glob '{pat}': {e}")))?;
        builder.add(glob);
    }
    let set = builder
        .build()
        .map_err(|e| PolicyError::Validation(format!("failed to compile scope globs: {e}")))?;
    Ok(set.is_match(value))
}

/// Mint a fresh high-entropy scoped agent capability token (`smx_<48 hex chars>`).
pub fn mint_agent_token(
    agent_name: impl Into<String>,
    allowed_handles: Vec<String>,
    allowed_tools: Vec<String>,
    rate_limit_rpm: u32,
) -> Result<MintedAgentToken> {
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw)
        .map_err(|e| PolicyError::Unauthorized(format!("token csprng error: {e}")))?;
    let raw_token = format!("smx_{}", hex::encode(raw));
    let token_prefix = raw_token.chars().take(8).collect::<String>();
    let token_hash = sha256_hex(raw_token.as_bytes());

    let record = AgentTokenRecord {
        id: uuid::Uuid::new_v4().to_string(),
        agent_name: agent_name.into(),
        token_prefix,
        token_hash,
        allowed_handles,
        allowed_tools,
        rate_limit_rpm: rate_limit_rpm.max(1),
        revoked: false,
        created_at: now_rfc3339(),
        last_used_at: None,
    };

    Ok(MintedAgentToken {
        record,
        token: SecretString::from(raw_token),
    })
}

/// Mint and immediately persist a scoped agent token in `vault`.
pub fn issue_and_store_agent_token(
    vault: &dyn VaultRepository,
    agent_name: impl Into<String>,
    allowed_handles: Vec<String>,
    allowed_tools: Vec<String>,
    rate_limit_rpm: u32,
) -> Result<MintedAgentToken> {
    let minted = mint_agent_token(agent_name, allowed_handles, allowed_tools, rate_limit_rpm)?;
    vault.insert_agent_token(minted.record.clone())?;
    Ok(minted)
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Per-token token-bucket rate limiter.
#[derive(Debug, Default, Clone)]
pub struct AgentRateLimiter {
    buckets: Arc<Mutex<HashMap<String, Bucket>>>,
}

const RATE_LIMITER_PRUNE_THRESHOLD: usize = 1024;
const RATE_LIMITER_STALE_TTL: Duration = Duration::from_secs(600);

impl AgentRateLimiter {
    /// Create a fresh rate limiter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Consume 1 request slot for `token_id` at `rpm` requests/minute.
    pub fn check_and_consume(&self, token_id: &str, agent_name: &str, rpm: u32) -> Result<()> {
        self.check_and_consume_at(token_id, agent_name, rpm, Instant::now())
    }

    fn check_and_consume_at(
        &self,
        token_id: &str,
        agent_name: &str,
        rpm: u32,
        now: Instant,
    ) -> Result<()> {
        let cap = f64::from(rpm.max(1));
        let refill_per_sec = cap / 60.0;

        let mut guard = self
            .buckets
            .lock()
            .map_err(|_| PolicyError::Unauthorized("rate limiter mutex poisoned".to_string()))?;

        if guard.len() > RATE_LIMITER_PRUNE_THRESHOLD {
            guard.retain(|_, b| {
                now.checked_duration_since(b.last_refill)
                    .is_none_or(|age| age <= RATE_LIMITER_STALE_TTL)
            });
        }

        let entry = guard.entry(token_id.to_string()).or_insert_with(|| Bucket {
            tokens: cap,
            last_refill: now,
        });

        let elapsed = now
            .checked_duration_since(entry.last_refill)
            .unwrap_or_default()
            .as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * refill_per_sec).min(cap);
        entry.last_refill = now;

        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            Ok(())
        } else {
            Err(PolicyError::RateLimited(agent_name.to_string()))
        }
    }
}

/// Authenticate a bearer token using SHA-256 + constant-time comparison (`subtle::ConstantTimeEq`),
/// checking revocation and consuming a rate-limit token.
pub fn authenticate_agent_token(
    vault: &dyn VaultRepository,
    rate_limiter: &AgentRateLimiter,
    presented_token: &str,
) -> Result<AuthenticatedAgent> {
    let trimmed = presented_token.trim();
    if trimmed.is_empty() {
        return Err(PolicyError::Unauthorized("missing agent token".to_string()));
    }

    let computed_hash = sha256_hex(trimmed.as_bytes());
    let record = vault
        .find_agent_token_by_hash(&computed_hash)?
        .ok_or_else(|| PolicyError::Unauthorized("invalid agent token".to_string()))?;

    let expected_bytes = record.token_hash.as_bytes();
    let actual_bytes = computed_hash.as_bytes();
    if expected_bytes.len() != actual_bytes.len() || !bool::from(expected_bytes.ct_eq(actual_bytes))
    {
        return Err(PolicyError::Unauthorized("invalid agent token".to_string()));
    }

    if record.revoked {
        return Err(PolicyError::Forbidden(format!(
            "agent token '{}' has been revoked",
            record.token_prefix
        )));
    }

    rate_limiter.check_and_consume(&record.id, &record.agent_name, record.rate_limit_rpm)?;
    let _ = vault.touch_agent_token_used(&record.id);

    Ok(AuthenticatedAgent { record })
}

/// Format an agent token secret for debugging or logs without exposing its raw value.
pub fn mask_token(token: &SecretString) -> String {
    let prefix: String = token.expose_secret().chars().take(8).collect();
    format!("{prefix}...")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealmux_core::{MasterKey, SqliteVault};

    #[test]
    fn token_auth_scope_revocation_and_rate_limit() {
        let dir = tempfile::tempdir().unwrap();
        let vault =
            SqliteVault::open_in_memory(dir.path(), MasterKey::generate().unwrap()).unwrap();
        let limiter = AgentRateLimiter::new();

        let minted = issue_and_store_agent_token(
            &vault,
            "claude-code",
            vec!["github_*".to_string()],
            vec![
                "smx_list_handles".to_string(),
                "smx_http_request".to_string(),
            ],
            2,
        )
        .unwrap();

        let token_str = minted.token.expose_secret().to_string();
        let auth1 = authenticate_agent_token(&vault, &limiter, &token_str).unwrap();
        assert!(auth1.allows_handle("github_main").is_ok());
        assert!(auth1.allows_handle("openai_prod").is_err());
        assert!(auth1.allows_tool("smx_http_request").is_ok());
        assert!(auth1.allows_tool("smx_mail_send").is_err());

        // Second request passes, third hits rpm=2 limit
        assert!(authenticate_agent_token(&vault, &limiter, &token_str).is_ok());
        assert!(matches!(
            authenticate_agent_token(&vault, &limiter, &token_str),
            Err(PolicyError::RateLimited(_))
        ));

        // Revocation rejects subsequent requests
        vault.revoke_agent_token_by_id(&minted.record.id).unwrap();
        assert!(matches!(
            authenticate_agent_token(&vault, &limiter, &token_str),
            Err(PolicyError::Forbidden(_))
        ));
    }

    #[test]
    fn rate_limiter_prunes_stale_buckets_above_threshold() {
        let limiter = AgentRateLimiter::new();
        let base = Instant::now();
        for i in 0..1050 {
            limiter
                .check_and_consume_at(&format!("ephemeral-{i}"), "runner", 60, base)
                .unwrap();
        }
        assert_eq!(limiter.buckets.lock().unwrap().len(), 1050);

        // Advance > 10 minutes: stale buckets must be evicted on the next call.
        let later = base + Duration::from_secs(601);
        limiter
            .check_and_consume_at("fresh-token", "runner", 60, later)
            .unwrap();
        let remaining = limiter.buckets.lock().unwrap();
        assert_eq!(remaining.len(), 1);
        assert!(remaining.contains_key("fresh-token"));
    }
}
