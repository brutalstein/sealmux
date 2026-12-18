//! Safe, domain-locked, SSRF-checked read-only credential verification helpers.

use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::Method;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use sealmux_core::VaultRepository;
use sealmux_core::models::{AuditDecision, CredentialPayload, NewAuditEvent};
use sealmux_policy::{
    DlpEngine, DlpScrubber, DomainPolicy, InjectRule, ProviderRegistry, ProviderSpec,
    render_secret_template, validate_resolved_ips,
};
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::Value;

/// Maximum HTTP response payload size buffered during credential verification (2 MiB).
pub const MAX_VERIFY_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Non-secret outcome returned by verifying a credential handle or inline candidate secret.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyOutcome {
    /// Credential handle (`"<unsaved>"` during pre-save verification).
    pub handle: String,
    /// True when the upstream returned an expected success status.
    pub verified: bool,
    /// True when the provider has no `verify` specification.
    pub skipped: bool,
    /// Resolved provider ID used for verification, if known.
    pub provider_id: Option<String>,
    /// Provider display name.
    pub provider_name: Option<String>,
    /// HTTP status code if a request reached an upstream server.
    pub status_code: Option<u16>,
    /// Non-secret account identity (`octocat`, `me@company.com`, etc.).
    pub identity: Option<String>,
    /// Plain-English explanation safe to print directly to the user or JSON output.
    pub message: String,
}

/// Verify an existing credential handle stored in the vault.
pub async fn verify_saved_handle(
    vault: &dyn VaultRepository,
    registry: &ProviderRegistry,
    dlp: &DlpEngine,
    handle: &str,
    provider_override: Option<&str>,
    policy: &DomainPolicy,
    actor: &str,
) -> Result<VerifyOutcome> {
    let cred = vault.get_credential_by_handle(handle)?.ok_or_else(|| {
        anyhow::anyhow!(
            "Credential handle `{handle}` does not exist in this vault. Run `sealmux list` to see available handles or `sealmux add` to store one."
        )
    })?;

    let provider_id = provider_override
        .map(|s| s.trim().to_ascii_lowercase())
        .or_else(|| cred.meta.provider_id.clone());

    let Some(spec) = provider_id.as_deref().and_then(|id| registry.get(id)) else {
        return Ok(VerifyOutcome {
            handle: handle.to_string(),
            verified: false,
            skipped: true,
            provider_id,
            provider_name: None,
            status_code: None,
            identity: None,
            message: format!(
                "No provider metadata recorded for `{handle}`. Re-run with `--provider <id>` if you want to verify it."
            ),
        });
    };

    let outcome = verify_secret_against_provider(
        vault,
        dlp,
        handle,
        cred.payload(),
        spec,
        &cred.meta.allowed_domains,
        &cred.meta.injection_policy,
        policy,
        actor,
    )
    .await?;

    if outcome.verified
        && let Some(ref ident) = outcome.identity
    {
        let _ = vault.set_credential_labels(handle, Some(&spec.id), Some(ident));
    }

    Ok(outcome)
}

/// Verify an API secret (unsaved or saved) directly against a [`ProviderSpec`], enforcing
/// `DomainPolicy`, DNS rebinding / SSRF protection, zero redirects, DLP scrubbing, and audit logging.
#[allow(clippy::too_many_arguments)]
pub async fn verify_secret_against_provider(
    vault: &dyn VaultRepository,
    dlp: &DlpEngine,
    handle: &str,
    payload: &CredentialPayload,
    spec: &ProviderSpec,
    allowed_domains: &[String],
    injection_policy: &sealmux_core::models::InjectionPolicy,
    policy: &DomainPolicy,
    actor: &str,
) -> Result<VerifyOutcome> {
    let Some(verify) = spec.verify.as_ref() else {
        return Ok(VerifyOutcome {
            handle: handle.to_string(),
            verified: false,
            skipped: true,
            provider_id: Some(spec.id.clone()),
            provider_name: Some(spec.display_name.clone()),
            status_code: None,
            identity: None,
            message: format!(
                "{} does not define an automated verification endpoint; saved configuration was checked locally.",
                spec.display_name
            ),
        });
    };

    let effective_domains: Vec<String> = if allowed_domains.is_empty() {
        spec.allowed_domains.clone()
    } else {
        allowed_domains.to_vec()
    };

    let validated = match policy.evaluate_url(
        handle,
        &verify.url,
        &verify.method,
        &effective_domains,
        injection_policy,
    ) {
        Ok(v) => v,
        Err(err) => {
            let reason = format!("verify_policy_blocked: {err}");
            let _ = vault.append_audit(NewAuditEvent {
                agent_name: actor.to_string(),
                action: "credential_verify".to_string(),
                handle: Some(handle.to_string()),
                target_host: None,
                decision: AuditDecision::Deny,
                reason: reason.clone(),
            });
            return Ok(VerifyOutcome {
                handle: handle.to_string(),
                verified: false,
                skipped: false,
                provider_id: Some(spec.id.clone()),
                provider_name: Some(spec.display_name.clone()),
                status_code: None,
                identity: None,
                message: format!(
                    "Verification blocked by domain/SSRF policy: verification URL `{}` is not allowed by {}.",
                    verify.url, spec.display_name
                ),
            });
        }
    };

    let mut request_url = url::Url::parse(&verify.url)
        .with_context(|| format!("invalid verify URL `{}`", verify.url))?;
    let port = request_url.port_or_known_default().unwrap_or(443);

    if let Err(err) = validate_resolved_ips(
        &validated.normalized_host,
        port,
        policy.allow_loopback_for_tests,
    )
    .await
    {
        let reason = format!("verify_ssrf_blocked: {err}");
        let _ = vault.append_audit(NewAuditEvent {
            agent_name: actor.to_string(),
            action: "credential_verify".to_string(),
            handle: Some(handle.to_string()),
            target_host: Some(validated.normalized_host.clone()),
            decision: AuditDecision::Deny,
            reason,
        });
        return Ok(VerifyOutcome {
            handle: handle.to_string(),
            verified: false,
            skipped: false,
            provider_id: Some(spec.id.clone()),
            provider_name: Some(spec.display_name.clone()),
            status_code: None,
            identity: None,
            message: format!(
                "Verification blocked: target host `{}` resolved to a private or link-local IP.",
                validated.normalized_host
            ),
        });
    }

    let method = Method::from_bytes(verify.method.trim().to_ascii_uppercase().as_bytes())
        .with_context(|| format!("invalid HTTP verify method `{}`", verify.method))?;

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("user-agent"),
        HeaderValue::from_static("sealmux-verifier/1.0"),
    );

    for (k, v) in &verify.headers {
        let name = HeaderName::from_bytes(k.as_bytes())
            .with_context(|| format!("invalid header name `{k}` in verify spec"))?;
        let val = HeaderValue::from_str(v)
            .with_context(|| format!("invalid header value for `{k}` in verify spec"))?;
        headers.insert(name, val);
    }

    let rules = spec.parsed_inject_rules();
    let header_rule = rules.iter().find_map(|r| match r {
        InjectRule::Header {
            name,
            value_template,
        } => Some((name.as_str(), value_template.as_str())),
        _ => None,
    });

    let not_applicable = |reason: String| VerifyOutcome {
        handle: handle.to_string(),
        verified: false,
        skipped: true,
        provider_id: Some(spec.id.clone()),
        provider_name: Some(spec.display_name.clone()),
        status_code: None,
        identity: None,
        message: reason,
    };

    if let Some((hdr_name, template)) = header_rule {
        let name = HeaderName::from_bytes(hdr_name.as_bytes())
            .with_context(|| format!("invalid inject header name `{hdr_name}`"))?;
        let Some(rendered) = render_secret_template(template, payload) else {
            return Ok(not_applicable(format!(
                "Live verification is not applicable: a `{}` credential cannot fill `{hdr_name}: {template}`.",
                payload.kind().as_str()
            )));
        };
        let rendered = Zeroizing::new(rendered.trim().to_string());
        let val = HeaderValue::from_str(&rendered).map_err(|_| {
            anyhow::anyhow!("secret contains characters invalid for HTTP header `{hdr_name}`")
        })?;
        headers.insert(name, val);
    } else if let Some(param) = rules.iter().find_map(|r| match r {
        InjectRule::Query { param } => Some(param.as_str()),
        _ => None,
    }) {
        let Some(secret) = payload.resolve_field(None) else {
            return Ok(not_applicable(format!(
                "Live verification is not applicable for credential kind `{}`.",
                payload.kind().as_str()
            )));
        };
        request_url
            .query_pairs_mut()
            .append_pair(param, secret.expose_secret().trim());
    } else {
        return Ok(not_applicable(format!(
            "{} has no injectable header or query rule (support: {}); nothing to verify.",
            spec.display_name,
            spec.support.as_str()
        )));
    }

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let client = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(sealmux_policy::SsrfSafeResolver {
            allow_loopback_for_tests: policy.allow_loopback_for_tests,
        })
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .context("failed to build HTTP verification client")?;

    let mut req = client.request(method, request_url).headers(headers);
    if let Some(body) = &verify.body {
        req = req.body(body.clone());
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(err) => {
            let reason = format!("verify_network_error: {}", err.without_url());
            let _ = vault.append_audit(NewAuditEvent {
                agent_name: actor.to_string(),
                action: "credential_verify".to_string(),
                handle: Some(handle.to_string()),
                target_host: Some(validated.normalized_host.clone()),
                decision: AuditDecision::Deny,
                reason,
            });
            return Ok(VerifyOutcome {
                handle: handle.to_string(),
                verified: false,
                skipped: false,
                provider_id: Some(spec.id.clone()),
                provider_name: Some(spec.display_name.clone()),
                status_code: None,
                identity: None,
                message: format!(
                    "Could not reach {} ({}) — check network connectivity or verify again later with `sealmux test {handle}`.",
                    spec.display_name, validated.normalized_host
                ),
            });
        }
    };

    let status = resp.status();
    let status_u16 = status.as_u16();

    if status.is_redirection() {
        let _ = vault.append_audit(NewAuditEvent {
            agent_name: actor.to_string(),
            action: "credential_verify".to_string(),
            handle: Some(handle.to_string()),
            target_host: Some(validated.normalized_host),
            decision: AuditDecision::Deny,
            reason: format!("verify_redirect_blocked: status {status_u16}"),
        });
        return Ok(VerifyOutcome {
            handle: handle.to_string(),
            verified: false,
            skipped: false,
            provider_id: Some(spec.id.clone()),
            provider_name: Some(spec.display_name.clone()),
            status_code: Some(status_u16),
            identity: None,
            message: format!(
                "{} verification returned redirect HTTP {status_u16}, which SealMux blocked to prevent credential leakage.",
                spec.display_name
            ),
        });
    }

    let mut resp = resp;
    let mut raw_bytes = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = MAX_VERIFY_BODY_BYTES.saturating_sub(raw_bytes.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        raw_bytes.extend_from_slice(&chunk[..take]);
        if raw_bytes.len() >= MAX_VERIFY_BODY_BYTES {
            break;
        }
    }
    let raw_text = String::from_utf8_lossy(&raw_bytes);
    let candidate_dlp = DlpEngine::new();
    let candidate_secrets: Vec<(String, SecretString)> = payload
        .extract_dlp_secrets()
        .into_iter()
        .map(|secret| (handle.to_string(), secret))
        .collect();
    candidate_dlp.rebuild(&candidate_secrets);
    let (vault_scrubbed, _) = dlp.scrub_text(&raw_text);
    let (scrubbed_text, _) = candidate_dlp.scrub_text(&vault_scrubbed);

    let expected_ok = if verify.expected_status.is_empty() {
        status.is_success()
    } else {
        verify.expected_status.contains(&status_u16)
    };

    if expected_ok {
        let identity =
            extract_identity(&scrubbed_text, &verify.identity_fields, dlp, &candidate_dlp);
        let _ = vault.append_audit(NewAuditEvent {
            agent_name: actor.to_string(),
            action: "credential_verify".to_string(),
            handle: Some(handle.to_string()),
            target_host: Some(validated.normalized_host),
            decision: AuditDecision::Allow,
            reason: format!("verify_ok status={status_u16}"),
        });
        let msg = match &identity {
            Some(id) => format!("Works. {} account: {id}", spec.display_name),
            None => format!(
                "Works. {} accepted this credential (HTTP {status_u16}).",
                spec.display_name
            ),
        };
        return Ok(VerifyOutcome {
            handle: handle.to_string(),
            verified: true,
            skipped: false,
            provider_id: Some(spec.id.clone()),
            provider_name: Some(spec.display_name.clone()),
            status_code: Some(status_u16),
            identity,
            message: msg,
        });
    }

    let _ = vault.append_audit(NewAuditEvent {
        agent_name: actor.to_string(),
        action: "credential_verify".to_string(),
        handle: Some(handle.to_string()),
        target_host: Some(validated.normalized_host),
        decision: AuditDecision::Deny,
        reason: format!("verify_rejected status={status_u16}"),
    });

    let explanation = match status_u16 {
        401 | 403 => format!(
            "{} rejected the key (HTTP {status_u16}) — it may be expired, revoked, missing scopes, or meant for another provider.",
            spec.display_name
        ),
        429 => format!(
            "{} rate-limited the verification check (HTTP 429) — wait briefly and retry with `sealmux test {handle}`.",
            spec.display_name
        ),
        _ => format!(
            "{} verification returned HTTP {status_u16} (expected {:?}).",
            spec.display_name, verify.expected_status
        ),
    };

    Ok(VerifyOutcome {
        handle: handle.to_string(),
        verified: false,
        skipped: false,
        provider_id: Some(spec.id.clone()),
        provider_name: Some(spec.display_name.clone()),
        status_code: Some(status_u16),
        identity: None,
        message: explanation,
    })
}

fn extract_identity(
    scrubbed_json: &str,
    fields: &[String],
    dlp: &DlpEngine,
    candidate_dlp: &DlpEngine,
) -> Option<String> {
    let val: Value = serde_json::from_str(scrubbed_json).ok()?;
    for field_path in fields {
        let mut cursor = &val;
        let mut found = true;
        for seg in field_path.split('.') {
            if let Ok(idx) = seg.parse::<usize>() {
                match cursor.get(idx) {
                    Some(next) => cursor = next,
                    None => {
                        found = false;
                        break;
                    }
                }
            } else {
                match cursor.get(seg) {
                    Some(next) => cursor = next,
                    None => {
                        found = false;
                        break;
                    }
                }
            }
        }
        if !found {
            continue;
        }
        let raw_val = match cursor {
            Value::String(s) if !s.trim().is_empty() => s.trim().to_string(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => continue,
        };
        let (vault_clean, _) = dlp.scrub_text(&raw_val);
        let (cleaned, _) = candidate_dlp.scrub_text(&vault_clean);
        let truncated: String = cleaned.chars().take(120).collect();
        if !truncated.is_empty() {
            return Some(truncated);
        }
    }
    None
}
