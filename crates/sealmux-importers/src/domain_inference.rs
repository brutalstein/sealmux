use std::collections::HashSet;

use sealmux_policy::{normalize_host, validate_domain_pattern};
use url::Url;

/// Convert an arbitrary credential title / env var / hostname into a valid handle (`a-z0-9_`).
pub fn sanitize_handle(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;

    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if matches!(ch, '_' | '-' | '.' | ' ' | ':' | '/')
            && !prev_underscore
            && !out.is_empty()
        {
            out.push('_');
            prev_underscore = true;
        }
    }

    while out.ends_with('_') {
        out.pop();
    }

    if out.is_empty() {
        "imported_secret".to_string()
    } else if out.len() > 120 {
        out[..120].trim_end_matches('_').to_string()
    } else {
        out
    }
}

/// Ensure unique handle allocation within a batch by appending `_2`, `_3`, etc. on collision.
pub fn deduplicate_handle(base: &str, used: &mut HashSet<String>) -> String {
    let mut candidate = base.to_string();
    let mut idx = 2usize;
    while used.contains(&candidate) {
        candidate = format!("{base}_{idx}");
        idx += 1;
    }
    used.insert(candidate.clone());
    candidate
}

/// Extract a normalized host from a URI or raw host string.
pub fn extract_domain_from_uri(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        let parsed = Url::parse(trimmed).ok()?;
        let host = parsed.host_str()?;
        return normalize_host(host).ok();
    }
    // Strip path if someone passed `example.com/login`
    let before_path = trimmed.split('/').next().unwrap_or(trimmed);
    normalize_host(before_path).ok()
}

/// Validate and deduplicate caller-provided domain overrides.
pub fn normalize_domain_overrides(overrides: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in overrides {
        if let Ok(pat) = validate_domain_pattern(raw)
            && seen.insert(pat.clone())
        {
            out.push(pat);
        }
    }
    out
}

/// Infer well-known API target domains from environment variable names using the built-in
/// [`sealmux_policy::ProviderRegistry`] single source of truth.
pub fn infer_domains_for_env_key(key: &str) -> Vec<String> {
    sealmux_policy::ProviderRegistry::builtin().infer_domains_for_env_key(key)
}
