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

/// Infer well-known API target domains from environment variable names (25+ providers).
pub fn infer_domains_for_env_key(key: &str) -> Vec<String> {
    let upper = key.trim().to_ascii_uppercase();

    let exact_or_prefix: &[(&str, &[&str])] = &[
        ("OPENAI_", &["api.openai.com"]),
        ("ANTHROPIC_", &["api.anthropic.com"]),
        ("CLAUDE_API_KEY", &["api.anthropic.com"]),
        ("GEMINI_", &["*.googleapis.com"]),
        ("GOOGLE_API_KEY", &["*.googleapis.com"]),
        ("GOOGLE_AI_", &["*.googleapis.com"]),
        ("GITHUB_", &["api.github.com"]),
        ("GH_TOKEN", &["api.github.com"]),
        ("GH_PAT", &["api.github.com"]),
        ("GITLAB_", &["gitlab.com"]),
        ("STRIPE_", &["api.stripe.com"]),
        ("SLACK_", &["slack.com", "*.slack.com"]),
        ("XAI_", &["api.x.ai"]),
        ("GROQ_", &["api.groq.com"]),
        ("CLOUDFLARE_", &["api.cloudflare.com"]),
        ("CF_API_", &["api.cloudflare.com"]),
        ("SUPABASE_", &["*.supabase.co"]),
        ("LINEAR_", &["api.linear.app"]),
        ("NOTION_", &["api.notion.com"]),
        ("TWILIO_", &["api.twilio.com"]),
        ("RESEND_", &["api.resend.com"]),
        ("SENDGRID_", &["api.sendgrid.com"]),
        ("MISTRAL_", &["api.mistral.ai"]),
        ("COHERE_", &["api.cohere.com"]),
        ("DEEPSEEK_", &["api.deepseek.com"]),
        ("TOGETHER_", &["api.together.xyz"]),
        ("PERPLEXITY_", &["api.perplexity.ai"]),
        ("REPLICATE_", &["api.replicate.com"]),
        ("HUGGINGFACE_", &["huggingface.co", "*.huggingface.co"]),
        ("HF_TOKEN", &["huggingface.co", "*.huggingface.co"]),
        ("OPENROUTER_", &["openrouter.ai"]),
        ("ELEVENLABS_", &["api.elevenlabs.io"]),
        ("DISCORD_", &["discord.com"]),
        ("TELEGRAM_", &["api.telegram.org"]),
        ("DATADOG_", &["api.datadoghq.com"]),
        ("DD_API_KEY", &["api.datadoghq.com"]),
        ("SENTRY_", &["sentry.io"]),
        ("VERCEL_", &["api.vercel.com"]),
        ("NETLIFY_", &["api.netlify.com"]),
        ("FLY_API_TOKEN", &["api.machines.dev"]),
        ("BRAVE_API_KEY", &["api.search.brave.com"]),
        ("TAVILY_", &["api.tavily.com"]),
        ("EXA_", &["api.exa.ai"]),
        ("POSTHOG_", &["app.posthog.com"]),
        ("HUBSPOT_", &["api.hubapi.com"]),
        ("SHOPIFY_", &["*.myshopify.com"]),
        ("FIGMA_", &["api.figma.com"]),
        ("JIRA_", &["*.atlassian.net"]),
        ("ATLASSIAN_", &["*.atlassian.net"]),
    ];

    for (pat, domains) in exact_or_prefix {
        if (pat.ends_with('_') && upper.starts_with(pat)) || upper == *pat {
            return domains.iter().map(|d| (*d).to_string()).collect();
        }
    }

    Vec::new()
}
