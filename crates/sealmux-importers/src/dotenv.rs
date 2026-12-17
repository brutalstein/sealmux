use std::collections::HashSet;

use sealmux_core::{CredentialPayload, InjectionPolicy, NewCredential};

use crate::domain_inference::{
    deduplicate_handle, infer_domains_for_env_key, normalize_domain_overrides, sanitize_handle,
};
use crate::error::Result;
use crate::{CredentialImporter, ImportPlan};

/// Importer for `.env` files with smart domain inference for 25+ API providers.
#[derive(Debug, Default, Clone, Copy)]
pub struct DotEnvImporter;

impl CredentialImporter for DotEnvImporter {
    fn format_name(&self) -> &'static str {
        "dotenv"
    }

    fn parse(&self, content: &str, domain_override: &[String]) -> Result<ImportPlan> {
        let overrides = normalize_domain_overrides(domain_override);
        let mut used_handles = HashSet::new();
        let mut plan = ImportPlan::default();

        let entries = parse_dotenv_entries(content, &mut plan.warnings);
        for (line_no, key, value) in entries {
            if value.is_empty() {
                plan.warnings
                    .push(format!("line {line_no}: skipped empty value for {key}"));
                continue;
            }

            let base_handle = sanitize_handle(&key);
            let handle = deduplicate_handle(&base_handle, &mut used_handles);
            let allowed_domains = if !overrides.is_empty() {
                overrides.clone()
            } else {
                let inferred = infer_domains_for_env_key(&key);
                if inferred.is_empty() {
                    plan.warnings.push(format!(
                        "line {line_no}: could not infer allowed_domains for {key}; defaulting to empty allowlist"
                    ));
                }
                inferred
            };

            let inferred_provider = sealmux_policy::ProviderRegistry::builtin()
                .infer_provider_for_env_key(&key)
                .map(|p| p.id.clone());

            plan.credentials.push(NewCredential {
                handle,
                allowed_domains,
                injection_policy: InjectionPolicy::default(),
                tags: vec!["dotenv".to_string()],
                provider_id: inferred_provider,
                account_label: None,
                payload: CredentialPayload::ApiKey {
                    value,
                    header_template: None,
                },
            });
        }

        Ok(plan)
    }
}

fn parse_dotenv_entries(content: &str, warnings: &mut Vec<String>) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let line_no = i + 1;
        let trimmed = lines[i].trim_start();
        i += 1;

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let after_export = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((raw_key, raw_val)) = after_export.split_once('=') else {
            warnings.push(format!("line {line_no}: missing '=' assignment, skipped"));
            continue;
        };

        let key = raw_key.trim().to_string();
        if key.is_empty() {
            warnings.push(format!("line {line_no}: empty key name, skipped"));
            continue;
        }

        let val_start = raw_val.trim_start();
        if let Some(rest) = val_start.strip_prefix('"') {
            let mut collected = String::new();
            let mut chunk = rest;
            loop {
                if let Some((inner, closed)) = parse_quoted_segment(chunk, '"', true) {
                    collected.push_str(&inner);
                    if closed {
                        break;
                    }
                }
                if i >= lines.len() {
                    warnings.push(format!(
                        "line {line_no}: unterminated double-quoted value for {key}"
                    ));
                    break;
                }
                collected.push('\n');
                chunk = lines[i];
                i += 1;
            }
            out.push((line_no, key, collected));
        } else if let Some(rest) = val_start.strip_prefix('\'') {
            let mut collected = String::new();
            let mut chunk = rest;
            loop {
                if let Some((inner, closed)) = parse_quoted_segment(chunk, '\'', false) {
                    collected.push_str(&inner);
                    if closed {
                        break;
                    }
                }
                if i >= lines.len() {
                    warnings.push(format!(
                        "line {line_no}: unterminated single-quoted value for {key}"
                    ));
                    break;
                }
                collected.push('\n');
                chunk = lines[i];
                i += 1;
            }
            out.push((line_no, key, collected));
        } else {
            let unquoted = strip_inline_comment(val_start).trim().to_string();
            out.push((line_no, key, unquoted));
        }
    }

    out
}

fn parse_quoted_segment(
    segment: &str,
    quote: char,
    process_escapes: bool,
) -> Option<(String, bool)> {
    let mut out = String::new();
    let mut chars = segment.chars();
    while let Some(ch) = chars.next() {
        if process_escapes && ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else if ch == quote {
            return Some((out, true));
        } else {
            out.push(ch);
        }
    }
    Some((out, false))
}

fn strip_inline_comment(raw: &str) -> &str {
    let mut prev_space = false;
    for (idx, ch) in raw.char_indices() {
        if ch == '#' && (idx == 0 || prev_space) {
            return &raw[..idx];
        }
        prev_space = ch.is_whitespace();
    }
    raw
}
