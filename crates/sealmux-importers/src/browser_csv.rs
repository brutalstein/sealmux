use std::collections::HashSet;

use csv::ReaderBuilder;
use sealmux_core::{CredentialPayload, InjectionPolicy, NewCredential};

use crate::domain_inference::{
    deduplicate_handle, extract_domain_from_uri, normalize_domain_overrides, sanitize_handle,
};
use crate::error::Result;
use crate::{CredentialImporter, ImportPlan};

/// Importer for Chrome, Edge, Brave, and Firefox CSV password exports.
#[derive(Debug, Default, Clone, Copy)]
pub struct BrowserCsvImporter;

impl CredentialImporter for BrowserCsvImporter {
    fn format_name(&self) -> &'static str {
        "csv"
    }

    fn parse(&self, content: &str, domain_override: &[String]) -> Result<ImportPlan> {
        let overrides = normalize_domain_overrides(domain_override);
        let mut reader = ReaderBuilder::new()
            .flexible(true)
            .trim(csv::Trim::Headers)
            .from_reader(content.as_bytes());

        let headers = reader
            .headers()?
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect::<Vec<_>>();

        let col_idx = |candidates: &[&str]| -> Option<usize> {
            candidates
                .iter()
                .find_map(|c| headers.iter().position(|h| h == c))
        };

        let name_col = col_idx(&["name", "title"]);
        let url_col = col_idx(&["url", "origin", "website"]);
        let user_col = col_idx(&["username", "user", "login"]);
        let pass_col = col_idx(&["password", "pass"]);

        let mut used_handles = HashSet::new();
        let mut plan = ImportPlan::default();

        for (idx, record_res) in reader.records().enumerate() {
            let row_no = idx + 2;
            let record = record_res?;
            let get_field = |col: Option<usize>| -> String {
                col.and_then(|c| record.get(c))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };

            let name = get_field(name_col);
            let url = get_field(url_col);
            let username = get_field(user_col);
            // Never trimmed: surrounding spaces can be part of the password.
            let password = pass_col
                .and_then(|c| record.get(c))
                .unwrap_or_default()
                .to_string();

            if username.is_empty() && password.is_empty() {
                plan.warnings.push(format!(
                    "row {row_no}: skipped entry with empty username and password"
                ));
                continue;
            }

            let mut domains = overrides.clone();
            let extracted_host = extract_domain_from_uri(&url);
            if let Some(host) = &extracted_host
                && !domains.contains(host)
            {
                domains.push(host.clone());
            }

            let raw_label = if !name.is_empty() {
                name
            } else if let Some(host) = &extracted_host {
                if !username.is_empty() {
                    format!("{host}_{username}")
                } else {
                    host.clone()
                }
            } else {
                format!("browser_entry_{idx}")
            };

            let handle = deduplicate_handle(&sanitize_handle(&raw_label), &mut used_handles);

            plan.credentials.push(NewCredential {
                handle,
                allowed_domains: domains,
                injection_policy: InjectionPolicy::default(),
                tags: vec!["browser-csv".to_string()],
                provider_id: None,
                account_label: None,
                payload: CredentialPayload::LoginPassword {
                    username,
                    password,
                    totp: None,
                    login_url: if url.is_empty() { None } else { Some(url) },
                },
            });
        }

        Ok(plan)
    }
}
