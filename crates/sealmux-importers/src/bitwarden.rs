use std::collections::{BTreeMap, HashSet};

use sealmux_core::{CredentialPayload, InjectionPolicy, NewCredential};
use serde::Deserialize;

use crate::domain_inference::{
    deduplicate_handle, extract_domain_from_uri, normalize_domain_overrides, sanitize_handle,
};
use crate::error::Result;
use crate::{CredentialImporter, ImportPlan};

#[derive(Debug, Deserialize)]
struct BitwardenExport {
    #[serde(default)]
    items: Vec<BitwardenItem>,
}

#[derive(Debug, Deserialize)]
struct BitwardenItem {
    #[serde(default)]
    name: String,
    #[serde(default, rename = "type")]
    item_type: Option<u32>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    login: Option<BitwardenLogin>,
    #[serde(default)]
    fields: Vec<BitwardenField>,
}

#[derive(Debug, Deserialize)]
struct BitwardenLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BitwardenUri>,
}

#[derive(Debug, Deserialize)]
struct BitwardenUri {
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BitwardenField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

/// Importer for standard unencrypted Bitwarden JSON exports (`items[]`).
#[derive(Debug, Default, Clone, Copy)]
pub struct BitwardenJsonImporter;

impl CredentialImporter for BitwardenJsonImporter {
    fn format_name(&self) -> &'static str {
        "bitwarden"
    }

    fn parse(&self, content: &str, domain_override: &[String]) -> Result<ImportPlan> {
        let export: BitwardenExport = serde_json::from_str(content)?;
        let overrides = normalize_domain_overrides(domain_override);
        let mut used_handles = HashSet::new();
        let mut plan = ImportPlan::default();

        for (idx, item) in export.items.into_iter().enumerate() {
            let base_name = if item.name.trim().is_empty() {
                format!("bitwarden_item_{}", idx + 1)
            } else {
                sanitize_handle(&item.name)
            };
            let handle = deduplicate_handle(&base_name, &mut used_handles);

            if let Some(login) = item.login {
                let mut domains = overrides.clone();
                let mut first_url = None;
                for uri_entry in &login.uris {
                    if let Some(raw_uri) = &uri_entry.uri
                        && !raw_uri.trim().is_empty()
                    {
                        if first_url.is_none() {
                            first_url = Some(raw_uri.trim().to_string());
                        }
                        if let Some(host) = extract_domain_from_uri(raw_uri)
                            && !domains.contains(&host)
                        {
                            domains.push(host);
                        }
                    }
                }

                let username = login.username.unwrap_or_default();
                let password = login.password.unwrap_or_default();
                let totp = login.totp.filter(|t| !t.trim().is_empty());

                if username.is_empty() && password.is_empty() && totp.is_none() {
                    plan.warnings.push(format!(
                        "item '{}' had an empty login payload and was skipped",
                        item.name
                    ));
                    continue;
                }

                let payload = if username.is_empty() && password.is_empty() {
                    CredentialPayload::TotpSecret {
                        totp: totp.unwrap_or_default(),
                    }
                } else {
                    CredentialPayload::LoginPassword {
                        username,
                        password,
                        totp,
                        login_url: first_url,
                    }
                };

                plan.credentials.push(NewCredential {
                    handle,
                    allowed_domains: domains,
                    injection_policy: InjectionPolicy::default(),
                    tags: vec!["bitwarden".to_string()],
                    provider_id: None,
                    account_label: None,
                    payload,
                });
                continue;
            }

            // Fallback: Secure Note / custom fields -> KvBundle
            let mut fields_map = BTreeMap::new();
            for field in item.fields {
                if let (Some(k), Some(v)) = (field.name, field.value)
                    && !k.trim().is_empty()
                    && !v.is_empty()
                {
                    fields_map.insert(k.trim().to_string(), v);
                }
            }
            if let Some(notes) = item.notes.filter(|n| !n.trim().is_empty())
                && item.item_type == Some(2)
            {
                fields_map.insert("notes".to_string(), notes);
            }

            if fields_map.is_empty() {
                plan.warnings.push(format!(
                    "item '{}' had no supported login or custom fields and was skipped",
                    item.name
                ));
                continue;
            }

            plan.credentials.push(NewCredential {
                handle,
                allowed_domains: overrides.clone(),
                injection_policy: InjectionPolicy::default(),
                tags: vec!["bitwarden".to_string()],
                provider_id: None,
                account_label: None,
                payload: CredentialPayload::KvBundle { fields: fields_map },
            });
        }

        Ok(plan)
    }
}
