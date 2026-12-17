use std::collections::HashSet;

use sealmux_core::{
    ApprovalTier, CredentialKind, CredentialPayload, InjectionPolicy, NewCredential,
};
use serde::Deserialize;

use crate::domain_inference::{deduplicate_handle, normalize_domain_overrides, sanitize_handle};
use crate::error::{ImporterError, Result};
use crate::{CredentialImporter, ImportPlan};

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum GenericExport {
    Wrapped { credentials: Vec<GenericItem> },
    List(Vec<GenericItem>),
}

#[derive(Debug, Deserialize)]
struct GenericItem {
    handle: String,
    kind: CredentialKind,
    #[serde(default)]
    allowed_domains: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    approval_tier: Option<ApprovalTier>,
    #[serde(default)]
    allowed_methods: Vec<String>,
    #[serde(default)]
    allowed_paths: Vec<String>,
    secret: serde_json::Value,
}

/// Importer for SealMux native JSON credential manifests.
#[derive(Debug, Default, Clone, Copy)]
pub struct GenericJsonImporter;

impl CredentialImporter for GenericJsonImporter {
    fn format_name(&self) -> &'static str {
        "json"
    }

    fn parse(&self, content: &str, domain_override: &[String]) -> Result<ImportPlan> {
        let parsed: GenericExport = serde_json::from_str(content)?;
        let items = match parsed {
            GenericExport::Wrapped { credentials } => credentials,
            GenericExport::List(list) => list,
        };

        let overrides = normalize_domain_overrides(domain_override);
        let mut used_handles = HashSet::new();
        let mut plan = ImportPlan::default();

        for item in items {
            let clean_handle = sanitize_handle(&item.handle);
            let handle = deduplicate_handle(&clean_handle, &mut used_handles);

            let domains = if !overrides.is_empty() {
                overrides.clone()
            } else {
                let mut normalized = Vec::new();
                for d in &item.allowed_domains {
                    match sealmux_policy::validate_domain_pattern(d) {
                        Ok(valid) => normalized.push(valid),
                        Err(e) => {
                            return Err(ImporterError::Parse(format!(
                                "invalid allowed_domains entry '{d}' for handle '{handle}': {e}"
                            )));
                        }
                    }
                }
                normalized
            };

            let payload = CredentialPayload::from_kind_and_json(item.kind, item.secret)?;
            let policy = InjectionPolicy {
                allowed_methods: item.allowed_methods,
                allowed_paths: item.allowed_paths,
                header_template: None,
                approval_tier: item.approval_tier.unwrap_or_default(),
                ..Default::default()
            };

            plan.credentials.push(NewCredential {
                handle,
                allowed_domains: domains,
                injection_policy: policy,
                tags: item.tags,
                provider_id: None,
                account_label: None,
                payload,
            });
        }

        Ok(plan)
    }
}
