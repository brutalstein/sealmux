//! `sealmux-importers`: One-shot zero-friction credential importers for Bitwarden JSON,
//! `.env`, Chrome/Edge/Brave/Firefox CSV, and SealMux generic JSON manifests.

pub mod bitwarden;
pub mod browser_csv;
pub mod domain_inference;
pub mod dotenv;
pub mod error;
pub mod generic_json;

use sealmux_core::{CredentialKind, NewCredential, VaultRepository};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};

pub use bitwarden::BitwardenJsonImporter;
pub use browser_csv::BrowserCsvImporter;
pub use dotenv::DotEnvImporter;
pub use error::{ImporterError, Result};
pub use generic_json::GenericJsonImporter;

/// Parsed import batch ready for dry-run diffing or vault persistence.
#[derive(Debug, Default)]
pub struct ImportPlan {
    /// Parsed credentials to upsert.
    pub credentials: Vec<NewCredential>,
    /// Non-fatal parse/inference warnings surfaced to the user.
    pub warnings: Vec<String>,
}

/// Diff action determined during import preview/apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportAction {
    /// New handle added to the vault.
    Create,
    /// Existing handle modified.
    Update,
    /// Existing handle already matches imported values byte-for-byte.
    Unchanged,
}

/// Per-item outcome inside [`ImportReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportItemSummary {
    /// Normalized handle.
    pub handle: String,
    /// Credential kind.
    pub kind: CredentialKind,
    /// Normalized domain allowlist.
    pub allowed_domains: Vec<String>,
    /// Whether this item was created, updated, or unchanged.
    pub action: ImportAction,
}

/// Summary report returned by dry-run and applied imports (matches `POST /api/v1/import`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Whether this execution was a dry-run preview without mutating the vault.
    pub dry_run: bool,
    /// Per-item diff actions.
    pub items: Vec<ImportItemSummary>,
    /// Count of created handles.
    pub created: usize,
    /// Count of updated handles.
    pub updated: usize,
    /// Count of unchanged handles.
    pub unchanged: usize,
    /// Non-fatal warnings from parsing or domain inference.
    pub warnings: Vec<String>,
}

/// Extensible importer boundary for adding KeePass/LastPass/Vaultwarden formats.
pub trait CredentialImporter: Send + Sync {
    /// Canonical format identifier (`bitwarden`, `dotenv`, `csv`, `json`).
    fn format_name(&self) -> &'static str;

    /// Parse raw file contents into a normalized [`ImportPlan`].
    fn parse(&self, content: &str, domain_override: &[String]) -> Result<ImportPlan>;
}

/// Look up an importer implementation by format name (`bitwarden` | `dotenv` | `csv` | `json`).
pub fn importer_for_format(format: &str) -> Result<Box<dyn CredentialImporter>> {
    match format.trim().to_ascii_lowercase().as_str() {
        "bitwarden" | "bitwarden_json" => Ok(Box::new(BitwardenJsonImporter)),
        "dotenv" | "env" => Ok(Box::new(DotEnvImporter)),
        "csv" | "browser_csv" => Ok(Box::new(BrowserCsvImporter)),
        "json" | "generic_json" => Ok(Box::new(GenericJsonImporter)),
        other => Err(ImporterError::UnsupportedFormat(other.to_string())),
    }
}

/// Diff `plan` against `vault`, and upsert changed items when `dry_run == false`.
pub fn apply_import(
    vault: &dyn VaultRepository,
    plan: ImportPlan,
    dry_run: bool,
) -> Result<ImportReport> {
    let mut items = Vec::with_capacity(plan.credentials.len());
    let mut created = 0usize;
    let mut updated = 0usize;
    let mut unchanged = 0usize;

    for cred in plan.credentials {
        let existing = vault.get_credential_by_handle(&cred.handle)?;
        let action = match existing {
            None => {
                created += 1;
                ImportAction::Create
            }
            Some(ref cur)
                if cur.meta.kind == cred.payload.kind()
                    && cur.meta.allowed_domains == cred.allowed_domains
                    && cur.meta.injection_policy == cred.injection_policy
                    && cur.meta.tags == cred.tags
                    && cur.payload.expose_secret() == &cred.payload =>
            {
                unchanged += 1;
                ImportAction::Unchanged
            }
            Some(_) => {
                updated += 1;
                ImportAction::Update
            }
        };

        let kind = cred.payload.kind();
        let handle = cred.handle.clone();
        let allowed_domains = cred.allowed_domains.clone();

        if !dry_run && action != ImportAction::Unchanged {
            vault.upsert_credential(cred)?;
        }

        items.push(ImportItemSummary {
            handle,
            kind,
            allowed_domains,
            action,
        });
    }

    Ok(ImportReport {
        dry_run,
        items,
        created,
        updated,
        unchanged,
        warnings: plan.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealmux_core::{CredentialPayload, MasterKey, SqliteVault};

    #[test]
    fn bitwarden_import_with_totp_multiple_uris_and_idempotency() {
        let dir = tempfile::tempdir().unwrap();
        let vault =
            SqliteVault::open_in_memory(dir.path(), MasterKey::generate().unwrap()).unwrap();

        let raw = r#"{
          "items": [
            {
              "name": "GitHub Work",
              "type": 1,
              "login": {
                "username": "alice@example.com",
                "password": "s3cr3t-password",
                "totp": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
                "uris": [
                  { "uri": "https://github.com/login" },
                  { "uri": "https://api.github.com" }
                ]
              }
            }
          ]
        }"#;

        let importer = BitwardenJsonImporter;
        let plan = importer.parse(raw, &[]).unwrap();
        assert_eq!(plan.credentials.len(), 1);
        assert_eq!(
            plan.credentials[0].allowed_domains,
            vec!["github.com", "api.github.com"]
        );

        let dry = apply_import(&vault, plan, true).unwrap();
        assert_eq!(dry.created, 1);
        assert!(vault.list_credentials().unwrap().is_empty());

        let plan2 = importer.parse(raw, &[]).unwrap();
        let applied = apply_import(&vault, plan2, false).unwrap();
        assert_eq!(applied.created, 1);

        // Idempotent re-import reports unchanged
        let plan3 = importer.parse(raw, &[]).unwrap();
        let reimport = apply_import(&vault, plan3, false).unwrap();
        assert_eq!(reimport.unchanged, 1);
        assert_eq!(reimport.created, 0);
        assert_eq!(reimport.updated, 0);
    }

    #[test]
    fn dotenv_import_infers_domains_and_handles_comments_exports() {
        let dotenv = r#"
# Production API Keys
export OPENAI_API_KEY="<fake-openai>"
ANTHROPIC_API_KEY='<fake-anthropic>' # inline comment
GEMINI_API_KEY=fake-gemini-value
EMPTY_KEY=
UNKNOWN_CUSTOM=secret-value-xyz
"#;

        let plan = DotEnvImporter.parse(dotenv, &[]).unwrap();
        assert_eq!(plan.credentials.len(), 4);
        assert_eq!(plan.credentials[0].handle, "openai_api_key");
        assert_eq!(plan.credentials[0].allowed_domains, vec!["api.openai.com"]);
        assert_eq!(
            plan.credentials[1].allowed_domains,
            vec!["api.anthropic.com"]
        );
        assert_eq!(
            plan.credentials[2].allowed_domains,
            vec!["generativelanguage.googleapis.com"]
        );
        assert!(plan.credentials[3].allowed_domains.is_empty());
        assert_eq!(plan.warnings.len(), 2); // empty value + unknown custom domain
    }

    #[test]
    fn browser_csv_and_generic_json_importers_work() {
        let dir = tempfile::tempdir().unwrap();
        let vault =
            SqliteVault::open_in_memory(dir.path(), MasterKey::generate().unwrap()).unwrap();

        let csv_data =
            "name,url,username,password\nLinear,https://linear.app/login,dev@acme.io, pass12345 \n";
        let csv_plan = BrowserCsvImporter.parse(csv_data, &[]).unwrap();
        assert_eq!(csv_plan.credentials.len(), 1);
        assert_eq!(csv_plan.credentials[0].allowed_domains, vec!["linear.app"]);
        let CredentialPayload::LoginPassword { password, .. } = &csv_plan.credentials[0].payload
        else {
            panic!("expected a login credential");
        };
        assert_eq!(password, " pass12345 ");
        let csv_rep = apply_import(&vault, csv_plan, false).unwrap();
        assert_eq!(csv_rep.created, 1);

        let json_data = r#"[
          {
            "handle": "stripe_prod",
            "kind": "api_key",
            "allowed_domains": ["api.stripe.com"],
            "secret": { "value": "sk_live_abc123456" }
          }
        ]"#;
        let json_plan = GenericJsonImporter.parse(json_data, &[]).unwrap();
        let json_rep = apply_import(&vault, json_plan, false).unwrap();
        assert_eq!(json_rep.created, 1);
        assert_eq!(vault.list_credentials().unwrap().len(), 2);
    }
}
