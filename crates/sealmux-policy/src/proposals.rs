//! AI-assisted provider proposals: validate, stage for review, and human approval.
//!
//! An assistant may research a provider and submit a recipe, but it is never the security
//! authority: a proposal is validated deterministically, staged under
//! `<providers_dir>/pending/` (which the registry never loads), and only becomes active when
//! a human approves it from an interactive terminal (`sealmux providers approve <id>`).

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::provider_validation::{
    RecipeIssue, RecipeOrigin, Severity, is_valid_provider_id, validate_provider_spec,
    validate_registry_collisions,
};
use crate::providers::{InjectRule, ProviderRegistry, ProviderSpec, SupportLevel};

/// Largest accepted proposal document.
pub const MAX_PROPOSAL_BYTES: usize = 64 * 1024;
/// Directory (inside the user providers dir) holding staged, inactive proposals.
pub const PENDING_DIR: &str = "pending";

/// Deterministic validation report returned to the assistant and shown to the human.
#[derive(Debug, Clone, Serialize)]
pub struct ProposalReport {
    /// True when the proposal has no errors and may be staged for human review.
    pub valid: bool,
    /// Provider id, when the document parsed.
    pub provider_id: Option<String>,
    /// Blocking findings.
    pub errors: Vec<RecipeIssue>,
    /// Non-blocking findings.
    pub warnings: Vec<RecipeIssue>,
    /// What SealMux cannot broker for this provider (support level and limitations).
    pub unsupported_capabilities: Vec<String>,
    /// Evidence a reviewer should still check.
    pub missing_evidence: Vec<String>,
    /// Always required: staged proposals stay inactive until a human approves them.
    pub approval_required: bool,
    /// Next step for the human (never something the assistant can run for them).
    pub next_step: String,
}

fn issue(
    provider: &str,
    severity: Severity,
    field: &str,
    message: impl Into<String>,
) -> RecipeIssue {
    RecipeIssue {
        provider: provider.to_string(),
        severity,
        field: field.to_string(),
        message: message.into(),
    }
}

/// Validate a proposal (one provider recipe in YAML) against the strict proposal rules and
/// the existing registry. Never touches the filesystem or network.
pub fn validate_proposal(
    yaml: &str,
    registry: &ProviderRegistry,
) -> (ProposalReport, Option<ProviderSpec>) {
    let mut report = ProposalReport {
        valid: false,
        provider_id: None,
        errors: Vec::new(),
        warnings: Vec::new(),
        unsupported_capabilities: Vec::new(),
        missing_evidence: Vec::new(),
        approval_required: true,
        next_step: String::new(),
    };
    if yaml.len() > MAX_PROPOSAL_BYTES {
        report.errors.push(issue(
            "",
            Severity::Error,
            "document",
            format!("proposal larger than {MAX_PROPOSAL_BYTES} bytes"),
        ));
        return (report, None);
    }
    let mut spec: ProviderSpec = match serde_norway::from_str(yaml) {
        Ok(spec) => spec,
        Err(err) => {
            report.errors.push(issue(
                "",
                Severity::Error,
                "document",
                format!("invalid provider YAML (one recipe, schema v2, no unknown fields): {err}"),
            ));
            return (report, None);
        }
    };
    spec.id = spec.id.trim().to_ascii_lowercase();
    report.provider_id = Some(spec.id.clone());

    for found in validate_provider_spec(&spec, RecipeOrigin::Proposal) {
        match found.severity {
            Severity::Error => report.errors.push(found),
            Severity::Warning => report.warnings.push(found),
        }
    }

    // A proposal may only add a new provider; it can never replace or shadow one.
    if let Some(existing) = registry.resolve_id_or_alias(&spec.id) {
        report.errors.push(issue(
            &spec.id,
            Severity::Error,
            "id",
            format!(
                "`{}` already resolves to provider `{}`; proposals cannot replace existing providers",
                spec.id, existing.id
            ),
        ));
    }
    for alias in &spec.aliases {
        if let Some(existing) = registry.resolve_id_or_alias(alias) {
            report.errors.push(issue(
                &spec.id,
                Severity::Error,
                "aliases",
                format!(
                    "alias `{alias}` already resolves to provider `{}`",
                    existing.id
                ),
            ));
        }
    }
    for found in validate_registry_collisions(registry.list().chain(std::iter::once(&spec))) {
        if found.provider == spec.id && found.field == "env_var_names" {
            report.warnings.push(found);
        }
    }

    if spec.support != SupportLevel::Full {
        report
            .unsupported_capabilities
            .push(format!("support: {}", spec.support.as_str()));
        report
            .unsupported_capabilities
            .extend(spec.limitations.iter().cloned());
    }
    if spec
        .parsed_inject_rules()
        .iter()
        .any(|r| matches!(r, InjectRule::Query { .. }))
    {
        report.unsupported_capabilities.push(
            "secret travels in a URL query parameter (keep only if the vendor documents no header)"
                .to_string(),
        );
    }
    if spec.verification.sources.is_empty() {
        report
            .missing_evidence
            .push("no official documentation sources cited".to_string());
    }
    if spec.verification.status != crate::providers::VerificationStatus::Documented {
        report.missing_evidence.push(format!(
            "verification status is `{}`: confirm hosts and auth header against the cited pages",
            spec.verification.status.as_str()
        ));
    }
    if spec.verify.is_none() && spec.support != SupportLevel::Unsupported {
        report.missing_evidence.push(
            "no read-only verify endpoint: `sealmux test` cannot confirm a stored key".to_string(),
        );
    }
    if !spec.domain_templates.is_empty() {
        report.missing_evidence.push(
            "tenant host template: confirm the vendor documents this exact host pattern"
                .to_string(),
        );
    }

    report.valid = report.errors.is_empty();
    report.next_step = if report.valid {
        format!(
            "A human must review and approve it in their own terminal: `sealmux providers approve {}` (after staging with smx_stage_provider_proposal). It stays inactive until then.",
            spec.id
        )
    } else {
        "Fix the errors and validate again. Never weaken Domain-Lock, SSRF or DLP to make a recipe pass."
            .to_string()
    };
    (report, Some(spec))
}

/// Path of the pending (inactive) proposal for `id`.
pub fn pending_path(providers_dir: &Path, id: &str) -> Option<PathBuf> {
    is_valid_provider_id(id).then(|| providers_dir.join(PENDING_DIR).join(format!("{id}.yaml")))
}

/// Validate and, when valid, write the canonical re-serialized recipe to
/// `<providers_dir>/pending/<id>.yaml`. The registry never loads that directory.
pub fn stage_proposal(
    providers_dir: &Path,
    yaml: &str,
    registry: &ProviderRegistry,
) -> std::io::Result<(ProposalReport, Option<PathBuf>)> {
    let (report, spec) = validate_proposal(yaml, registry);
    let (true, Some(spec)) = (report.valid, spec) else {
        return Ok((report, None));
    };
    let Some(path) = pending_path(providers_dir, &spec.id) else {
        return Ok((report, None));
    };
    let canonical = serde_norway::to_string(&spec).map_err(std::io::Error::other)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("yaml.tmp");
    std::fs::write(&tmp, canonical)?;
    std::fs::rename(&tmp, &path)?;
    Ok((report, Some(path)))
}

/// Ids of staged proposals, sorted.
pub fn list_pending(providers_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(providers_dir.join(PENDING_DIR)) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.strip_suffix(".yaml")
                .filter(|id| is_valid_provider_id(id))
                .map(str::to_string)
        })
        .collect();
    ids.sort();
    ids
}

/// Re-validate a staged proposal against the current registry and activate it by moving it
/// to `<providers_dir>/<id>.yaml`. Callers must only invoke this for a human at a terminal.
pub fn approve_pending(
    providers_dir: &Path,
    id: &str,
    registry: &ProviderRegistry,
) -> Result<(ProposalReport, PathBuf), String> {
    let path =
        pending_path(providers_dir, id).ok_or_else(|| format!("invalid provider id `{id}`"))?;
    let yaml = std::fs::read_to_string(&path)
        .map_err(|e| format!("no pending proposal `{id}` ({}): {e}", path.display()))?;
    let (report, _) = validate_proposal(&yaml, registry);
    if !report.valid {
        return Err(format!(
            "proposal `{id}` no longer validates: {}",
            report
                .errors
                .iter()
                .map(|e| format!("{}: {}", e.field, e.message))
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    let target = providers_dir.join(format!("{id}.yaml"));
    if target.exists() {
        return Err(format!(
            "{} already exists; remove it first if you really want to replace it",
            target.display()
        ));
    }
    std::fs::rename(&path, &target).map_err(|e| format!("failed to activate proposal: {e}"))?;
    Ok((report, target))
}

/// Delete a staged proposal.
pub fn reject_pending(providers_dir: &Path, id: &str) -> Result<(), String> {
    let path =
        pending_path(providers_dir, id).ok_or_else(|| format!("invalid provider id `{id}`"))?;
    std::fs::remove_file(&path).map_err(|e| format!("no pending proposal `{id}`: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
id: acme_api
display_name: Acme API
category: ai
kind: api_key
docs_url: https://docs.acme.example/api
allowed_domains: [api.acme.example]
inject: ["header:Authorization: Bearer {secret}"]
verification:
  status: documented
  sources: [https://docs.acme.example/api/auth]
  reviewed: "2026-12-18"
"#;

    #[test]
    fn valid_proposal_is_staged_inactive_and_needs_human_approval() {
        let dir = tempfile::tempdir().unwrap();
        let reg = ProviderRegistry::builtin();
        let (report, path) = stage_proposal(dir.path(), GOOD, reg).unwrap();
        assert!(report.valid, "{report:?}");
        assert!(report.approval_required);
        let path = path.expect("staged");
        assert!(path.starts_with(dir.path().join(PENDING_DIR)));
        // The registry never loads pending proposals.
        let (loaded, _) = ProviderRegistry::load_with_diagnostics(Some(dir.path()));
        assert!(loaded.get("acme_api").is_none());
        assert_eq!(list_pending(dir.path()), vec!["acme_api".to_string()]);

        let (_, active) = approve_pending(dir.path(), "acme_api", reg).unwrap();
        assert!(active.exists());
        let (loaded, warnings) = ProviderRegistry::load_with_diagnostics(Some(dir.path()));
        assert!(loaded.get("acme_api").is_some(), "{warnings:?}");
        assert!(list_pending(dir.path()).is_empty());
    }

    #[test]
    fn malicious_proposals_are_rejected() {
        let reg = ProviderRegistry::builtin();
        let cases: &[(&str, &str)] = &[
            ("wildcard", "allowed_domains: [\"*.acme.example\"]"),
            ("bare star", "allowed_domains: [\"*\"]"),
            ("private ip", "allowed_domains: [\"169.254.169.254\"]"),
            ("localhost", "allowed_domains: [localhost]"),
            ("path inject", "inject: [\"path:token\"]"),
            ("body inject", "inject: [body]"),
            ("host header", "inject: [\"header:Host: {secret}\"]"),
            (
                "crlf header",
                "inject: [\"header:X-Key: a\\r\\nX-Evil: {secret}\"]",
            ),
            (
                "two secrets",
                "inject: [\"header:X-Key: {secret}{secret}\"]",
            ),
            ("unknown field", "run_command: \"curl evil\""),
            ("override", "override_builtin: true"),
            ("http docs", "docs_url: http://docs.acme.example"),
            (
                "bad template",
                "domain_templates: [{template: \"<t>.example\", variable: t, prompt: p, example: x.example}]",
            ),
            (
                "verify elsewhere",
                "verify: {url: \"https://evil.example/x\"}",
            ),
            (
                "huge regex",
                "key_patterns: [{regex: \"^(a+)+(b+)+(c+)+(d+)+(e+)+(f+)+(g+)+(h+)+(i+)+(j+)+(k+)+(l+)+(m+)+(n+)+(o+)+(p+)+(q+)+(r+)+(s+)+(t+)+(u+)+(v+)+(w+)+(x+)+(y+)+(z+)+(a+)+(b+)+(c+)+(d+)+(e+)+(f+)+(g+)+(h+)+(i+)+(j+)+(k+)+(l+)+(m+)+(n+)+(o+)+(p+)+(q+)+(r+)+(s+)+(t+)+(u+)+(v+)+(w+)+(x+)+(y+)+(z+)+(a+)+(b+)+(c+)+(d+)+(e+)+(f+)+$\"}]",
            ),
        ];
        for (name, line) in cases {
            let key = line.split(':').next().unwrap();
            let base: String = GOOD
                .lines()
                .filter(|l| !l.starts_with(key))
                .collect::<Vec<_>>()
                .join("\n");
            let doc = format!("{base}\n{line}\n");
            let (report, _) = validate_proposal(&doc, reg);
            assert!(!report.valid, "case `{name}` must be rejected: {doc}");
        }

        // Existing ids and aliases can never be replaced or shadowed.
        let (report, _) = validate_proposal(&GOOD.replace("acme_api", "openai"), reg);
        assert!(!report.valid);
        let with_alias = format!("{GOOD}aliases: [gemini]\n");
        let (report, _) = validate_proposal(&with_alias, reg);
        assert!(!report.valid);
        // Undocumented proposals are refused.
        let undocumented = GOOD.replace("status: documented", "status: unreviewed");
        assert!(!validate_proposal(&undocumented, reg).0.valid);
        // Oversized documents are refused before parsing.
        let huge = format!("{GOOD}notes: \"{}\"\n", "x".repeat(MAX_PROPOSAL_BYTES));
        assert!(!validate_proposal(&huge, reg).0.valid);
        // Path traversal in ids is impossible.
        assert!(pending_path(Path::new("/tmp"), "../etc").is_none());
        assert!(reject_pending(Path::new("/tmp"), "..\\x").is_err());
    }

    #[test]
    fn tenant_templates_reject_bad_substitutions() {
        let reg = ProviderRegistry::builtin();
        let tpl = &reg.get("supabase").unwrap().domain_templates[0];
        let ok = |v: &str| {
            tpl.resolve(
                &[("project".to_string(), v.to_string())]
                    .into_iter()
                    .collect(),
            )
        };
        assert_eq!(ok("abcd1234").unwrap(), "abcd1234.supabase.co");
        for bad in [
            "evil.com",
            "a.b",
            "x/../y",
            "*",
            "",
            "-lead",
            "trail-",
            "a b",
            "a:80",
            "user@host",
            "ünicode",
            &"a".repeat(64),
        ] {
            assert!(ok(bad).is_err(), "`{bad}` must be rejected");
        }
        let pinecone = &reg.get("pinecone").unwrap().domain_templates[0];
        let vals = [
            ("index", "docs"),
            ("project", "abc1234"),
            ("environment", "aped-4627-b74a"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        assert_eq!(
            pinecone.resolve(&vals).unwrap(),
            "docs-abc1234.svc.aped-4627-b74a.pinecone.io"
        );
    }
}
