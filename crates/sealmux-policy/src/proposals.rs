//! AI-assisted provider proposals: validate, stage for review, and human approval.
//!
//! An assistant may research a provider and submit a recipe, but it is never the security
//! authority: a proposal is validated deterministically, staged under
//! `<providers_dir>/pending/` (which the registry never loads), and only becomes active when
//! a human approves it from an interactive terminal (`sealmux providers approve <id>`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use sealmux_core::CredentialKind;
use serde::Serialize;

use crate::dlp::DlpScrubber;
use crate::provider_validation::{
    RecipeIssue, RecipeOrigin, Severity, is_valid_provider_id, validate_provider_spec,
    validate_registry_collisions,
};
use crate::providers::{Confidence, ProviderRegistry, ProviderSpec, SupportLevel};

/// Largest accepted proposal document.
pub const MAX_PROPOSAL_BYTES: usize = 64 * 1024;
/// Directory (inside the user providers dir) holding staged, inactive proposals.
pub const PENDING_DIR: &str = "pending";
const MAX_PENDING_PROPOSALS: usize = 64;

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
    /// Self-reported confidence, for the reviewer only.
    pub reported_confidence: Option<Confidence>,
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
        reported_confidence: None,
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
    report.reported_confidence = spec.verification.confidence;
    report
        .missing_evidence
        .clone_from(&spec.verification.uncertainties);

    for found in validate_provider_spec(&spec, RecipeOrigin::Proposal) {
        match found.severity {
            Severity::Error => report.errors.push(found),
            Severity::Warning => report.warnings.push(found),
        }
    }

    // A proposal may only add a new provider; it can never replace or shadow one.
    for (field, name) in [("id", &spec.id), ("display_name", &spec.display_name)]
        .into_iter()
        .chain(spec.aliases.iter().map(|alias| ("aliases", alias)))
    {
        if let Some(existing) = registry.resolve_id_or_alias(name) {
            report.errors.push(issue(
                &spec.id,
                Severity::Error,
                field,
                format!("name already resolves to provider `{}`", existing.id),
            ));
        }
    }
    if pending_path(Path::new(""), &spec.id).is_none() {
        report.errors.push(issue(
            &spec.id,
            Severity::Error,
            "id",
            "invalid proposal file name",
        ));
    }
    for mut found in validate_registry_collisions(registry.list().chain(std::iter::once(&spec))) {
        if found.provider == spec.id && found.field == "env_var_names" {
            found.severity = Severity::Error;
            report.errors.push(found);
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
    if spec.support != SupportLevel::Unsupported
        && (spec.inject.is_empty() || !spec.inject.iter().all(|rule| rule.starts_with("header:")))
    {
        report.errors.push(issue(
            &spec.id,
            Severity::Error,
            "inject",
            "proposals for supported providers require explicit header injection rules",
        ));
    }
    if spec.oauth_preset.is_some()
        || (spec.support != SupportLevel::Unsupported
            && !matches!(
                spec.kind,
                CredentialKind::ApiKey | CredentialKind::LoginPassword
            ))
    {
        report.errors.push(issue(
            &spec.id,
            Severity::Error,
            "kind",
            "proposals can configure only API key or HTTP Basic authentication",
        ));
    }
    if spec.kind == CredentialKind::LoginPassword
        && spec.support != SupportLevel::Unsupported
        && spec.basic_auth.is_none()
    {
        report.errors.push(issue(
            &spec.id,
            Severity::Error,
            "basic_auth",
            "login_password proposals need a documented HTTP Basic rule and basic_auth labels",
        ));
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
    let reserved = matches!(id, "con" | "prn" | "aux" | "nul")
        || (id.len() == 4
            && (id.starts_with("com") || id.starts_with("lpt"))
            && matches!(id.as_bytes()[3], b'1'..=b'9'));
    (is_valid_provider_id(id) && !reserved)
        .then(|| providers_dir.join(PENDING_DIR).join(format!("{id}.yaml")))
}

fn lock_pending(providers_dir: &Path) -> io::Result<File> {
    let dir = providers_dir.join(PENDING_DIR);
    fs::create_dir_all(&dir)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".lock"))?;
    lock.lock()?;
    Ok(lock)
}

fn publish_recipe(path: &Path, yaml: &str) -> io::Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().expect("recipe has a parent"))?;
    tmp.write_all(yaml.as_bytes())?;
    tmp.persist_noclobber(path).map_err(|err| err.error)?;
    Ok(())
}

/// Validate and, when valid, write the canonical re-serialized recipe to
/// `<providers_dir>/pending/<id>.yaml`. The registry never loads that directory.
pub fn stage_proposal(
    providers_dir: &Path,
    yaml: &str,
    registry: &ProviderRegistry,
    dlp: &dyn DlpScrubber,
) -> std::io::Result<(ProposalReport, Option<PathBuf>)> {
    let (report, spec) = validate_proposal(yaml, registry);
    let (true, Some(spec)) = (report.valid, spec) else {
        return Ok((report, None));
    };
    let path = pending_path(providers_dir, &spec.id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid proposal file name"))?;
    let canonical = serde_norway::to_string(&spec).map_err(io::Error::other)?;
    if dlp.scrub_text(&canonical).1.was_scrubbed() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "proposal contains a stored secret",
        ));
    }
    if canonical.len() > MAX_PROPOSAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "canonical proposal is too large",
        ));
    }
    let _lock = lock_pending(providers_dir)?;
    if list_pending(providers_dir).len() >= MAX_PENDING_PROPOSALS {
        return Err(io::Error::other(
            "the proposal queue is full; review pending proposals",
        ));
    }
    publish_recipe(&path, &canonical)?;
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

/// Read a bounded snapshot of the staged proposal for human review.
pub fn read_pending(providers_dir: &Path, id: &str) -> Result<String, String> {
    let path = pending_path(providers_dir, id).ok_or("invalid provider id")?;
    let mut yaml = String::new();
    File::open(path)
        .and_then(|file| {
            file.take(MAX_PROPOSAL_BYTES as u64 + 1)
                .read_to_string(&mut yaml)
        })
        .map_err(|err| format!("cannot read proposal `{id}`: {err}"))?;
    if yaml.len() > MAX_PROPOSAL_BYTES {
        return Err("pending proposal is too large".to_string());
    }
    Ok(yaml)
}

/// Activate the exact snapshot reviewed by a human after checking the current registry.
pub fn approve_pending(
    providers_dir: &Path,
    id: &str,
    reviewed_yaml: &str,
) -> Result<(ProposalReport, PathBuf), String> {
    let path = pending_path(providers_dir, id).ok_or("invalid provider id")?;
    let _lock = lock_pending(providers_dir).map_err(|err| err.to_string())?;
    if read_pending(providers_dir, id)? != reviewed_yaml {
        return Err("the pending proposal changed; review it again".to_string());
    }
    let registry = ProviderRegistry::load(Some(providers_dir));
    let (report, _) = validate_proposal(reviewed_yaml, &registry);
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
    if report.provider_id.as_deref() != Some(id) {
        return Err("proposal id does not match its file name".to_string());
    }
    let target = providers_dir.join(format!("{id}.yaml"));
    publish_recipe(&target, reviewed_yaml)
        .map_err(|e| format!("failed to activate proposal: {e}"))?;
    if let Err(err) = fs::remove_file(path) {
        tracing::warn!(
            "approved proposal is active but its pending file could not be removed: {err}"
        );
    }
    Ok((report, target))
}

/// Delete a staged proposal.
pub fn reject_pending(providers_dir: &Path, id: &str) -> Result<(), String> {
    let path =
        pending_path(providers_dir, id).ok_or_else(|| format!("invalid provider id `{id}`"))?;
    let _lock = lock_pending(providers_dir).map_err(|err| err.to_string())?;
    fs::remove_file(&path).map_err(|e| format!("no pending proposal `{id}`: {e}"))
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
        let dlp = crate::DlpEngine::new();
        let (report, path) = stage_proposal(dir.path(), GOOD, reg, &dlp).unwrap();
        assert!(report.valid, "{report:?}");
        assert!(report.approval_required);
        let path = path.expect("staged");
        assert!(path.starts_with(dir.path().join(PENDING_DIR)));
        // The registry never loads pending proposals.
        let (loaded, _) = ProviderRegistry::load_with_diagnostics(Some(dir.path()));
        assert!(loaded.get("acme_api").is_none());
        assert_eq!(list_pending(dir.path()), vec!["acme_api".to_string()]);

        let reviewed = read_pending(dir.path(), "acme_api").unwrap();
        assert!(stage_proposal(dir.path(), GOOD, reg, &dlp).is_err());
        assert!(approve_pending(dir.path(), "acme_api", GOOD).is_err());
        let (_, active) = approve_pending(dir.path(), "acme_api", &reviewed).unwrap();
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
