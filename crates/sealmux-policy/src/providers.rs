//! Built-in and user-extensible provider registry with automatic secret detection,
//! injection rules, verification endpoints, and OAuth setup metadata.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use sealmux_core::models::CredentialKind;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::provider_validation::{
    KEY_PATTERN_SIZE_LIMIT, RecipeOrigin, Severity, validate_provider_spec,
    validate_registry_collisions,
};

/// Confidence level for automatic secret-format detection.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Heuristic or loose prefix match; multiple providers may match.
    #[default]
    Low,
    /// Recognizable prefix or structure that may still overlap with peers.
    Medium,
    /// Distinct vendor prefix and length/character set match.
    High,
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Low => f.write_str("low"),
            Self::Medium => f.write_str("medium"),
            Self::High => f.write_str("high"),
        }
    }
}

/// Regex-based key recognition rule for a provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPatternSpec {
    /// Rust regex matched against the trimmed secret string.
    pub regex: String,
    /// Match confidence level.
    #[serde(default)]
    pub confidence: Confidence,
    /// Human-readable description of the pattern (must never include secret values).
    #[serde(default)]
    pub description: String,
}

/// Parsed credential injection rule derived from `inject:` strings in provider YAML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InjectRule {
    /// Inject into an HTTP header (`name`) using `value_template` containing `{secret}`.
    Header {
        /// Header name (e.g. `Authorization`, `x-api-key`).
        name: String,
        /// Value template containing `{secret}` (defaults to `{secret}`).
        value_template: String,
    },
    /// Inject into a URL query parameter (`?param=...`).
    Query {
        /// Query parameter name.
        param: String,
    },
    /// Allow placeholder substitution in the request body (explicit opt-in only).
    Body,
}

impl InjectRule {
    /// Parse a YAML `inject` specification string such as:
    /// - `"header:Authorization: Bearer {secret}"`
    /// - `"header:x-api-key"`
    /// - `"query:key"`
    /// - `"body"`
    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("body") {
            return Ok(Self::Body);
        }
        if let Some(rest) = trimmed
            .strip_prefix("header:")
            .or_else(|| trimmed.strip_prefix("HEADER:"))
        {
            if let Some((name, template)) = rest.split_once(':') {
                let header_name = name.trim();
                let value_template = template.trim();
                if header_name.is_empty() {
                    return Err(format!("empty header name in inject rule `{raw}`"));
                }
                let final_tpl = if value_template.is_empty() {
                    "{secret}".to_string()
                } else {
                    value_template.to_string()
                };
                return Ok(Self::Header {
                    name: header_name.to_string(),
                    value_template: final_tpl,
                });
            }
            let header_name = rest.trim();
            if header_name.is_empty() {
                return Err(format!("empty header name in inject rule `{raw}`"));
            }
            return Ok(Self::Header {
                name: header_name.to_string(),
                value_template: "{secret}".to_string(),
            });
        }
        if let Some(param) = trimmed
            .strip_prefix("query:")
            .or_else(|| trimmed.strip_prefix("QUERY:"))
        {
            let param = param.trim();
            if param.is_empty() {
                return Err(format!("empty query parameter name in inject rule `{raw}`"));
            }
            return Ok(Self::Query {
                param: param.to_string(),
            });
        }
        Err(format!(
            "unsupported inject rule `{raw}` (expected `header:...`, `query:...`, or `body`)"
        ))
    }

    /// Render a header rule as a copy-ready `(name, value)` pair whose secret part is the
    /// `{{smx:<handle>}}` (or `{{smx:<handle>.<field>}}`) placeholder.
    pub fn render_header_value(&self, handle: &str) -> Option<(String, String)> {
        match self {
            Self::Header {
                name,
                value_template,
            } => {
                let value = SECRET_TEMPLATE_RE
                    .replace_all(value_template, |caps: &regex::Captures<'_>| {
                        match caps.get(1) {
                            Some(field) => format!("{{{{smx:{handle}.{}}}}}", field.as_str()),
                            None => format!("{{{{smx:{handle}}}}}"),
                        }
                    })
                    .into_owned();
                Some((name.clone(), value))
            }
            Self::Query { .. } | Self::Body => None,
        }
    }
}

/// Secret selectors a recipe value template may reference besides the bare `{secret}`.
pub const TEMPLATE_SECRET_FIELDS: &[&str] = &["basic", "basic_user"];

static SECRET_TEMPLATE_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r"\{secret(?:\.([A-Za-z0-9_]+))?\}").expect("valid secret template regex")
});

/// Return the single secret selector referenced by an inject value template
/// (`Ok(None)` for `{secret}`, `Ok(Some("basic"))` for `{secret.basic}`).
pub fn template_secret_field(template: &str) -> std::result::Result<Option<String>, String> {
    let refs: Vec<Option<String>> = SECRET_TEMPLATE_RE
        .captures_iter(template)
        .map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect();
    match refs.as_slice() {
        [] => Err(format!(
            "value template `{template}` does not reference `{{secret}}`"
        )),
        [single] => {
            if let Some(field) = single
                && !TEMPLATE_SECRET_FIELDS.contains(&field.as_str())
            {
                return Err(format!(
                    "unknown secret selector `{{secret.{field}}}` (allowed: {TEMPLATE_SECRET_FIELDS:?})"
                ));
            }
            Ok(single.clone())
        }
        _ => Err(format!(
            "value template `{template}` must reference the secret exactly once"
        )),
    }
}

/// Render an inject value template with the real secret material from `payload`.
/// Returns `None` when the payload cannot supply the selector the template needs.
pub fn render_secret_template(
    template: &str,
    payload: &sealmux_core::models::CredentialPayload,
) -> Option<Zeroizing<String>> {
    let field = template_secret_field(template).ok()?;
    let secret = payload.resolve_field(field.as_deref())?;
    let rendered = SECRET_TEMPLATE_RE.replace(template, |_: &regex::Captures<'_>| {
        secret.expose_secret().to_string()
    });
    Some(Zeroizing::new(rendered.into_owned()))
}

/// Parameterized per-tenant hostname template (e.g. `<project>.supabase.co`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainTemplate {
    /// Template hostname shown to users (`<project>.supabase.co`).
    pub template: String,
    /// Variable placeholder(s) inside `template` (`project`, or comma-separated
    /// `index,project,environment` for multi-variable hosts).
    pub variable: String,
    /// Question prompting the user for their tenant/resource identifier.
    pub prompt: String,
    /// Concrete example host (`xyzcompany.supabase.co`).
    pub example: String,
}

/// Optional read-only HTTP verification call for testing a stored credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifySpec {
    /// HTTP method (`GET` or `POST`).
    #[serde(default = "default_verify_method")]
    pub method: String,
    /// Verification endpoint URL (must belong to provider's allowlisted domain).
    pub url: String,
    /// HTTP status codes considered successful (defaults to `[200]`).
    #[serde(default = "default_expected_status")]
    pub expected_status: Vec<u16>,
    /// Static non-secret headers (e.g. `anthropic-version`, `Accept`).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Optional non-secret JSON body (e.g. GraphQL `{ viewer { login } }`).
    #[serde(default)]
    pub body: Option<String>,
    /// Dot-separated JSON paths of non-secret identity fields to display.
    #[serde(default)]
    pub identity_fields: Vec<String>,
}

fn default_verify_method() -> String {
    "GET".to_string()
}

fn default_expected_status() -> Vec<u16> {
    vec![200]
}

/// Preset OAuth scope bundle with a plain-English explanation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopePreset {
    /// Preset identifier (`gmail-read`, `calendar`, etc.).
    pub id: String,
    /// Human-friendly label.
    pub label: String,
    /// Plain-language explanation of what this scope bundle allows.
    pub description: String,
    /// OAuth scopes included in this preset.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Current provider recipe schema version (`schema_version:` at the top of a bundle file).
/// Version 1 is the original field set; version 2 adds support/verification metadata.
pub const PROVIDER_SCHEMA_VERSION: u32 = 2;

/// How completely SealMux can broker this provider's documented authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SupportLevel {
    /// The documented auth scheme is fully expressible with header/query injection.
    #[default]
    Full,
    /// Works for a documented subset (see `limitations`).
    Partial,
    /// The documented scheme cannot be brokered safely (request signing, secret in the URL
    /// path or body, token exchange, ...). No inject rules are ever applied.
    Unsupported,
}

impl SupportLevel {
    /// Canonical lowercase identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Evidence level behind a recipe's hosts and auth scheme. There is deliberately no
/// "live verified" state: a recipe file can never claim a successful authenticated test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerificationStatus {
    /// Hosts and auth scheme were read from the vendor's official documentation.
    Documented,
    /// Some details rest on partial evidence; see `limitations` / `notes`.
    Experimental,
    /// Not reviewed against official documentation yet.
    #[default]
    Unreviewed,
}

impl VerificationStatus {
    /// Canonical lowercase identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Documented => "documented",
            Self::Experimental => "experimental",
            Self::Unreviewed => "unreviewed",
        }
    }
}

/// Documentation provenance for a recipe.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationInfo {
    /// Evidence level.
    #[serde(default)]
    pub status: VerificationStatus,
    /// Official HTTPS documentation URLs the recipe was checked against.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Date of the last documentation review (`YYYY-MM-DD`).
    #[serde(default)]
    pub reviewed: Option<String>,
    /// Optional confidence stated by the recipe author. It is never used as validation evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    /// Facts the recipe author could not confirm.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncertainties: Vec<String>,
}

/// HTTP Basic (RFC 7617) prompts for `kind: login_password` recipes using `{secret.basic}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BasicAuthSpec {
    /// Prompt label for the Basic username (e.g. `Account SID`).
    pub username_label: String,
    /// Prompt label for the Basic password (e.g. `Auth token`).
    pub password_label: String,
    /// Documented constant username (e.g. Mailgun `api`); the user is then not asked for one.
    #[serde(default)]
    pub fixed_username: Option<String>,
}

/// Complete YAML definition for an external service/API provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSpec {
    /// Canonical lowercase provider identifier (`openai`, `github`, `google`, ...).
    pub id: String,
    /// Display name shown in CLI and UI (`OpenAI`, `GitHub`, `Google / Gemini`).
    pub display_name: String,
    /// Searchable aliases including alternate names, common typos, and Turkish terms.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Logical category (`ai`, `code`, `cloud`, `payments`, `comms`, `data`, `design`, `productivity`, `other`).
    #[serde(default = "default_provider_category")]
    pub category: String,
    /// Default credential kind (`api_key`, `oauth2`, `basic`, ...).
    #[serde(default = "default_credential_kind")]
    pub kind: CredentialKind,
    /// Suggested handle prefix when creating a new credential (`github_personal`).
    #[serde(default)]
    pub default_handle: Option<String>,
    /// Official key creation / developer portal URL (falls back to `docs_url`).
    #[serde(default)]
    pub create_key_url: Option<String>,
    /// Documentation URL where the user can obtain a key or OAuth app.
    #[serde(default)]
    pub docs_url: Option<String>,
    /// Default Domain-Lock patterns (narrowest official host set).
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Parameterized domain templates for multi-tenant/resource hosts.
    #[serde(default)]
    pub domain_templates: Vec<DomainTemplate>,
    /// Environment variable exact names or `_`-terminated prefixes for `sealmux import`.
    #[serde(default)]
    pub env_var_names: Vec<String>,
    /// Search keywords for agent setup recommendations.
    #[serde(default)]
    pub keywords: Vec<String>,
    /// Regex patterns used to auto-detect pasted secrets locally.
    #[serde(default)]
    pub key_patterns: Vec<KeyPatternSpec>,
    /// Allowed secret injection locations (`header:...`, `query:...`, `body`).
    #[serde(default)]
    pub inject: Vec<String>,
    /// Optional OAuth preset recipe ID (`google`, `github`, `microsoft`, ...).
    #[serde(default)]
    pub oauth_preset: Option<String>,
    /// Concise guidance notes for users and AI assistants.
    #[serde(default)]
    pub notes: Option<String>,
    /// Optional read-only identity/health check specification.
    #[serde(default)]
    pub verify: Option<VerifySpec>,
    /// Optional OAuth scope presets.
    #[serde(default)]
    pub scope_presets: Vec<ScopePreset>,
    /// Step-by-step instructions when OAuth client ID is not yet configured.
    #[serde(default)]
    pub oauth_setup_guide: Vec<String>,
    /// How completely SealMux can broker this provider (`full`, `partial`, `unsupported`).
    #[serde(default)]
    pub support: SupportLevel,
    /// Known gaps, required for `partial` and `unsupported` recipes.
    #[serde(default)]
    pub limitations: Vec<String>,
    /// Documentation provenance of the recipe.
    #[serde(default)]
    pub verification: VerificationInfo,
    /// Deprecation notice when the vendor retired or replaced this API.
    #[serde(default)]
    pub deprecated: Option<String>,
    /// HTTP Basic prompts (required when an inject rule uses `{secret.basic}`).
    #[serde(default)]
    pub basic_auth: Option<BasicAuthSpec>,
    /// User recipes only: explicitly replace the built-in recipe with the same `id`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub override_builtin: bool,
}

fn default_credential_kind() -> CredentialKind {
    CredentialKind::ApiKey
}

fn default_provider_category() -> String {
    "other".to_string()
}

impl ProviderSpec {
    /// Header names to pin on a newly enrolled credential.
    pub fn enrollment_headers(&self) -> Option<Vec<String>> {
        if self.support != SupportLevel::Unsupported && self.inject.is_empty() {
            return None;
        }
        Some(
            self.parsed_inject_rules()
                .into_iter()
                .filter_map(|rule| match rule {
                    InjectRule::Header { name, .. } => Some(name),
                    _ => None,
                })
                .collect(),
        )
    }

    /// Query parameters to pin on a newly enrolled credential. Request-time checks only know the
    /// built-in registry, so a user recipe's query rule must travel with the credential.
    pub fn enrollment_query_params(&self) -> Vec<String> {
        self.parsed_inject_rules()
            .into_iter()
            .filter_map(|rule| match rule {
                InjectRule::Query { param, .. } => Some(param),
                _ => None,
            })
            .collect()
    }

    /// Parse `inject:` rules into strongly-typed `InjectRule` values.
    /// If `inject` is empty, defaults to `Authorization: Bearer {secret}`.
    /// `support: unsupported` recipes never yield rules (fail closed).
    pub fn parsed_inject_rules(&self) -> Vec<InjectRule> {
        if self.support == SupportLevel::Unsupported {
            return Vec::new();
        }
        if self.inject.is_empty() {
            return vec![InjectRule::Header {
                name: "Authorization".to_string(),
                value_template: "Bearer {secret}".to_string(),
            }];
        }
        self.inject
            .iter()
            .filter_map(|raw| InjectRule::parse(raw).ok())
            .collect()
    }

    /// Suggested base handle for this provider (`default_handle` or `<id>_personal`).
    pub fn base_handle(&self) -> String {
        self.default_handle
            .clone()
            .unwrap_or_else(|| format!("{}_personal", self.id))
    }

    /// Primary SDK environment variable name (first `env_var_names` entry, else `<ID>_API_KEY`).
    pub fn primary_env_var(&self) -> String {
        if let Some(raw) = self.env_var_names.first() {
            let clean = raw.trim();
            if clean.ends_with('_') {
                return format!("{clean}API_KEY");
            }
            return clean.to_string();
        }
        format!("{}_API_KEY", self.id.to_ascii_uppercase())
    }

    /// Official URL where a key or OAuth app is created (`create_key_url` or `docs_url`).
    pub fn effective_create_key_url(&self) -> Option<&str> {
        self.create_key_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.docs_url.as_deref().filter(|s| !s.trim().is_empty()))
    }
}

/// Wrapper struct supporting multi-provider YAML files (`providers: [...]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderBundleYaml {
    #[serde(default)]
    schema_version: Option<u32>,
    providers: Vec<ProviderSpec>,
}

#[derive(Debug, Clone)]
struct CompiledPattern {
    regex: Regex,
    confidence: Confidence,
    description: String,
}

#[derive(Debug, Clone)]
struct CompiledProvider {
    spec: ProviderSpec,
    patterns: Vec<CompiledPattern>,
}

impl CompiledProvider {
    fn new(spec: ProviderSpec, warnings: &mut Vec<ProviderLoadWarning>) -> Self {
        let patterns = compile_patterns(&spec, warnings);
        Self { spec, patterns }
    }
}

/// Non-fatal diagnostic emitted when loading user YAML files in `~/.sealmux/providers/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderLoadWarning {
    /// Path of the offending YAML file.
    pub file: PathBuf,
    /// 1-based line number when available from the YAML parser.
    pub line: Option<usize>,
    /// Human-readable diagnostic message (never contains secret values).
    pub message: String,
}

/// Ranked provider match returned by [`ProviderRegistry::detect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionCandidate {
    /// Matched provider identifier (`github`, `openai`, etc.).
    pub provider_id: String,
    /// Provider display name (`GitHub`, `OpenAI`, etc.).
    pub display_name: String,
    /// Match confidence (`high`, `medium`, `low`).
    pub confidence: Confidence,
    /// Explanation of why this pattern matched (never contains secret characters).
    pub reason: String,
}

/// Outcome of local secret format and entropy detection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionResult {
    /// Matching providers ordered from highest to lowest confidence.
    pub candidates: Vec<DetectionCandidate>,
    /// Warning if the pasted text looks like a URL, sentence, or low-entropy non-secret.
    pub non_secret_warning: Option<String>,
    /// Shannon entropy (bits per character) of the trimmed input.
    pub shannon_entropy: f64,
    /// Character length of the trimmed input.
    pub trimmed_len: usize,
}

// Generated by build.rs from every file under `recipes/providers/` (sorted, deterministic).
include!(concat!(env!("OUT_DIR"), "/builtin_providers.rs"));

/// Merged registry of built-in and user-supplied provider definitions.
#[derive(Debug, Clone)]
pub struct ProviderRegistry {
    providers: Vec<CompiledProvider>,
    index_by_id: BTreeMap<String, usize>,
    index_by_name: BTreeMap<String, usize>,
}

impl ProviderRegistry {
    /// Return a cached instance containing only the built-in YAML recipes.
    pub fn builtin() -> &'static Self {
        static BUILTIN: OnceLock<ProviderRegistry> = OnceLock::new();
        BUILTIN.get_or_init(|| {
            let (registry, warnings) = Self::load_with_diagnostics(None);
            debug_assert!(
                warnings.is_empty(),
                "built-in provider recipes produced warnings: {warnings:?}"
            );
            registry
        })
    }

    /// Load built-in providers merged with optional `~/.sealmux/providers/*.yaml` files.
    pub fn load(user_dir: Option<&Path>) -> Self {
        Self::load_with_diagnostics(user_dir).0
    }

    /// Load built-in providers merged with optional user YAML files, returning non-fatal
    /// warnings with file path and line numbers for invalid user files or regexes.
    ///
    /// The compiled built-ins are reused, so a call costs only the user files.
    pub fn load_with_diagnostics(user_dir: Option<&Path>) -> (Self, Vec<ProviderLoadWarning>) {
        match user_dir {
            Some(dir) => Self::builtin().with_user_recipes(dir),
            None => Self::compile_builtin(),
        }
    }

    fn compile_builtin() -> (Self, Vec<ProviderLoadWarning>) {
        let mut providers: Vec<CompiledProvider> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut warnings = Vec::new();

        for (virtual_path, content) in BUILTIN_PROVIDER_YAMLS {
            let path = Path::new(virtual_path);
            for spec in parse_recipe_file(path, content, &mut warnings) {
                if seen.contains(&spec.id) {
                    warnings.push(ProviderLoadWarning {
                        file: path.to_path_buf(),
                        line: None,
                        message: format!("duplicate built-in provider id `{}`", spec.id),
                    });
                    continue;
                }
                if accept_spec(path, &spec, RecipeOrigin::Builtin, &mut warnings) {
                    seen.insert(spec.id.clone());
                    providers.push(CompiledProvider::new(spec, &mut warnings));
                }
            }
        }
        (Self::from_compiled(providers, &mut warnings), warnings)
    }

    fn with_user_recipes(&self, dir: &Path) -> (Self, Vec<ProviderLoadWarning>) {
        let mut warnings = Vec::new();
        let mut yaml_paths: Vec<PathBuf> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.is_file()
                    && matches!(
                        path.extension().and_then(|s| s.to_str()),
                        Some("yaml") | Some("yml")
                    )
            })
            .collect();
        yaml_paths.sort();

        let mut providers = self.providers.clone();
        let mut user_ids: HashSet<String> = HashSet::new();
        for path in yaml_paths {
            let mut content = String::new();
            if let Err(err) = std::fs::File::open(&path).and_then(|file| {
                file.take(MAX_RECIPE_FILE_BYTES as u64 + 1)
                    .read_to_string(&mut content)
            }) {
                warnings.push(ProviderLoadWarning {
                    file: path,
                    line: None,
                    message: format!("failed to read provider YAML: {err}"),
                });
                continue;
            }
            for spec in parse_recipe_file(&path, &content, &mut warnings) {
                if !user_ids.insert(spec.id.clone()) {
                    warnings.push(ProviderLoadWarning {
                        file: path.clone(),
                        line: None,
                        message: format!(
                            "provider `{}` is defined more than once in user recipes; keeping the first",
                            spec.id
                        ),
                    });
                    continue;
                }
                let replaces = self.providers.iter().position(|p| p.spec.id == spec.id);
                if replaces.is_some() && !spec.override_builtin {
                    warnings.push(ProviderLoadWarning {
                        file: path.clone(),
                        line: None,
                        message: format!(
                            "provider `{}` is built in; set `override_builtin: true` to replace it (user recipe ignored)",
                            spec.id
                        ),
                    });
                    continue;
                }
                if !accept_spec(&path, &spec, RecipeOrigin::User, &mut warnings) {
                    continue;
                }
                let compiled = CompiledProvider::new(spec, &mut warnings);
                match replaces {
                    Some(idx) => providers[idx] = compiled,
                    None => providers.push(compiled),
                }
            }
        }
        (Self::from_compiled(providers, &mut warnings), warnings)
    }

    fn from_compiled(
        providers: Vec<CompiledProvider>,
        warnings: &mut Vec<ProviderLoadWarning>,
    ) -> Self {
        for issue in validate_registry_collisions(providers.iter().map(|p| &p.spec)) {
            warnings.push(ProviderLoadWarning {
                file: PathBuf::from(format!("provider:{}", issue.provider)),
                line: None,
                message: format!("{}: {}", issue.field, issue.message),
            });
        }

        let mut index_by_id = BTreeMap::new();
        let mut index_by_name = BTreeMap::new();
        for (idx, CompiledProvider { spec, .. }) in providers.iter().enumerate() {
            index_by_id.insert(spec.id.to_ascii_lowercase(), idx);
            for name in [&spec.id, &spec.display_name]
                .into_iter()
                .chain(&spec.aliases)
            {
                let key = normalize_lookup_token(name);
                if !key.is_empty() {
                    index_by_name.entry(key).or_insert(idx);
                }
            }
        }
        Self {
            providers,
            index_by_id,
            index_by_name,
        }
    }

    /// Iterate over all loaded providers in deterministic registry order.
    pub fn list(&self) -> impl Iterator<Item = &ProviderSpec> {
        self.providers.iter().map(|entry| &entry.spec)
    }

    /// Look up a provider by case-insensitive ID (`"github"`, `"openai"`).
    pub fn get(&self, id: &str) -> Option<&ProviderSpec> {
        let key = id.trim().to_ascii_lowercase();
        self.index_by_id
            .get(&key)
            .and_then(|&idx| self.providers.get(idx))
            .map(|entry| &entry.spec)
    }

    /// Detect matching providers locally from a secret value without ever copying
    /// secret bytes into the returned `reason`, warnings, or candidate fields.
    pub fn detect(&self, secret: &SecretString) -> DetectionResult {
        let trimmed = Zeroizing::new(secret.expose_secret().trim().to_string());
        let trimmed_len = trimmed.chars().count();
        let shannon_entropy = shannon_entropy_bits(trimmed.as_str());

        let mut candidates = Vec::new();
        if trimmed_len > 0 {
            for entry in &self.providers {
                let mut best: Option<(Confidence, String)> = None;
                for pat in &entry.patterns {
                    if pat.regex.is_match(trimmed.as_str()) {
                        let should_replace = best
                            .as_ref()
                            .is_none_or(|(prev_conf, _)| pat.confidence > *prev_conf);
                        if should_replace {
                            let reason = if pat.description.trim().is_empty() {
                                format!(
                                    "Matched {} pattern ({} confidence)",
                                    entry.spec.display_name, pat.confidence
                                )
                            } else {
                                format!("{} ({} confidence)", pat.description, pat.confidence)
                            };
                            best = Some((pat.confidence, reason));
                        }
                    }
                }
                if let Some((confidence, reason)) = best {
                    candidates.push(DetectionCandidate {
                        provider_id: entry.spec.id.clone(),
                        display_name: entry.spec.display_name.clone(),
                        confidence,
                        reason,
                    });
                }
            }
        }

        // Highest confidence first, then deterministic provider_id ascending.
        candidates.sort_by(|a, b| {
            b.confidence
                .cmp(&a.confidence)
                .then_with(|| a.provider_id.cmp(&b.provider_id))
        });

        let non_secret_warning = classify_non_secret_warning(
            trimmed.as_str(),
            trimmed_len,
            shannon_entropy,
            &candidates,
        );

        DetectionResult {
            candidates,
            non_secret_warning,
            shannon_entropy,
            trimmed_len,
        }
    }

    /// Infer default target domains for an environment variable key (used by `sealmux import`).
    pub fn infer_domains_for_env_key(&self, key: &str) -> Vec<String> {
        self.infer_provider_for_env_key(key)
            .map(|spec| spec.allowed_domains.clone())
            .unwrap_or_default()
    }

    /// Infer the matching provider spec from an environment variable key.
    pub fn infer_provider_for_env_key(&self, key: &str) -> Option<&ProviderSpec> {
        let upper = key.trim().to_ascii_uppercase();
        if upper.is_empty() {
            return None;
        }
        for entry in &self.providers {
            for pat in &entry.spec.env_var_names {
                let pat_upper = pat.trim().to_ascii_uppercase();
                if (pat_upper.ends_with('_') && upper.starts_with(&pat_upper)) || upper == pat_upper
                {
                    return Some(&entry.spec);
                }
            }
        }
        None
    }

    /// Suggest providers matching a natural-language user or agent description
    /// (for example `"I need to call the GitHub API to open PRs"` or Turkish `"Stripe anahtarım"`).
    pub fn suggest_by_text(&self, need: &str) -> Vec<&ProviderSpec> {
        self.score_by_text(need)
            .into_iter()
            .map(|(_, spec)| spec)
            .collect()
    }

    /// Fuzzy search providers by ID, aliases, display name, category, keywords, or typos.
    pub fn search(&self, query: &str) -> Vec<&ProviderSpec> {
        self.suggest_by_text(query)
    }

    /// Resolve a provider by exact ID or exact alias (case-insensitive).
    pub fn resolve_id_or_alias(&self, query: &str) -> Option<&ProviderSpec> {
        if let Some(exact) = self.get(query) {
            return Some(exact);
        }
        self.index_by_name
            .get(&normalize_lookup_token(query))
            .map(|&idx| &self.providers[idx].spec)
    }

    /// Score matching providers with numeric relevance weights (used by `howto` and `search`).
    pub fn score_by_text(&self, query: &str) -> Vec<(usize, &ProviderSpec)> {
        let lower = fold_turkish_lower(query);
        if lower.is_empty() {
            return Vec::new();
        }
        let tokens: Vec<String> = lower
            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .map(normalize_lookup_token)
            .filter(|t| t.len() >= 2)
            .collect();
        let norm_full = normalize_lookup_token(&lower);

        let mut scored: Vec<(usize, &ProviderSpec)> = self
            .providers
            .iter()
            .filter_map(|entry| {
                let spec = &entry.spec;
                let mut score = 0usize;
                let id_l = fold_turkish_lower(&spec.id);
                let id_norm = normalize_lookup_token(&spec.id);
                let name_l = fold_turkish_lower(&spec.display_name);
                let name_norm = normalize_lookup_token(&spec.display_name);
                let cat_l = fold_turkish_lower(&spec.category);

                if norm_full == id_norm || norm_full == name_norm {
                    score += 50;
                } else if contains_word(&lower, &id_l) || lower.contains(&id_l) {
                    score += 18;
                }
                if lower.contains(&name_l) {
                    score += if name_l.contains(' ') { 24 } else { 16 };
                }

                for alias in &spec.aliases {
                    let alias_l = fold_turkish_lower(alias);
                    let alias_spaced = alias_l.replace(['-', '_'], " ");
                    let alias_norm = normalize_lookup_token(alias);
                    if norm_full == alias_norm {
                        score += 45;
                    } else if contains_word(&lower, &alias_l)
                        || contains_word(&lower, &alias_spaced)
                        || (alias_spaced.len() >= 4 && lower.contains(&alias_spaced))
                    {
                        score += if alias_spaced.contains(' ') { 22 } else { 15 };
                    }
                }

                if tokens.contains(&cat_l) {
                    score += 6;
                }

                for dom in &spec.allowed_domains {
                    let dom_clean = dom.trim_start_matches("*.").to_ascii_lowercase();
                    if !dom_clean.is_empty() && lower.contains(&dom_clean) {
                        score += 14;
                    }
                }
                for tmpl in &spec.domain_templates {
                    let base = tmpl
                        .template
                        .split('.')
                        .skip(1)
                        .collect::<Vec<_>>()
                        .join(".")
                        .to_ascii_lowercase();
                    if !base.is_empty() && lower.contains(&base) {
                        score += 14;
                    }
                }

                for kw in &spec.keywords {
                    let kw_l = fold_turkish_lower(kw);
                    let kw_norm = normalize_lookup_token(kw);
                    if contains_word(&lower, &kw_l) {
                        score += 9;
                    } else if tokens.contains(&kw_norm) {
                        score += 8;
                    } else if kw_l.len() >= 4 && lower.contains(&kw_l) {
                        score += 5;
                    }
                }

                // Typo tolerance against provider id & aliases (Levenshtein <= 2 for >=4 chars)
                for tok in &tokens {
                    if tok.len() >= 4 {
                        if levenshtein_distance(tok, &id_norm) <= 1 && id_norm.len() >= 4 {
                            score += 12;
                        } else if levenshtein_distance(tok, &id_norm) == 2 && tok.len() >= 6 {
                            score += 7;
                        }
                        for alias in &spec.aliases {
                            let anorm = normalize_lookup_token(alias);
                            if anorm.len() >= 4 && levenshtein_distance(tok, &anorm) <= 1 {
                                score += 11;
                            }
                        }
                    }
                }

                if score > 0 { Some((score, spec)) } else { None }
            })
            .collect();

        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        scored
    }
}

fn fold_turkish_lower(raw: &str) -> String {
    raw.trim()
        .chars()
        .map(|ch| match ch {
            'ı' | 'İ' | 'I' => 'i',
            'ğ' | 'Ğ' => 'g',
            'ü' | 'Ü' => 'u',
            'ş' | 'Ş' => 's',
            'ö' | 'Ö' => 'o',
            'ç' | 'Ç' => 'c',
            other => other.to_ascii_lowercase(),
        })
        .collect()
}

pub(crate) fn normalize_lookup_token(raw: &str) -> String {
    fold_turkish_lower(raw)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == ' ')
        .collect::<String>()
        .replace(['-', ' '], "_")
}

fn contains_word(haystack_lower: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let bytes = haystack_lower.as_bytes();
    let nbytes = needle_lower.as_bytes();
    if nbytes.len() > bytes.len() {
        return false;
    }
    let mut start = 0;
    while let Some(rel) = haystack_lower[start..].find(needle_lower) {
        let abs = start + rel;
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let right_idx = abs + nbytes.len();
        let right_ok = right_idx == bytes.len() || !bytes[right_idx].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
        if start >= bytes.len() {
            break;
        }
    }
    false
}

fn levenshtein_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

/// Propose a sanitized, deduplicated handle name (`github_personal`, `github_personal_2`, ...).
pub fn propose_handle(base: &str, existing_handles: &[&str]) -> String {
    let mut sanitized = String::new();
    let mut prev_underscore = false;
    for ch in base.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            sanitized.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if (ch == '_'
            || ch == '-'
            || ch == '.'
            || ch == '@'
            || ch == '+'
            || ch.is_whitespace())
            && !prev_underscore
            && !sanitized.is_empty()
        {
            sanitized.push('_');
            prev_underscore = true;
        }
    }
    while sanitized.ends_with('_') {
        sanitized.pop();
    }
    if sanitized.is_empty() {
        sanitized = "secret".to_string();
    }
    if sanitized.len() > 56 {
        sanitized.truncate(56);
        sanitized.truncate(sanitized.trim_end_matches('_').len());
    }

    let existing: HashSet<String> = existing_handles
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    if !existing.contains(&sanitized) {
        return sanitized;
    }

    let mut suffix = 2usize;
    loop {
        let candidate = format!("{sanitized}_{suffix}");
        if !existing.contains(&candidate) {
            return candidate;
        }
        suffix += 1;
    }
}

/// Upper bound for one recipe file; larger files are rejected before parsing.
pub const MAX_RECIPE_FILE_BYTES: usize = 512 * 1024;

/// Validate `spec`, record findings as warnings and report whether it may be loaded.
fn accept_spec(
    path: &Path,
    spec: &ProviderSpec,
    origin: RecipeOrigin,
    warnings: &mut Vec<ProviderLoadWarning>,
) -> bool {
    let mut ok = true;
    for issue in validate_provider_spec(spec, origin) {
        // Query-injection advisories are expected for documented query-auth providers.
        if issue.severity == Severity::Warning && issue.field == "inject" {
            continue;
        }
        if issue.severity == Severity::Error {
            ok = false;
        }
        warnings.push(ProviderLoadWarning {
            file: path.to_path_buf(),
            line: None,
            message: format!(
                "provider `{}` {}: {}{}",
                issue.provider,
                issue.field,
                issue.message,
                if issue.severity == Severity::Error {
                    " (recipe rejected)"
                } else {
                    ""
                }
            ),
        });
    }
    ok
}

/// Parse one recipe file (bundle `providers: [...]` or a single spec). Unknown fields and
/// unknown schema versions are rejected so typos never silently drop security settings.
fn parse_recipe_file(
    path: &Path,
    content: &str,
    warnings: &mut Vec<ProviderLoadWarning>,
) -> Vec<ProviderSpec> {
    let warn = |warnings: &mut Vec<ProviderLoadWarning>, line, message: String| {
        warnings.push(ProviderLoadWarning {
            file: path.to_path_buf(),
            line,
            message,
        });
    };
    if content.len() > MAX_RECIPE_FILE_BYTES {
        warn(
            warnings,
            None,
            format!("provider YAML larger than {MAX_RECIPE_FILE_BYTES} bytes; skipping"),
        );
        return Vec::new();
    }
    let is_bundle = serde_norway::from_str::<serde_norway::Value>(content)
        .ok()
        .and_then(|v| v.as_mapping().map(|m| m.contains_key("providers")))
        .unwrap_or(false);
    let parsed = if is_bundle {
        serde_norway::from_str::<ProviderBundleYaml>(content)
            .map(|bundle| (bundle.schema_version, bundle.providers))
    } else {
        serde_norway::from_str::<ProviderSpec>(content).map(|single| (None, vec![single]))
    };
    let (version, specs) = match parsed {
        Ok(ok) => ok,
        Err(err) => {
            warn(
                warnings,
                err.location().map(|loc| loc.line()),
                format!("invalid provider YAML: {err}"),
            );
            return Vec::new();
        }
    };
    if let Some(v) = version
        && !(1..=PROVIDER_SCHEMA_VERSION).contains(&v)
    {
        warn(
            warnings,
            None,
            format!(
                "unsupported schema_version {v} (this SealMux understands 1..={PROVIDER_SCHEMA_VERSION}); skipping file"
            ),
        );
        return Vec::new();
    }
    specs
        .into_iter()
        .map(|mut spec| {
            spec.id = spec.id.trim().to_ascii_lowercase();
            spec
        })
        .collect()
}

fn compile_patterns(
    spec: &ProviderSpec,
    warnings: &mut Vec<ProviderLoadWarning>,
) -> Vec<CompiledPattern> {
    let mut compiled = Vec::with_capacity(spec.key_patterns.len());
    for pat in &spec.key_patterns {
        let built = regex::RegexBuilder::new(&pat.regex)
            .size_limit(KEY_PATTERN_SIZE_LIMIT)
            .dfa_size_limit(KEY_PATTERN_SIZE_LIMIT)
            .build();
        match built {
            Ok(regex) => compiled.push(CompiledPattern {
                regex,
                confidence: pat.confidence,
                description: pat.description.clone(),
            }),
            Err(err) => warnings.push(ProviderLoadWarning {
                file: PathBuf::from(format!("provider:{}", spec.id)),
                line: None,
                message: format!("invalid key_pattern regex `{}`: {err}", pat.regex),
            }),
        }
    }
    compiled
}

fn shannon_entropy_bits(input: &str) -> f64 {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn classify_non_secret_warning(
    trimmed: &str,
    trimmed_len: usize,
    entropy: f64,
    candidates: &[DetectionCandidate],
) -> Option<String> {
    if trimmed_len == 0 {
        return Some("Input is empty; no secret characters provided.".to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(
            "Input looks like a URL rather than an API secret. Double-check before saving."
                .to_string(),
        );
    }

    if trimmed.contains('\n') || trimmed.split_whitespace().count() > 2 {
        return Some(
            "Input contains multiple words or line breaks, which looks like prose rather than an API key."
                .to_string(),
        );
    }

    if trimmed_len < 8 {
        return Some(
            "Input is unusually short (< 8 characters) for an API key or token.".to_string(),
        );
    }

    if candidates.is_empty() && entropy < 2.2 {
        return Some(format!(
            "Input has very low Shannon entropy ({entropy:.2} bits/char) and does not match any known secret format."
        ));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn fake_suffix(len: usize, seed: char) -> String {
        let alphabet = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        let start = (seed as usize) % alphabet.len();
        alphabet
            .chars()
            .cycle()
            .skip(start)
            .take(len)
            .collect::<String>()
    }

    #[test]
    fn table_driven_provider_detection_covers_all_required_prefixes() {
        let reg = ProviderRegistry::builtin();

        let cases: &[(&str, &str, Confidence)] = &[
            (
                "openai",
                &format!("sk-proj-{}", fake_suffix(32, 'a')),
                Confidence::High,
            ),
            (
                "anthropic",
                &format!("sk-ant-api03-{}", fake_suffix(32, 'b')),
                Confidence::High,
            ),
            (
                "github",
                &format!("ghp_{}", fake_suffix(36, 'c')),
                Confidence::High,
            ),
            (
                "github",
                &format!("github_pat_{}", fake_suffix(36, 'd')),
                Confidence::High,
            ),
            (
                "github",
                &format!("gho_{}", fake_suffix(36, 'e')),
                Confidence::High,
            ),
            (
                "gitlab",
                &format!("glpat-{}", fake_suffix(24, 'f')),
                Confidence::High,
            ),
            (
                "slack",
                &format!("xoxb-{}", fake_suffix(28, 'g')),
                Confidence::High,
            ),
            (
                "slack",
                &format!("xoxp-{}", fake_suffix(28, 'h')),
                Confidence::High,
            ),
            (
                "google",
                &format!("AIzaSy{}", fake_suffix(33, 'i')),
                Confidence::High,
            ),
            (
                "stripe",
                &format!("sk_live_{}", fake_suffix(24, 'j')),
                Confidence::High,
            ),
            (
                "stripe",
                &format!("sk_test_{}", fake_suffix(24, 'k')),
                Confidence::High,
            ),
            (
                "stripe",
                &format!("rk_live_{}", fake_suffix(24, 'l')),
                Confidence::High,
            ),
            (
                "huggingface",
                &format!("hf_{}", fake_suffix(30, 'm')),
                Confidence::High,
            ),
            (
                "replicate",
                &format!("r8_{}", fake_suffix(30, 'n')),
                Confidence::High,
            ),
            (
                "groq",
                &format!("gsk_{}", fake_suffix(32, 'o')),
                Confidence::High,
            ),
            (
                "perplexity",
                &format!("pplx-{}", fake_suffix(32, 'p')),
                Confidence::High,
            ),
            (
                "xai",
                &format!("xai-{}", fake_suffix(32, 'q')),
                Confidence::High,
            ),
            ("aws", concat!("AKIA", "IOSFODNN7EXAMPLE"), Confidence::High),
            (
                "notion",
                &format!("ntn_{}", fake_suffix(32, 'r')),
                Confidence::High,
            ),
            (
                "notion",
                &format!("secret_{}", fake_suffix(32, 's')),
                Confidence::Medium,
            ),
            (
                "linear",
                &format!("lin_api_{}", fake_suffix(32, 't')),
                Confidence::High,
            ),
            (
                "openrouter",
                "sk-or-v1-0123456789abcdef0123456789abcdef",
                Confidence::High,
            ),
            (
                "resend",
                &format!("re_{}", fake_suffix(24, 'u')),
                Confidence::High,
            ),
            (
                "sendgrid",
                &format!("SG.{}.{}", fake_suffix(22, 'v'), fake_suffix(24, 'w')),
                Confidence::High,
            ),
            (
                "posthog",
                &format!("phx_{}", fake_suffix(28, 'x')),
                Confidence::High,
            ),
            (
                "figma",
                &format!("figd_{}", fake_suffix(30, 'y')),
                Confidence::High,
            ),
            (
                "supabase",
                &format!("sbp_{}", fake_suffix(32, 'z')),
                Confidence::High,
            ),
        ];

        for (expected_provider, fake_secret, expected_conf) in cases {
            let res = reg.detect(&SecretString::from((*fake_secret).to_string()));
            assert!(
                res.non_secret_warning.is_none(),
                "unexpected warning for {expected_provider}: {:?}",
                res.non_secret_warning
            );
            assert!(
                !res.candidates.is_empty(),
                "expected detection match for {expected_provider}"
            );
            let top = &res.candidates[0];
            assert_eq!(top.provider_id, *expected_provider);
            assert_eq!(top.confidence, *expected_conf);
            assert!(
                !top.reason.contains(fake_secret),
                "candidate reason leaked secret for {expected_provider}"
            );
        }
    }

    #[test]
    fn handles_whitespace_newlines_wrong_lengths_ambiguous_and_non_secrets() {
        let reg = ProviderRegistry::builtin();

        // Whitespace and newlines around pasted key still detect cleanly
        let padded = format!("  \r\n\tghp_{}\n  ", fake_suffix(36, 'a'));
        let res = reg.detect(&SecretString::from(padded));
        assert_eq!(res.candidates[0].provider_id, "github");
        assert_eq!(res.candidates[0].confidence, Confidence::High);

        // Wrong lengths do not falsely match strict patterns
        for too_short in ["ghp_abc", "AKIA123", "AIza12", "lin_api_short"] {
            let short_res = reg.detect(&SecretString::from(too_short.to_string()));
            assert!(
                short_res.candidates.is_empty(),
                "`{too_short}` should not match strict patterns: {:?}",
                short_res.candidates
            );
        }

        // Generic sk-<hex> is OpenAI at medium confidence only. DeepSeek publishes no key
        // format, so the registry must not claim one (no invented key patterns).
        let ambiguous = concat!("sk", "-0123456789abcdef0123456789abcdef");
        let amb_res = reg.detect(&SecretString::from(ambiguous.to_string()));
        assert_eq!(amb_res.candidates[0].provider_id, "openai");
        assert_eq!(amb_res.candidates[0].confidence, Confidence::Medium);
        assert!(
            amb_res
                .candidates
                .iter()
                .all(|c| c.provider_id != "deepseek")
        );

        // Non-secrets trigger helpful warnings and zero candidates
        for junk in [
            "",
            "https://api.github.com/user",
            "hello this is not a secret sentence",
            "tiny",
            "aaaaaaaaaaaaaaaaaaaa",
        ] {
            let junk_res = reg.detect(&SecretString::from(junk.to_string()));
            assert!(junk_res.candidates.is_empty());
            let warning = junk_res
                .non_secret_warning
                .expect("expected non-secret warning");
            if !junk.is_empty() && junk.len() > 8 {
                assert!(!warning.contains(junk));
            }
        }
    }

    #[test]
    fn registry_merges_user_yaml_and_reports_invalid_yaml_with_line_number() {
        let dir = TempDir::new().expect("tempdir");

        // Custom provider extending built-ins
        fs::write(
            dir.path().join("acme.yaml"),
            r#"id: acme
display_name: Acme Cloud
kind: api_key
allowed_domains:
  - api.acme.example
key_patterns:
  - regex: "^acme_[A-Za-z0-9]{16,}$"
    confidence: high
    description: Acme API token
inject:
  - "header:X-Acme-Key: {secret}"
"#,
        )
        .expect("write acme.yaml");

        // Override built-in github display_name (explicit opt-in required)
        fs::write(
            dir.path().join("github_override.yaml"),
            r#"id: github
override_builtin: true
display_name: GitHub Enterprise Override
allowed_domains:
  - github.corp.example
key_patterns:
  - regex: "^ghe_[A-Za-z0-9]{24,}$"
    confidence: high
    description: Corporate GitHub token
inject:
  - "header:Authorization: Bearer {secret}"
"#,
        )
        .expect("write override");

        // Malformed YAML + bad regex must produce warnings without crashing
        let broken_path = dir.path().join("broken.yaml");
        fs::write(&broken_path, "id: broken\nallowed_domains: [unclosed\n")
            .expect("write broken.yaml");

        fs::write(
            dir.path().join("badregex.yaml"),
            r#"id: badregex
display_name: Bad Regex
key_patterns:
  - regex: "[unclosed"
    confidence: high
"#,
        )
        .expect("write badregex.yaml");

        let (reg, warnings) = ProviderRegistry::load_with_diagnostics(Some(dir.path()));
        assert!(reg.get("acme").is_some());
        assert_eq!(
            reg.get("github").expect("github").display_name,
            "GitHub Enterprise Override"
        );
        let det = reg.detect(&SecretString::from("acme_0123456789abcdef01".to_string()));
        assert_eq!(det.candidates[0].provider_id, "acme");

        assert!(
            warnings
                .iter()
                .any(|w| w.file == broken_path && w.line.is_some()),
            "expected file+line warning for broken.yaml: {warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.message.contains("invalid regex")),
            "expected regex warning: {warnings:?}"
        );
    }

    #[test]
    fn propose_handle_sanitizes_and_deduplicates() {
        assert_eq!(propose_handle("GitHub Personal", &[]), "github_personal");
        assert_eq!(
            propose_handle("github_personal", &["github_personal", "github_personal_2"]),
            "github_personal_3"
        );
        assert_eq!(propose_handle("!!!", &[]), "secret");
    }

    #[test]
    fn env_key_domain_inference_matches_all_legacy_mappings() {
        let reg = ProviderRegistry::builtin();
        assert_eq!(
            reg.infer_domains_for_env_key("OPENAI_API_KEY"),
            vec!["api.openai.com"]
        );
        assert_eq!(
            reg.infer_domains_for_env_key("CLAUDE_API_KEY"),
            vec!["api.anthropic.com"]
        );
        assert_eq!(
            reg.infer_domains_for_env_key("BRAVE_API_KEY"),
            vec!["api.search.brave.com"]
        );
        assert_eq!(
            reg.infer_domains_for_env_key("FLY_API_TOKEN"),
            vec!["api.machines.dev"]
        );
        // Atlassian hosts are per-tenant (`<site>.atlassian.net`): no default domain is inferred.
        assert!(reg.infer_domains_for_env_key("JIRA_TOKEN").is_empty());
        assert!(
            reg.infer_domains_for_env_key("CUSTOM_UNMAPPED_KEY")
                .is_empty()
        );
    }

    #[test]
    fn expanded_providers_are_registered_with_narrow_header_only_rules() {
        let (reg, warnings) = ProviderRegistry::load_with_diagnostics(None);
        assert!(
            warnings.is_empty(),
            "builtin provider warnings: {warnings:?}"
        );
        let expected = [
            "cerebras",
            "fireworks",
            "deepinfra",
            "sambanova",
            "siliconflow",
            "voyage",
            "jina",
            "assemblyai",
            "deepgram",
            "ai21",
            "fal",
            "runway",
            "luma",
            "stability",
            "novita",
            "hyperbolic",
            "featherless",
            "cartesia",
            "gladia",
            "revai",
            "heygen",
            "synthesia",
            "hume",
            "langsmith",
            "llamacloud",
            "digitalocean",
            "hetzner",
            "vultr",
            "render",
            "railway",
            "linode",
            "scaleway",
            "fastly",
            "bunny",
            "koyeb",
            "heroku",
            "cloudsmith",
            "civo",
            "ngrok",
            "terraform_cloud",
            "pulumi",
            "buildkite",
            "circleci",
            "sonarcloud",
            "npm",
            "neon",
            "turso",
            "qdrant",
            "cockroach_cloud",
            "convex",
            "upstash_qstash",
            "astra",
            "elastic_cloud",
            "aiven",
            "baserow",
            "firecrawl",
            "apify",
            "browserbase",
            "serper",
            "bright_data",
            "parallel",
            "linkup",
            "youcom",
            "coinmarketcap",
            "coingecko",
            "finnhub",
            "newsapi",
            "ipinfo",
            "paddle",
            "lemon_squeezy",
            "polar",
            "square",
            "mollie",
            "paystack",
            "flutterwave",
            "mercado_pago",
            "wise",
            "gocardless",
            "clickup",
            "asana",
            "monday",
            "todoist",
            "box",
            "calendly",
            "miro",
            "coda",
            "typeform",
            "surveymonkey",
            "gitbook",
            "intercom",
            "attio",
            "harvest",
            "clockify",
            "wrike",
            "make",
            "contentful",
            "webflow",
            "segment",
            "x_api",
            "brevo",
            "postmark",
            "mailerlite",
            "kit",
            "loops",
            "customerio",
            "telnyx",
            "knock",
            "courier",
            "novu",
            "snyk",
            "virustotal",
            "abuseipdb",
            "hibp",
            "greynoise",
            "urlscan",
            "new_relic",
            "honeycomb",
            "axiom",
            "grafana_cloud",
            "rollbar",
            "pagerduty",
            "statuspage",
            "checkly",
            "launchdarkly",
            "plausible",
            "fathom",
            "unsplash",
            "pexels",
            "vimeo",
            "shotstack",
            "creatomate",
            "bannerbear",
            "cloudconvert",
            "pdfco",
            "removebg",
        ];
        assert!(reg.list().count() >= 188);
        for id in expected {
            let spec = reg
                .get(id)
                .unwrap_or_else(|| panic!("missing provider {id}"));
            assert!(!spec.allowed_domains.is_empty(), "{id}: missing domains");
            assert!(!spec.env_var_names.is_empty(), "{id}: missing env names");
            for host in &spec.allowed_domains {
                assert!(!host.contains('*'), "{id}: wildcard domain");
                crate::domain::validate_domain_pattern(host).expect("valid hostname");
            }
            let rules = spec.parsed_inject_rules();
            assert_eq!(rules.len(), 1, "{id}: expected one header rule");
            match &rules[0] {
                InjectRule::Header {
                    name,
                    value_template,
                } => {
                    assert!(!name.is_empty(), "{id}: missing header name");
                    assert!(
                        value_template.contains("{secret}"),
                        "{id}: missing placeholder"
                    );
                }
                _ => panic!("{id}: unexpected non-header injection"),
            }
            if let Some(verify) = &spec.verify {
                assert_eq!(verify.method, "GET", "{id}: verification must be read-only");
                let url = url::Url::parse(&verify.url).expect("valid verify URL");
                assert_eq!(url.scheme(), "https");
                assert!(
                    spec.allowed_domains
                        .iter()
                        .any(|host| Some(host.as_str()) == url.host_str())
                );
            }
        }
    }

    #[test]
    fn builtin_registry_has_at_least_40_valid_providers_and_supports_fuzzy_search() {
        let (reg, warnings) = ProviderRegistry::load_with_diagnostics(None);
        assert!(
            warnings.is_empty(),
            "builtin providers produced warnings: {warnings:?}"
        );
        let all: Vec<&ProviderSpec> = reg.list().collect();
        assert!(
            all.len() >= 40,
            "expected at least 40 built-in providers, got {}",
            all.len()
        );

        for spec in &all {
            assert!(
                spec.effective_create_key_url().is_some(),
                "provider `{}` missing create_key_url/docs_url",
                spec.id
            );
            assert!(
                !spec.allowed_domains.is_empty() || !spec.domain_templates.is_empty(),
                "provider `{}` must define allowed_domains or domain_templates",
                spec.id
            );
            for dom in &spec.allowed_domains {
                assert_ne!(dom.trim(), "*", "provider `{}` has bare `*`", spec.id);
                crate::domain::validate_domain_pattern(dom).unwrap_or_else(|e| {
                    panic!("provider `{}` invalid domain `{dom}`: {e}", spec.id)
                });
            }
        }

        assert_eq!(
            reg.resolve_id_or_alias("gemini").map(|p| p.id.as_str()),
            Some("google")
        );
        assert_eq!(
            reg.resolve_id_or_alias("jira").map(|p| p.id.as_str()),
            Some("atlassian")
        );
        assert_eq!(
            reg.resolve_id_or_alias("gmail").map(|p| p.id.as_str()),
            Some("google_apis")
        );
        assert_eq!(
            reg.search("strpe").first().map(|p| p.id.as_str()),
            Some("stripe")
        );
        assert_eq!(
            reg.search("supabse").first().map(|p| p.id.as_str()),
            Some("supabase")
        );
        assert_eq!(
            reg.search("google isletme").first().map(|p| p.id.as_str()),
            Some("google_business")
        );
    }
}
