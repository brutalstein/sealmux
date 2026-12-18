//! Strict, deterministic validation of provider recipes.
//!
//! The same rules run for built-in recipes (unit tests fail on any finding), user recipes in
//! `~/.sealmux/providers/` (errors skip the recipe, fail closed) and AI-submitted proposals
//! (`smx_validate_provider_proposal`). Validation never touches the network.

use std::collections::BTreeMap;

use regex::RegexBuilder;
use sealmux_core::models::CredentialKind;
use serde::{Deserialize, Serialize};

use crate::domain::{normalize_host, validate_domain_pattern};
use crate::providers::{
    DomainTemplate, InjectRule, ProviderSpec, SupportLevel, VerificationStatus,
    normalize_lookup_token, template_secret_field,
};

/// Allowed `category:` values.
pub const PROVIDER_CATEGORIES: &[&str] = &[
    "ai",
    "ai_tooling",
    "cloud",
    "data",
    "code",
    "security",
    "observability",
    "search",
    "payments",
    "commerce",
    "finance",
    "crm",
    "productivity",
    "comms",
    "social",
    "marketing",
    "cms",
    "design",
    "media",
    "maps",
    "other",
];

/// Maximum length of a `key_patterns` regex source.
pub const MAX_KEY_PATTERN_LEN: usize = 256;
/// Compiled-size cap for `key_patterns` regexes (guards against pathological patterns).
pub const KEY_PATTERN_SIZE_LIMIT: usize = 256 * 1024;
const MAX_LIST_ITEMS: usize = 64;
const MAX_SHORT_TEXT: usize = 200;
const MAX_LONG_TEXT: usize = 2_000;
/// Header names a recipe must never inject into or set statically.
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-authorization",
    "cookie",
    "upgrade",
    "te",
];

/// Where a recipe came from; decides how strict the rules are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipeOrigin {
    /// Compiled into the binary from `recipes/providers/`.
    Builtin,
    /// Written by the local user in `~/.sealmux/providers/`.
    User,
    /// Submitted by an AI assistant for human review.
    Proposal,
}

/// Severity of a validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Advisory; the recipe still loads.
    Warning,
    /// The recipe is rejected.
    Error,
}

/// One deterministic validation finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeIssue {
    /// Provider id the finding belongs to.
    pub provider: String,
    /// Severity.
    pub severity: Severity,
    /// Recipe field the finding refers to.
    pub field: String,
    /// Human-readable explanation (never contains secret values).
    pub message: String,
}

struct Findings<'a> {
    provider: &'a str,
    out: Vec<RecipeIssue>,
}

impl Findings<'_> {
    fn push(&mut self, severity: Severity, field: &str, message: impl Into<String>) {
        self.out.push(RecipeIssue {
            provider: self.provider.to_string(),
            severity,
            field: field.to_string(),
            message: message.into(),
        });
    }
    fn error(&mut self, field: &str, message: impl Into<String>) {
        self.push(Severity::Error, field, message);
    }
    fn warn(&mut self, field: &str, message: impl Into<String>) {
        self.push(Severity::Warning, field, message);
    }
}

/// True when `id` is a valid provider identifier (`^[a-z][a-z0-9_]{1,47}$`).
pub fn is_valid_provider_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (2..=48).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn is_env_var_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_uppercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// True when `value` is a single lowercase DNS label (LDH, 1-63 chars, no edge hyphen).
pub fn is_dns_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
}

fn template_placeholders(template: &str) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('<') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('>') else {
            return Err(format!("unclosed `<` in domain template `{template}`"));
        };
        let name = &after[..end];
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(format!(
                "invalid placeholder `<{name}>` in domain template `{template}`"
            ));
        }
        names.push(name.to_string());
        rest = &after[end + 1..];
    }
    if rest.contains('>') {
        return Err(format!("stray `>` in domain template `{template}`"));
    }
    Ok(names)
}

impl DomainTemplate {
    /// Variable names declared in `variable` (comma-separated for multi-variable hosts).
    pub fn variables(&self) -> Vec<&str> {
        self.variable
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .collect()
    }

    /// Substitute tenant values into the template. Every value must be one lowercase DNS
    /// label, so a value can never add labels, wildcards, ports, paths or another domain.
    pub fn resolve(&self, values: &BTreeMap<String, String>) -> Result<String, String> {
        let mut host = self.template.clone();
        for var in self.variables() {
            let raw = values
                .get(var)
                .ok_or_else(|| format!("missing value for `<{var}>` in `{}`", self.template))?;
            let value = raw.trim().to_ascii_lowercase();
            if !is_dns_label(&value) {
                return Err(format!(
                    "value for `<{var}>` must be a single DNS label (letters, digits, '-'), got `{}`",
                    raw.trim()
                ));
            }
            host = host.replace(&format!("<{var}>"), &value);
        }
        if host.contains('<') || host.contains('*') {
            return Err(format!(
                "template `{}` was not fully resolved",
                self.template
            ));
        }
        let normalized = validate_domain_pattern(&host).map_err(|e| e.to_string())?;
        if normalized != host {
            return Err(format!("resolved host `{host}` is not in canonical form"));
        }
        Ok(normalized)
    }
}

fn check_domain_template(f: &mut Findings<'_>, tpl: &DomainTemplate) {
    let field = "domain_templates";
    let placeholders = match template_placeholders(&tpl.template) {
        Ok(p) => p,
        Err(e) => return f.error(field, e),
    };
    let vars = tpl.variables();
    if placeholders.is_empty() {
        f.error(
            field,
            format!("template `{}` has no `<variable>`", tpl.template),
        );
    }
    let mut sorted_ph = placeholders.clone();
    sorted_ph.sort();
    sorted_ph.dedup();
    let mut sorted_vars: Vec<String> = vars.iter().map(|v| v.to_string()).collect();
    sorted_vars.sort();
    if sorted_ph != sorted_vars {
        f.error(
            field,
            format!(
                "template `{}` placeholders {:?} do not match declared variable(s) `{}`",
                tpl.template, placeholders, tpl.variable
            ),
        );
    }
    let labels: Vec<&str> = tpl.template.split('.').collect();
    let fixed_suffix = labels.iter().rev().take_while(|l| !l.contains('<')).count();
    if fixed_suffix < 2 {
        f.error(
            field,
            format!(
                "template `{}` must end in a fixed vendor domain (at least two literal labels)",
                tpl.template
            ),
        );
    }
    if tpl.template.contains('*') {
        f.error(
            field,
            format!("template `{}` must not contain `*`", tpl.template),
        );
    }
    // Probe with a harmless label to make sure the template yields a valid hostname.
    let probe: BTreeMap<String, String> = vars
        .iter()
        .map(|v| (v.to_string(), "tenant".to_string()))
        .collect();
    if let Err(e) = tpl.resolve(&probe) {
        f.error(
            field,
            format!("template `{}` is invalid: {e}", tpl.template),
        );
    }
    if normalize_host(&tpl.example).ok().as_deref() != Some(tpl.example.as_str()) {
        f.error(
            field,
            format!("example `{}` is not a canonical hostname", tpl.example),
        );
    }
    if tpl.prompt.trim().is_empty() || tpl.prompt.len() > MAX_SHORT_TEXT {
        f.error(field, "template prompt must be 1-200 characters");
    }
}

fn check_https_url(f: &mut Findings<'_>, field: &str, url: &str) -> Option<url::Url> {
    check_url(f, field, url, false)
}

fn check_url(
    f: &mut Findings<'_>,
    field: &str,
    url: &str,
    allow_loopback_http: bool,
) -> Option<url::Url> {
    let loopback_http = |p: &url::Url| {
        allow_loopback_http
            && p.scheme() == "http"
            && p.host_str()
                .and_then(|h| normalize_host(h).ok())
                .is_some_and(|h| {
                    h == "localhost"
                        || h.parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| ip.is_loopback())
                })
    };
    match url::Url::parse(url) {
        Ok(parsed) if loopback_http(&parsed) => {
            f.warn(
                field,
                format!("`{url}` uses plain http on loopback (local testing only)"),
            );
            Some(parsed)
        }
        Ok(parsed) if parsed.scheme() == "https" && parsed.host_str().is_some() => {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                f.error(field, format!("URL `{url}` must not contain credentials"));
                return None;
            }
            Some(parsed)
        }
        _ => {
            f.error(field, format!("`{url}` must be an absolute https:// URL"));
            None
        }
    }
}

fn host_allowed(spec: &ProviderSpec, host: &str) -> bool {
    spec.allowed_domains
        .iter()
        .any(|pattern| crate::domain::host_matches_pattern(host, pattern))
}

/// Validate one recipe in isolation. Errors mean the recipe must not be loaded.
pub fn validate_provider_spec(spec: &ProviderSpec, origin: RecipeOrigin) -> Vec<RecipeIssue> {
    let mut f = Findings {
        provider: &spec.id,
        out: Vec::new(),
    };
    let strict = origin != RecipeOrigin::User;

    if !is_valid_provider_id(&spec.id) {
        f.error("id", "id must match ^[a-z][a-z0-9_]{1,47}$");
    }
    if spec.display_name.trim().is_empty() || spec.display_name.len() > 80 {
        f.error("display_name", "display_name must be 1-80 characters");
    }
    if !PROVIDER_CATEGORIES.contains(&spec.category.as_str()) {
        f.error(
            "category",
            format!(
                "unknown category `{}` (allowed: {})",
                spec.category,
                PROVIDER_CATEGORIES.join(", ")
            ),
        );
    }
    if origin == RecipeOrigin::Builtin && spec.override_builtin {
        f.error(
            "override_builtin",
            "only user recipes may set override_builtin",
        );
    }
    if origin == RecipeOrigin::Proposal && spec.override_builtin {
        f.error(
            "override_builtin",
            "proposals cannot replace built-in recipes; a human must edit the user recipe",
        );
    }

    for (field, list) in [
        ("aliases", &spec.aliases),
        ("keywords", &spec.keywords),
        ("allowed_domains", &spec.allowed_domains),
        ("env_var_names", &spec.env_var_names),
        ("limitations", &spec.limitations),
        (
            "verification.uncertainties",
            &spec.verification.uncertainties,
        ),
        ("inject", &spec.inject),
    ] {
        if list.len() > MAX_LIST_ITEMS {
            f.error(field, format!("at most {MAX_LIST_ITEMS} entries allowed"));
        }
        for item in list {
            let max = if matches!(field, "limitations" | "verification.uncertainties") {
                MAX_LONG_TEXT
            } else {
                MAX_SHORT_TEXT
            };
            if item.trim().is_empty() || item.len() > max || has_control_chars(item) {
                f.error(
                    field,
                    format!("entries must be 1-{max} printable characters"),
                );
                break;
            }
        }
    }
    for (field, text) in [
        ("notes", spec.notes.as_deref()),
        ("deprecated", spec.deprecated.as_deref()),
    ] {
        if let Some(t) = text
            && (t.len() > MAX_LONG_TEXT || t.contains('\0'))
        {
            f.error(field, format!("must be at most {MAX_LONG_TEXT} characters"));
        }
    }

    for env in &spec.env_var_names {
        let core = env.trim().trim_end_matches('_');
        if !is_env_var_name(core) {
            f.error(
                "env_var_names",
                format!("`{env}` is not an UPPER_SNAKE env var name"),
            );
        }
    }

    for (field, url) in [
        ("docs_url", spec.docs_url.as_deref()),
        ("create_key_url", spec.create_key_url.as_deref()),
    ] {
        if let Some(u) = url {
            check_https_url(&mut f, field, u);
        }
    }

    // Domains: exact, canonical hosts; never `*` in strict origins.
    for pattern in &spec.allowed_domains {
        match validate_domain_pattern(pattern) {
            Ok(normalized) => {
                if normalized != *pattern {
                    f.error(
                        "allowed_domains",
                        format!("`{pattern}` must be written in canonical form `{normalized}`"),
                    );
                }
                // User recipes may target loopback for local testing; the runtime SSRF guard
                // still blocks it unless `--allow-loopback-for-tests` is set.
                let local_severity = if strict {
                    Severity::Error
                } else {
                    Severity::Warning
                };
                if normalized.parse::<std::net::IpAddr>().is_ok() {
                    f.push(
                        local_severity,
                        "allowed_domains",
                        format!("`{pattern}` is an IP literal"),
                    );
                }
                if crate::domain::ssrf_block_reason(&normalized, false).is_some() {
                    f.push(
                        local_severity,
                        "allowed_domains",
                        format!("`{pattern}` targets a local/private host"),
                    );
                }
                if normalized.starts_with("*.") {
                    if strict {
                        f.error(
                            "allowed_domains",
                            format!(
                                "wildcard `{pattern}` is not allowed; list exact hosts or use domain_templates"
                            ),
                        );
                    } else {
                        f.warn(
                            "allowed_domains",
                            format!(
                                "wildcard `{pattern}` grants every subdomain; prefer exact hosts"
                            ),
                        );
                    }
                }
            }
            Err(e) => f.error("allowed_domains", format!("`{pattern}`: {e}")),
        }
    }
    for tpl in &spec.domain_templates {
        check_domain_template(&mut f, tpl);
    }
    if spec.allowed_domains.is_empty() && spec.domain_templates.is_empty() {
        f.error(
            "allowed_domains",
            "a recipe needs at least one exact host or domain template",
        );
    }

    // Injection rules.
    let mut basic_fields = Vec::new();
    for raw in &spec.inject {
        match InjectRule::parse(raw) {
            Ok(InjectRule::Header {
                name,
                value_template,
            }) => {
                if !is_header_token(&name) {
                    f.error(
                        "inject",
                        format!("`{name}` is not a valid HTTP header name"),
                    );
                }
                if FORBIDDEN_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
                    f.error(
                        "inject",
                        format!("injection into `{name}` is never allowed"),
                    );
                }
                if has_control_chars(&value_template) {
                    f.error(
                        "inject",
                        "header template must not contain control characters",
                    );
                }
                match template_secret_field(&value_template) {
                    Ok(Some(field)) => basic_fields.push(field),
                    Ok(None) => {}
                    Err(e) => f.error("inject", e),
                }
            }
            Ok(InjectRule::Query { param }) => {
                if param.is_empty()
                    || param.len() > 64
                    || !param
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
                {
                    f.error(
                        "inject",
                        format!("`{param}` is not a valid query parameter name"),
                    );
                }
                f.warn(
                    "inject",
                    format!(
                        "query injection `?{param}=` puts the secret in URLs; keep it only where the vendor documents no header alternative"
                    ),
                );
            }
            Ok(InjectRule::Body) => {
                if strict {
                    f.error(
                        "inject",
                        "`body` injection is not allowed in shared recipes; mark the provider `support: unsupported`",
                    );
                }
            }
            Err(e) => f.error("inject", e),
        }
    }
    let uses_basic = basic_fields.iter().any(|f| f == "basic");
    let uses_basic_user = basic_fields.iter().any(|f| f == "basic_user");
    if uses_basic {
        if spec.kind != CredentialKind::LoginPassword {
            f.error("kind", "`{secret.basic}` requires `kind: login_password`");
        }
        if spec.basic_auth.is_none() {
            f.error(
                "basic_auth",
                "`{secret.basic}` requires a `basic_auth` block",
            );
        }
    }
    if uses_basic_user && spec.kind != CredentialKind::ApiKey {
        f.error("kind", "`{secret.basic_user}` requires `kind: api_key`");
    }
    if let Some(basic) = &spec.basic_auth {
        if !uses_basic {
            f.error(
                "basic_auth",
                "`basic_auth` is only valid with a `{secret.basic}` inject rule",
            );
        }
        if basic.username_label.trim().is_empty() || basic.password_label.trim().is_empty() {
            f.error(
                "basic_auth",
                "username_label and password_label are required",
            );
        }
        if let Some(user) = &basic.fixed_username
            && (user.contains(':') || has_control_chars(user) || user.len() > MAX_SHORT_TEXT)
        {
            f.error(
                "basic_auth",
                "fixed_username must not contain `:` or control characters",
            );
        }
    }

    match spec.support {
        SupportLevel::Unsupported => {
            if !spec.inject.is_empty() {
                f.error(
                    "inject",
                    "`support: unsupported` recipes must declare `inject: []`",
                );
            }
            if spec.verify.is_some() {
                f.error(
                    "verify",
                    "`support: unsupported` recipes cannot define verify",
                );
            }
        }
        SupportLevel::Full | SupportLevel::Partial => {
            if strict && spec.inject.is_empty() {
                f.error(
                    "inject",
                    "declare inject rules explicitly (the implicit Bearer default is for legacy user files only)",
                );
            }
        }
    }
    if spec.support != SupportLevel::Full && spec.limitations.is_empty() {
        f.error(
            "limitations",
            format!(
                "`support: {}` requires at least one limitation",
                spec.support.as_str()
            ),
        );
    }

    // Provenance.
    for src in &spec.verification.sources {
        check_https_url(&mut f, "verification.sources", src);
    }
    if let Some(date) = &spec.verification.reviewed {
        let b = date.as_bytes();
        let shape_ok = b.len() == 10
            && b[4] == b'-'
            && b[7] == b'-'
            && b.iter()
                .enumerate()
                .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit());
        if !shape_ok {
            f.error(
                "verification.reviewed",
                "reviewed must be a YYYY-MM-DD date",
            );
        }
    }
    match spec.verification.status {
        VerificationStatus::Documented | VerificationStatus::Experimental => {
            if strict && spec.verification.sources.is_empty() {
                f.error(
                    "verification.sources",
                    "documented/experimental recipes must cite official sources",
                );
            }
        }
        VerificationStatus::Unreviewed => {
            if origin == RecipeOrigin::Proposal {
                f.error(
                    "verification.status",
                    "proposals must be `documented` or `experimental` with official sources",
                );
            }
        }
    }

    // Verify endpoint: https, inside the recipe's own exact hosts, read-only method.
    if let Some(verify) = &spec.verify {
        if origin == RecipeOrigin::Proposal
            && (!matches!(verify.method.as_str(), "GET" | "HEAD") || verify.body.is_some())
        {
            f.error(
                "verify.method",
                "proposal verification must be GET or HEAD without a body",
            );
        }
        if !matches!(
            verify.method.to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "POST"
        ) {
            f.error("verify.method", "verify method must be GET, HEAD or POST");
        }
        if let Some(url) = check_url(&mut f, "verify.url", &verify.url, !strict) {
            if let Some(host) = url.host_str()
                && !host_allowed(spec, host)
            {
                f.error(
                    "verify.url",
                    format!("verify host `{host}` is not in allowed_domains"),
                );
            }
            if strict && url.port().is_some() {
                f.error(
                    "verify.url",
                    "verification requires the standard HTTPS port",
                );
            }
        }
        for (name, value) in &verify.headers {
            if !is_header_token(name) || has_control_chars(value) {
                f.error("verify.headers", format!("invalid static header `{name}`"));
            }
            let lower = name.to_ascii_lowercase();
            if lower == "authorization" || FORBIDDEN_HEADERS.contains(&lower.as_str()) {
                f.error(
                    "verify.headers",
                    format!(
                        "static header `{name}` is not allowed (secrets come from inject rules)"
                    ),
                );
            }
        }
        if verify.expected_status.is_empty()
            || verify
                .expected_status
                .iter()
                .any(|c| !(200..300).contains(c))
        {
            f.error(
                "verify.expected_status",
                "expected_status must be 2xx codes",
            );
        }
    }

    // Detection regexes: bounded length and compiled size.
    for pat in &spec.key_patterns {
        if pat.regex.len() > MAX_KEY_PATTERN_LEN {
            f.error(
                "key_patterns",
                format!("regex longer than {MAX_KEY_PATTERN_LEN} characters"),
            );
            continue;
        }
        if let Err(e) = RegexBuilder::new(&pat.regex)
            .size_limit(KEY_PATTERN_SIZE_LIMIT)
            .dfa_size_limit(KEY_PATTERN_SIZE_LIMIT)
            .build()
        {
            f.error(
                "key_patterns",
                format!("invalid regex `{}`: {e}", pat.regex),
            );
        }
        if !pat.regex.starts_with('^') || !pat.regex.ends_with('$') {
            f.warn(
                "key_patterns",
                format!("regex `{}` should be anchored with ^...$", pat.regex),
            );
        }
    }

    f.out
}

/// Detect id/alias/env-var collisions across a set of recipes (registry order).
pub fn validate_registry_collisions<'a>(
    specs: impl IntoIterator<Item = &'a ProviderSpec>,
) -> Vec<RecipeIssue> {
    let mut out = Vec::new();
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    let mut envs: BTreeMap<String, String> = BTreeMap::new();
    let specs: Vec<&ProviderSpec> = specs.into_iter().collect();
    for spec in &specs {
        if let Some(prev) = names.insert(spec.id.clone(), spec.id.clone())
            && prev == spec.id
        {
            out.push(RecipeIssue {
                provider: spec.id.clone(),
                severity: Severity::Error,
                field: "id".to_string(),
                message: format!("duplicate provider id `{}`", spec.id),
            });
        }
    }
    for spec in &specs {
        for alias in std::iter::once(&spec.display_name).chain(&spec.aliases) {
            let key = normalize_lookup_token(alias);
            if key.is_empty() || key == spec.id {
                continue;
            }
            match names.get(&key) {
                Some(owner) if owner != &spec.id => out.push(RecipeIssue {
                    provider: spec.id.clone(),
                    severity: Severity::Warning,
                    field: "aliases".to_string(),
                    message: format!("alias `{alias}` collides with provider `{owner}`"),
                }),
                Some(_) => {}
                None => {
                    names.insert(key, spec.id.clone());
                }
            }
        }
        for env in &spec.env_var_names {
            let key = env.trim().to_ascii_uppercase();
            if let Some((other, owner)) = envs.iter().find(|(other, owner)| {
                *owner != &spec.id
                    && (key == **other
                        || (key.ends_with('_') && other.starts_with(&key))
                        || (other.ends_with('_') && key.starts_with(other.as_str())))
            }) {
                out.push(RecipeIssue {
                    provider: spec.id.clone(),
                    severity: Severity::Warning,
                    field: "env_var_names".to_string(),
                    message: format!(
                        "env var mapping `{env}` overlaps `{other}` from provider `{owner}`"
                    ),
                });
            }
            envs.entry(key).or_insert_with(|| spec.id.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::providers::ProviderRegistry;

    #[test]
    fn builtin_recipes_load_without_any_finding() {
        let (registry, warnings) = ProviderRegistry::load_with_diagnostics(None);
        let rendered: Vec<String> = warnings
            .iter()
            .map(|w| format!("{} :: {}", w.file.display(), w.message))
            .collect();
        assert!(
            rendered.is_empty(),
            "{} built-in recipe findings:\n{}",
            rendered.len(),
            rendered.join("\n")
        );
        assert!(
            registry
                .list()
                .filter(|recipe| recipe.support != super::SupportLevel::Unsupported)
                .count()
                >= 350
        );
    }
}
