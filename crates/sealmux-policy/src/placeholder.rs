use std::sync::LazyLock;

use regex::Regex;
use sealmux_core::models::InjectionPolicy;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::error::{PolicyError, Result};
use crate::providers::{InjectRule, ProviderSpec, SupportLevel};

static BRACE_PLACEHOLDER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\{\{smx:([A-Za-z0-9_.-]+?)(?:\.([A-Za-z0-9_.-]+))?\}\}")
        .expect("valid brace placeholder regex")
});

static ENV_PLACEHOLDER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"__smx_ref_([A-Za-z0-9_.-]+?)(?:__([A-Za-z0-9_.-]+?))?__")
        .expect("valid env placeholder regex")
});

/// Parsed reference to a vault secret placeholder found in a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceholderRef {
    /// Target credential handle.
    pub handle: String,
    /// Optional sub-field selector (`api_key`, `bearer`, `password`, etc.).
    pub field: Option<String>,
    /// Original placeholder token (`{{smx:...}}` or `__smx_ref_...__`).
    pub raw_token: String,
}

/// Extract all SealMux placeholder references from `input` in order of appearance.
pub fn extract_placeholders(input: &str) -> Vec<PlaceholderRef> {
    let mut found: Vec<(usize, PlaceholderRef)> = Vec::new();

    for caps in BRACE_PLACEHOLDER_RE.captures_iter(input) {
        let Some(full) = caps.get(0) else { continue };
        let Some(handle) = caps.get(1) else { continue };
        found.push((
            full.start(),
            PlaceholderRef {
                handle: handle.as_str().to_string(),
                field: caps.get(2).map(|m| m.as_str().to_string()),
                raw_token: full.as_str().to_string(),
            },
        ));
    }

    for caps in ENV_PLACEHOLDER_RE.captures_iter(input) {
        let Some(full) = caps.get(0) else { continue };
        let Some(handle) = caps.get(1) else { continue };
        found.push((
            full.start(),
            PlaceholderRef {
                handle: handle.as_str().to_string(),
                field: caps.get(2).map(|m| m.as_str().to_string()),
                raw_token: full.as_str().to_string(),
            },
        ));
    }

    found.sort_by_key(|(pos, _)| *pos);
    found.into_iter().map(|(_, p)| p).collect()
}

/// Substitute every `{{smx:...}}` and `__smx_ref_...__` placeholder in `input` using `resolver`.
/// Returns `Zeroizing<String>` so resolved secret material is wiped when dropped.
pub fn substitute_placeholders<F>(input: &str, mut resolver: F) -> Result<Zeroizing<String>>
where
    F: FnMut(&str, Option<&str>) -> Result<SecretString>,
{
    if !input.contains("{{smx:") && !input.contains("__smx_ref_") {
        return Ok(Zeroizing::new(input.to_string()));
    }

    let mut intermediate = Zeroizing::new(String::with_capacity(input.len()));
    let mut last = 0usize;
    let mut err: Option<crate::error::PolicyError> = None;

    for caps in BRACE_PLACEHOLDER_RE.captures_iter(input) {
        let Some(full) = caps.get(0) else { continue };
        let Some(handle) = caps.get(1) else { continue };
        intermediate.push_str(&input[last..full.start()]);
        match resolver(handle.as_str(), caps.get(2).map(|m| m.as_str())) {
            Ok(secret) => intermediate.push_str(secret.expose_secret()),
            Err(e) => {
                err = Some(e);
                break;
            }
        }
        last = full.end();
    }
    if let Some(e) = err {
        return Err(e);
    }
    intermediate.push_str(&input[last..]);

    if !intermediate.contains("__smx_ref_") {
        return Ok(intermediate);
    }

    let mut final_out = Zeroizing::new(String::with_capacity(intermediate.len()));
    let mut last2 = 0usize;
    for caps in ENV_PLACEHOLDER_RE.captures_iter(&intermediate) {
        let Some(full) = caps.get(0) else { continue };
        let Some(handle) = caps.get(1) else { continue };
        final_out.push_str(&intermediate[last2..full.start()]);
        match resolver(handle.as_str(), caps.get(2).map(|m| m.as_str())) {
            Ok(secret) => final_out.push_str(secret.expose_secret()),
            Err(e) => {
                err = Some(e);
                break;
            }
        }
        last2 = full.end();
    }
    if let Some(e) = err {
        return Err(e);
    }
    final_out.push_str(&intermediate[last2..]);
    Ok(final_out)
}

/// Request component where a credential placeholder (`{{smx:...}}` / `__smx_ref_...__`) appears.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaceholderLocation {
    /// HTTP header (`Authorization`, `x-api-key`, ...).
    Header { name: String },
    /// HTTP URL query parameter (`?key=...`).
    Query { param: String },
    /// URL host, port, path, query key name, or fragment (never permitted).
    UrlPath,
    /// HTTP request body (blocked by default unless credential opts into `allow_body_injection`).
    Body,
}

/// Extract every placeholder in `raw_url` tagged with whether it lies inside a query value
/// (`Query { param }`) or in the path/host/key/fragment (`UrlPath`).
pub fn extract_url_placeholder_locations(
    raw_url: &str,
) -> Vec<(PlaceholderLocation, PlaceholderRef)> {
    let mut out = Vec::new();
    let without_frag = match raw_url.split_once('#') {
        Some((before, frag)) => {
            for r in extract_placeholders(frag) {
                out.push((PlaceholderLocation::UrlPath, r));
            }
            before
        }
        None => raw_url,
    };

    let (base, query_opt) = match without_frag.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (without_frag, None),
    };

    for r in extract_placeholders(base) {
        out.push((PlaceholderLocation::UrlPath, r));
    }

    if let Some(query) = query_opt {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            match pair.split_once('=') {
                Some((k, v)) => {
                    for r in extract_placeholders(k) {
                        out.push((PlaceholderLocation::UrlPath, r));
                    }
                    let param_name = k.trim().to_string();
                    for r in extract_placeholders(v) {
                        out.push((
                            PlaceholderLocation::Query {
                                param: param_name.clone(),
                            },
                            r,
                        ));
                    }
                }
                None => {
                    for r in extract_placeholders(pair) {
                        out.push((PlaceholderLocation::UrlPath, r));
                    }
                }
            }
        }
    }

    out
}

/// Enforce that `handle` is permitted to be injected at `location` according to its provider's
/// `inject` specification and credential `InjectionPolicy`.
pub fn validate_placeholder_location(
    handle: &str,
    location: &PlaceholderLocation,
    provider_spec: Option<&ProviderSpec>,
    policy: &InjectionPolicy,
) -> Result<()> {
    if let Some(spec) = provider_spec.filter(|spec| spec.support == SupportLevel::Unsupported) {
        return Err(PolicyError::PolicyDenied(format!(
            "handle '{handle}' (provider '{}') uses an authentication scheme SealMux cannot broker: {}",
            spec.id,
            spec.limitations.join(" ")
        )));
    }
    match location {
        PlaceholderLocation::Header { name } => {
            if let Some(headers) = &policy.allowed_headers
                && !headers
                    .iter()
                    .any(|header| header.eq_ignore_ascii_case(name))
            {
                return Err(PolicyError::PolicyDenied(format!(
                    "handle '{handle}' may not be injected into header '{name}' under its enrolled policy"
                )));
            }
            let Some(spec) = provider_spec else {
                return Ok(());
            };
            if spec.inject.is_empty() {
                return Ok(());
            }
            let rules = spec.parsed_inject_rules();
            let header_rules: Vec<&str> = rules
                .iter()
                .filter_map(|r| match r {
                    InjectRule::Header { name: hdr, .. } => Some(hdr.as_str()),
                    _ => None,
                })
                .collect();
            if header_rules
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(name))
            {
                Ok(())
            } else if header_rules.is_empty() {
                Err(PolicyError::PolicyDenied(format!(
                    "handle '{handle}' (provider '{}') does not permit HTTP header injection into '{name}'",
                    spec.id
                )))
            } else {
                Err(PolicyError::PolicyDenied(format!(
                    "handle '{handle}' (provider '{}') may only be injected into header(s) {:?}, not '{name}'",
                    spec.id, header_rules
                )))
            }
        }
        PlaceholderLocation::Query { param } => {
            let provider_allows = provider_spec.is_some_and(|spec| {
                spec.parsed_inject_rules().iter().any(|r| match r {
                    InjectRule::Query { param: p } => p == param,
                    _ => false,
                })
            });
            let policy_allows = policy.allowed_query_params.iter().any(|p| p == param);
            if provider_allows || policy_allows {
                Ok(())
            } else {
                Err(PolicyError::PolicyDenied(format!(
                    "handle '{handle}' cannot be injected into query parameter '?{param}=' unless declared by the provider or policy"
                )))
            }
        }
        PlaceholderLocation::UrlPath => Err(PolicyError::PolicyDenied(format!(
            "handle '{handle}' cannot be injected into URL paths or hostnames (header injection only)"
        ))),
        PlaceholderLocation::Body => {
            if policy.allow_body_injection {
                Ok(())
            } else {
                Err(PolicyError::PolicyDenied(format!(
                    "handle '{handle}' cannot be injected into request body by default; enable `allow_body_injection` on the credential only if required"
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_substitutes_both_placeholder_syntaxes() {
        let input = "Authorization: Bearer {{smx:openai_prod}} X-Alt: __smx_ref_github_main__ X-Field: {{smx:stripe_live.api_key}} __smx_ref_stripe_live__bearer__";
        let refs = extract_placeholders(input);
        assert_eq!(refs.len(), 4);
        assert_eq!(refs[0].handle, "openai_prod");
        assert_eq!(refs[0].field, None);
        assert_eq!(refs[1].handle, "github_main");
        assert_eq!(refs[1].field, None);
        assert_eq!(refs[2].handle, "stripe_live");
        assert_eq!(refs[2].field.as_deref(), Some("api_key"));
        assert_eq!(refs[3].handle, "stripe_live");
        assert_eq!(refs[3].field.as_deref(), Some("bearer"));

        let out = substitute_placeholders(input, |h, f| {
            Ok(SecretString::from(match (h, f) {
                ("openai_prod", None) => "SK1",
                ("github_main", None) => "GH2",
                ("stripe_live", Some("api_key")) => "ST3",
                ("stripe_live", Some("bearer")) => "Bearer ST3",
                _ => "?",
            }))
        })
        .unwrap();
        assert_eq!(
            out.as_str(),
            "Authorization: Bearer SK1 X-Alt: GH2 X-Field: ST3 Bearer ST3"
        );
    }

    #[test]
    fn unsupported_providers_never_accept_injection_and_basic_renders_selector() {
        use crate::providers::ProviderRegistry;

        let reg = ProviderRegistry::builtin();
        let telegram = reg.get("telegram").expect("telegram provider");
        assert_eq!(telegram.support, SupportLevel::Unsupported);
        assert!(telegram.parsed_inject_rules().is_empty());
        let mut lenient = InjectionPolicy::default();
        lenient.allowed_query_params.clear();
        for name in ["Authorization", "X-Anything"] {
            let err = validate_placeholder_location(
                "telegram_bot",
                &PlaceholderLocation::Header {
                    name: name.to_string(),
                },
                Some(telegram),
                &lenient,
            )
            .expect_err("unsupported provider must deny header injection");
            assert!(err.to_string().contains("cannot broker"));
        }

        let twilio = reg.get("twilio").expect("twilio provider");
        let rendered: Vec<(String, String)> = twilio
            .parsed_inject_rules()
            .iter()
            .filter_map(|r| r.render_header_value("twilio_main"))
            .collect();
        assert_eq!(
            rendered,
            vec![(
                "Authorization".to_string(),
                "Basic {{smx:twilio_main.basic}}".to_string()
            )]
        );
        let refs = extract_placeholders(&rendered[0].1);
        assert_eq!(refs[0].handle, "twilio_main");
        assert_eq!(refs[0].field.as_deref(), Some("basic"));
    }

    #[test]
    fn enforces_placeholder_locations_by_provider_and_opt_in() {
        use crate::providers::ProviderRegistry;

        let reg = ProviderRegistry::builtin();
        let github = reg.get("github").expect("github provider");
        let google = reg.get("google").expect("google provider");
        let strict_policy = InjectionPolicy::default();

        // GitHub allows Authorization header, rejects X-Other, URL path, query, and body
        assert!(
            validate_placeholder_location(
                "github_prod",
                &PlaceholderLocation::Header {
                    name: "authorization".to_string()
                },
                Some(github),
                &strict_policy,
            )
            .is_ok()
        );
        assert!(
            validate_placeholder_location(
                "github_prod",
                &PlaceholderLocation::Header {
                    name: "X-Custom-Leak".to_string()
                },
                Some(github),
                &strict_policy,
            )
            .is_err()
        );
        assert!(
            validate_placeholder_location(
                "github_prod",
                &PlaceholderLocation::Query {
                    param: "token".to_string()
                },
                Some(github),
                &strict_policy,
            )
            .is_err()
        );
        assert!(
            validate_placeholder_location(
                "github_prod",
                &PlaceholderLocation::UrlPath,
                Some(github),
                &strict_policy,
            )
            .is_err()
        );
        assert!(
            validate_placeholder_location(
                "github_prod",
                &PlaceholderLocation::Body,
                Some(github),
                &strict_policy,
            )
            .is_err()
        );

        // Google declares `query:key`, so `?key=` is allowed while `?leak=` is rejected
        assert!(
            validate_placeholder_location(
                "google_key",
                &PlaceholderLocation::Query {
                    param: "key".to_string()
                },
                Some(google),
                &strict_policy,
            )
            .is_ok()
        );
        assert!(
            validate_placeholder_location(
                "google_key",
                &PlaceholderLocation::Query {
                    param: "leak".to_string()
                },
                Some(google),
                &strict_policy,
            )
            .is_err()
        );

        // Opt-in allow_body_injection allows Body placement
        let body_opt_in = InjectionPolicy {
            allow_body_injection: true,
            ..Default::default()
        };
        assert!(
            validate_placeholder_location(
                "custom_form",
                &PlaceholderLocation::Body,
                Some(github),
                &body_opt_in,
            )
            .is_ok()
        );

        // URL parser extracts both UrlPath and Query locations accurately
        let parsed = extract_url_placeholder_locations(
            "https://example.com/{{smx:bad}}/items?key={{smx:google_key}}&other=__smx_ref_gh__",
        );
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].0, PlaceholderLocation::UrlPath);
        assert_eq!(
            parsed[1].0,
            PlaceholderLocation::Query {
                param: "key".to_string()
            }
        );
        assert_eq!(
            parsed[2].0,
            PlaceholderLocation::Query {
                param: "other".to_string()
            }
        );
    }
}
