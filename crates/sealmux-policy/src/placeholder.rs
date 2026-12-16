use std::sync::LazyLock;

use regex::Regex;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::error::Result;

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
}
