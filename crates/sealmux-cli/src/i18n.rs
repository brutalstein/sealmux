//! File-driven localization (EN & TR built in; extensible via `~/.sealmux/locales/<lang>.json`).
//! Error codes (`SMX-E####`) and CLI commands are NEVER translated.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

const EN_LOCALE_JSON: &str = include_str!("../../../locales/en.json");
const TR_LOCALE_JSON: &str = include_str!("../../../locales/tr.json");

/// Lightweight localized message bundle with English fallback.
#[derive(Debug, Clone)]
pub struct Localizer {
    lang: String,
    messages: HashMap<String, String>,
    fallback: HashMap<String, String>,
}

impl Localizer {
    /// Detect active language from `SEALMUX_LANG`, `LC_ALL`, `LANG` (defaults to `"en"`),
    /// merging built-in JSON with optional `<vault_dir>/locales/<lang>.json`.
    pub fn load(vault_dir: Option<&Path>) -> Self {
        let lang = detect_locale_code();
        Self::for_lang(&lang, vault_dir)
    }

    /// Build a localizer explicitly for `lang` (`"en"`, `"tr"`, or custom file code).
    pub fn for_lang(lang: &str, vault_dir: Option<&Path>) -> Self {
        let fallback: HashMap<String, String> =
            serde_json::from_str(EN_LOCALE_JSON).unwrap_or_default();
        let norm = normalize_lang(lang);
        let mut messages: HashMap<String, String> = match norm.as_str() {
            "tr" => serde_json::from_str(TR_LOCALE_JSON).unwrap_or_default(),
            _ => fallback.clone(),
        };

        if let Some(vdir) = vault_dir {
            let custom = vdir.join("locales").join(format!("{norm}.json"));
            if let Ok(raw) = fs::read_to_string(&custom)
                && let Ok(overrides) = serde_json::from_str::<HashMap<String, String>>(&raw)
            {
                messages.extend(overrides);
            }
        }

        Self {
            lang: norm,
            messages,
            fallback,
        }
    }

    /// Active normalized 2-letter language code (`"en"`, `"tr"`, ...).
    pub fn lang(&self) -> &str {
        &self.lang
    }

    /// Look up localized message by key, falling back to English, then key itself.
    pub fn t<'a>(&'a self, key: &'a str) -> &'a str {
        self.messages
            .get(key)
            .or_else(|| self.fallback.get(key))
            .map(String::as_str)
            .unwrap_or(key)
    }
}

/// Detect active locale code from environment variables (`SEALMUX_LANG` -> `LC_ALL` -> `LANG`).
pub fn detect_locale_code() -> String {
    for var in ["SEALMUX_LANG", "LC_ALL", "LANG"] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            return normalize_lang(&val);
        }
    }
    "en".to_string()
}

fn normalize_lang(raw: &str) -> String {
    let clean = raw
        .trim()
        .split(['.', '@', '_', '-'])
        .next()
        .unwrap_or("en")
        .to_ascii_lowercase();
    if clean.is_empty() || clean == "c" || clean == "posix" {
        "en".to_string()
    } else {
        clean
    }
}

/// Compute Levenshtein edit distance for "Did you mean" suggestions on handles/providers.
pub fn suggest_closest<'a>(query: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return None;
    }
    let max_dist = if q.len() <= 4 { 2 } else { 3 };
    let mut best: Option<(usize, &'a str)> = None;
    for &cand in candidates {
        let c = cand.to_ascii_lowercase();
        let d = edit_distance(&q, &c);
        if d <= max_dist && best.is_none_or(|(prev, _)| d < prev) {
            best = Some((d, cand));
        }
    }
    best.map(|(_, s)| s)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    if ac.is_empty() {
        return bc.len();
    }
    if bc.is_empty() {
        return ac.len();
    }
    let mut prev: Vec<usize> = (0..=bc.len()).collect();
    let mut curr = vec![0usize; bc.len() + 1];
    for (i, &ca) in ac.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in bc.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bc.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_between_en_and_tr_without_translating_commands() {
        let en = Localizer::for_lang("en", None);
        let tr = Localizer::for_lang("tr_TR.UTF-8", None);
        assert_eq!(en.lang(), "en");
        assert_eq!(tr.lang(), "tr");
        assert_ne!(en.t("status.next_add"), tr.t("status.next_add"));
        assert!(tr.t("status.next_add").contains("sealmux add"));
        assert!(tr.t("backup.reminder").contains("sealmux recovery export"));
    }

    #[test]
    fn suggests_closest_handle_or_provider() {
        assert_eq!(
            suggest_closest("githb_personal", &["openai_personal", "github_personal"]),
            Some("github_personal")
        );
        assert_eq!(
            suggest_closest("strpe", &["stripe", "slack", "sentry"]),
            Some("stripe")
        );
        assert_eq!(suggest_closest("zzzzzzzz", &["stripe", "openai"]), None);
    }
}
