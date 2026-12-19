//! Turn pasted text into a vault entry without asking the owner anything, and widen where an entry
//! may be used once the owner approved it.
//!
//! Agents see handles and field names, so both are built only from a fixed word list and
//! `UPPER_SNAKE` variable names. No other pasted text ends up in them.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use sealmux_core::{
    AUTO_NAME_TAG, AuditDecision, CredentialKind, CredentialMetadata, CredentialPayload,
    CredentialRequestRecord, CredentialRequestStatus, InjectionPolicy, NewAuditEvent,
    NewCredential, VaultRepository,
};
use sealmux_mcp::SERVER_SCOPE_PREFIX;
use sealmux_policy::{Confidence, ProviderRegistry, ProviderSpec, propose_handle};
use secrecy::SecretString;

/// Largest pasted text.
pub const MAX_PASTE_BYTES: usize = 256 * 1024;

/// Field that keeps the whole text when some of it has no field of its own.
const ORIGINAL_FIELD: &str = "original";

/// Labels people write, and the field name an agent sees for them.
const KNOWN_LABELS: &[(&str, &[&str])] = &[
    (
        "account_number",
        &["account_no", "hesap_no", "hesap_numarasi"],
    ),
    (
        "address",
        &[
            "home_address",
            "adres",
            "adresim",
            "ev_adresi",
            "ev_adresim",
        ],
    ),
    ("api_key", &["apikey", "api_anahtari"]),
    ("bank", &["banka", "bank_name", "banka_adi"]),
    (
        "birth_date",
        &[
            "birthday",
            "date_of_birth",
            "dob",
            "dogum_tarihi",
            "dogum_gunu",
        ],
    ),
    (
        "card_number",
        &[
            "card_no",
            "kart_no",
            "kart_numarasi",
            "credit_card",
            "kredi_karti",
        ],
    ),
    ("city", &["il", "sehir"]),
    ("company", &["sirket", "firma"]),
    ("country", &["ulke"]),
    ("cvv", &["cvc"]),
    ("database", &["db", "veritabani"]),
    ("district", &["ilce"]),
    ("email", &["e_mail", "mail", "eposta", "e_posta"]),
    (
        "expiry",
        &["expiration", "son_kullanma", "son_kullanma_tarihi", "skt"],
    ),
    ("first_name", &["ad", "isim"]),
    (
        "full_name",
        &[
            "name",
            "ad_soyad",
            "adi_soyadi",
            "isim_soyisim",
            "adim_soyadim",
        ],
    ),
    (
        "host",
        &[
            "hostname",
            "server",
            "sunucu",
            "ip",
            "ip_address",
            "ip_adresi",
        ],
    ),
    ("iban", &["iban_no", "ibanim"]),
    ("last_name", &["surname", "soyad", "soyadi", "soyisim"]),
    ("license_plate", &["plate", "plaka"]),
    (
        "national_id",
        &[
            "tc",
            "tckn",
            "tc_no",
            "tc_kimlik",
            "tc_kimlik_no",
            "kimlik_no",
            "ssn",
        ],
    ),
    ("note", &["notes", "not", "notlar"]),
    ("passport", &["passport_no", "pasaport", "pasaport_no"]),
    ("password", &["pass", "pwd", "sifre", "sifrem", "parola"]),
    (
        "phone",
        &[
            "phone_number",
            "mobile",
            "tel",
            "telefon",
            "telefon_no",
            "gsm",
            "cep",
            "cep_telefonu",
        ],
    ),
    ("pin", &["pin_kodu"]),
    ("port", &[]),
    ("postal_code", &["zip", "zip_code", "posta_kodu"]),
    ("secret", &["gizli_anahtar", "secret_key"]),
    ("tax_id", &["vergi_no", "vkn", "vergi_numarasi"]),
    ("token", &["access_token"]),
    ("url", &["link", "site", "website", "web_sitesi"]),
    ("username", &["user", "login", "kullanici", "kullanici_adi"]),
    ("wifi_name", &["ssid", "wifi", "wifi_adi"]),
    ("wifi_password", &["wifi_sifresi", "wifi_parolasi"]),
];

/// What pasted text turned out to be.
pub enum Pasted {
    /// Ready to store.
    Entry(Box<Draft>),
    /// An SSH private key, which is only useful together with a server.
    SshKey,
}

/// A vault entry that still needs a free handle.
pub struct Draft {
    /// Handle to start from, built from safe words only.
    pub base: String,
    /// Recognised provider.
    pub provider_id: Option<String>,
    /// Hosts of the recognised provider. Empty for records.
    pub domains: Vec<String>,
    /// Egress policy.
    pub policy: InjectionPolicy,
    /// The secret itself.
    pub payload: CredentialPayload,
}

impl Draft {
    fn record(base: String, fields: BTreeMap<String, String>) -> Self {
        Self {
            base,
            provider_id: None,
            domains: Vec::new(),
            policy: InjectionPolicy::default(),
            payload: CredentialPayload::KvBundle { fields },
        }
    }

    fn api_key(spec: &ProviderSpec, value: &str) -> Self {
        Self {
            base: spec.base_handle(),
            provider_id: Some(spec.id.clone()),
            domains: spec.allowed_domains.clone(),
            policy: InjectionPolicy {
                allowed_headers: spec.enrollment_headers(),
                allowed_query_params: spec.enrollment_query_params(),
                ..Default::default()
            },
            payload: CredentialPayload::ApiKey {
                value: value.to_string(),
                header_template: None,
            },
        }
    }
}

/// Lower-case ASCII form of a label: `Ev Adresi` and `ev_adresi` are the same.
fn fold_label(label: &str) -> String {
    let mut out = String::new();
    for ch in label.trim().chars() {
        let plain = match ch {
            'ı' | 'İ' => 'i',
            'ş' | 'Ş' => 's',
            'ğ' | 'Ğ' => 'g',
            'ü' | 'Ü' => 'u',
            'ö' | 'Ö' => 'o',
            'ç' | 'Ç' => 'c',
            c => c.to_ascii_lowercase(),
        };
        if plain.is_ascii_alphanumeric() {
            out.push(plain);
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    out.truncate(out.trim_end_matches('_').len());
    out
}

fn known_label(label: &str) -> Option<&'static str> {
    let folded = fold_label(label);
    KNOWN_LABELS
        .iter()
        .find(|(name, others)| *name == folded || others.contains(&folded.as_str()))
        .map(|(name, _)| *name)
}

/// `DB_PASSWORD`, as opposed to an upper-case token that happens to stand before a `=`.
fn is_variable_name(name: &str) -> bool {
    name.len() <= 64
        && name.contains('_')
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Field name for a label, or `None` when the label may not be shown to agents.
fn safe_field_name(label: &str, assignment: bool) -> Option<String> {
    known_label(label).map(str::to_string).or_else(|| {
        (assignment && is_variable_name(label)).then(|| {
            let parts: Vec<&str> = label.split('_').filter(|p| !p.is_empty()).collect();
            parts.join("_")
        })
    })
}

/// Split `NAME=value` or `Label: value`. The flag tells which of the two it was.
fn split_line(line: &str) -> Option<(&str, &str, bool)> {
    let line = line.trim();
    let body = line.strip_prefix("export ").unwrap_or(line);
    if let Some((name, value)) = body.split_once('=') {
        let name = name.trim();
        let identifier = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        // Base64 padding also looks like an assignment.
        if identifier && !value.trim_matches('=').trim().is_empty() {
            return Some((name, unquote(value.trim()), true));
        }
    }
    let (label, value) = line.split_once(':')?;
    let value = value.trim();
    let is_label = label.chars().any(char::is_alphabetic) && label.chars().count() <= 40;
    (is_label && !value.is_empty() && !value.starts_with("//")).then_some((
        label.trim(),
        value,
        false,
    ))
}

fn unquote(value: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|v| v.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
}

/// Read labelled lines. Lines without a label continue the value above them.
fn labelled(text: &str) -> Option<Vec<(String, String, bool)>> {
    let mut out: Vec<(String, String, bool)> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        if line.trim_start().starts_with('#') {
            continue;
        }
        match split_line(line) {
            Some((label, value, assignment)) => {
                out.push((label.to_string(), value.to_string(), assignment));
            }
            None => {
                let (_, value, _) = out.last_mut()?;
                value.push('\n');
                value.push_str(line.trim());
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Flat JSON object as labelled values. Nested values keep their JSON text.
fn labelled_json(text: &str) -> Option<Vec<(String, String, bool)>> {
    let serde_json::Value::Object(map) = serde_json::from_str(text).ok()? else {
        return None;
    };
    let out: Vec<_> = map
        .into_iter()
        .map(|(key, value)| {
            let text = match value {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            };
            (key, text, true)
        })
        .collect();
    (!out.is_empty()).then_some(out)
}

fn free_name(base: &str, fields: &BTreeMap<String, String>) -> String {
    (1..)
        .map(|n| {
            if n == 1 {
                base.to_string()
            } else {
                format!("{base}_{n}")
            }
        })
        .find(|name| !fields.contains_key(name))
        .unwrap_or_else(|| base.to_string())
}

/// Store any text as a personal record, whatever it looks like.
pub fn record_from(text: &str) -> Draft {
    let text = text.trim();
    let mut fields = BTreeMap::new();

    let pairs = labelled_json(text)
        .or_else(|| labelled(text))
        .unwrap_or_default();
    // A single unknown label is more likely part of a sentence or a token.
    let usable = pairs.len() > 1
        || pairs
            .iter()
            .any(|(label, _, assignment)| safe_field_name(label, *assignment).is_some());
    if !usable {
        let name = if text.contains('\n') { "text" } else { "value" };
        fields.insert(name.to_string(), text.to_string());
        return Draft::record("record".to_string(), fields);
    }

    let mut unknown = 0;
    for (label, value, assignment) in pairs {
        let name = safe_field_name(&label, assignment).unwrap_or_else(|| {
            unknown += 1;
            format!("field_{unknown}")
        });
        fields.insert(free_name(&name, &fields), value);
    }
    let base = match fields.keys().next() {
        Some(only) if fields.len() == 1 => only.to_ascii_lowercase(),
        _ if fields.contains_key("username") && fields.contains_key("password") => {
            "login".to_string()
        }
        _ => "record".to_string(),
    };
    if unknown > 0 || text.lines().any(|l| l.trim_start().starts_with('#')) {
        // Unknown labels and comments are secret too, but the owner must not lose them.
        fields.insert(free_name(ORIGINAL_FIELD, &fields), text.to_string());
    }
    Draft::record(base, fields)
}

/// Provider whose key format matches with high confidence. `None` if several match.
fn provider_of_key<'r>(value: &str, registry: &'r ProviderRegistry) -> Option<&'r ProviderSpec> {
    if value.is_empty() || value.contains(char::is_whitespace) {
        return None;
    }
    let found = registry.detect(&SecretString::from(value.to_owned()));
    let mut sure = found
        .candidates
        .iter()
        .filter(|c| c.confidence == Confidence::High);
    let only = sure.next()?;
    if sure.next().is_some() {
        return None;
    }
    registry.get(&only.provider_id)
}

/// Whether text is a private key in a format `ssh` uses.
pub fn is_private_key(text: &str) -> bool {
    let first = text.trim_start().lines().next().unwrap_or_default();
    (first.starts_with("-----BEGIN ") && first.contains("PRIVATE KEY-----"))
        || first.starts_with("PuTTY-User-Key-File-")
}

/// Work out what pasted text is. Everything happens locally.
pub fn recognise(text: &str, registry: &ProviderRegistry) -> Result<Pasted> {
    let text = text.trim();
    if text.is_empty() {
        bail!("There is nothing to store: the text is empty.");
    }
    if text.len() > MAX_PASTE_BYTES {
        bail!("The text is larger than 256 KiB. Store a smaller part of it.");
    }
    if is_private_key(text) {
        return Ok(Pasted::SshKey);
    }
    if text.starts_with("otpauth://") {
        let issuer = url::Url::parse(text).ok().and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "issuer")
                .map(|(_, v)| v.into_owned())
        });
        let known = issuer.and_then(|i| registry.resolve_id_or_alias(&i));
        return Ok(Pasted::Entry(Box::new(Draft {
            base: known.map_or_else(|| "totp".to_string(), |p| format!("{}_totp", p.id)),
            provider_id: None,
            domains: Vec::new(),
            policy: InjectionPolicy::default(),
            payload: CredentialPayload::TotpSecret {
                totp: text.to_string(),
            },
        })));
    }

    // `OPENAI_API_KEY=sk-…` is a key too.
    let value = match split_line(text) {
        Some((_, value, true)) if !text.contains('\n') => value,
        _ => text,
    };
    if let Some(spec) = provider_of_key(value, registry) {
        if spec.kind == CredentialKind::ApiKey && !spec.allowed_domains.is_empty() {
            return Ok(Pasted::Entry(Box::new(Draft::api_key(spec, value))));
        }
        bail!(
            "This is a {} key, which also needs details about your account. Run `sealmux add {} --from-clipboard`.",
            spec.display_name,
            spec.id
        );
    }
    Ok(Pasted::Entry(Box::new(record_from(text))))
}

/// Store a draft under a handle nothing else uses. A handle chosen by the owner must be free.
pub fn store(
    vault: &dyn VaultRepository,
    draft: Draft,
    name: Option<&str>,
    mut tags: Vec<String>,
    actor: &str,
) -> Result<CredentialMetadata> {
    let existing: Vec<String> = vault
        .list_credentials()?
        .into_iter()
        .map(|c| c.handle)
        .collect();
    let handle = match name {
        Some(name) => {
            sealmux_core::validate_handle_name(name)?;
            if existing.iter().any(|h| h.eq_ignore_ascii_case(name)) {
                bail!("The name '{name}' is already in use. Nothing was changed.");
            }
            name.to_string()
        }
        None => {
            tags.push(AUTO_NAME_TAG.to_string());
            let taken: Vec<&str> = existing.iter().map(String::as_str).collect();
            propose_handle(&draft.base, &taken)
        }
    };
    let meta = vault.upsert_credential(NewCredential {
        handle,
        allowed_domains: draft.domains,
        injection_policy: draft.policy,
        tags,
        provider_id: draft.provider_id,
        account_label: None,
        payload: draft.payload,
    })?;
    let _ = vault.append_audit(NewAuditEvent {
        agent_name: actor.to_string(),
        action: "credential_add".to_string(),
        handle: Some(meta.handle.clone()),
        target_host: None,
        decision: AuditDecision::Allow,
        reason: format!("stored {} credential v{}", meta.kind, meta.version),
    });
    Ok(meta)
}

/// Field names of a stored record, for confirming what was saved.
pub fn field_names(vault: &dyn VaultRepository, handle: &str) -> Result<Vec<String>> {
    let cred = vault.get_credential_by_handle(handle)?;
    Ok(match cred.as_ref().map(|c| c.payload()) {
        Some(CredentialPayload::KvBundle { fields }) => fields.keys().cloned().collect(),
        _ => Vec::new(),
    })
}

/// Where an agent asked to use an entry.
#[derive(Debug, Default)]
pub struct Access {
    /// Hosts for `{{smx:…}}` placeholders, header or body.
    pub domains: Vec<String>,
    /// Handles and IDs of `ssh_server` entries.
    pub servers: Vec<(String, String)>,
}

impl Access {
    /// Read a request again from the vault; nothing in it is trusted.
    pub fn from_request(
        vault: &dyn VaultRepository,
        request: &CredentialRequestRecord,
    ) -> Result<Self> {
        let mut servers = Vec::new();
        for scope in &request.requested_scopes {
            let Some(handle) = scope.strip_prefix(SERVER_SCOPE_PREFIX) else {
                bail!("This request asks for something SealMux does not know: {scope:?}");
            };
            match vault.get_credential_by_handle(handle)? {
                Some(c) if c.meta.kind == CredentialKind::SshServer => {
                    servers.push((c.meta.handle, c.meta.id));
                }
                _ => bail!("The server '{handle}' from this request no longer exists."),
            }
        }
        let domains = request
            .requested_domains
            .iter()
            .map(|d| sealmux_policy::validate_domain_pattern(d))
            .collect::<std::result::Result<_, _>>()?;
        Ok(Self { domains, servers })
    }

    /// Whether there is anything to allow.
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty() && self.servers.is_empty()
    }

    /// What the owner agrees to, one line each.
    pub fn explain(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.domains.is_empty() {
            out.push(format!(
                "Agents can send its values to: {} (in headers and in the request body).",
                self.domains.join(", ")
            ));
        }
        if !self.servers.is_empty() {
            let names: Vec<&str> = self.servers.iter().map(|(h, _)| h.as_str()).collect();
            out.push(format!(
                "Commands on these servers can use its values: {}. An agent that controls a server could read a value there.",
                names.join(", ")
            ));
        }
        out
    }
}

/// Let an existing entry be used in more places.
pub fn grant(
    vault: &dyn VaultRepository,
    handle: &str,
    access: &Access,
) -> Result<CredentialMetadata> {
    let Some(cred) = vault.get_credential_by_handle(handle)? else {
        bail!("The entry '{handle}' no longer exists.");
    };
    let kind = cred.meta.kind;
    if kind == CredentialKind::SshServer || access.is_empty() {
        bail!("There is nothing to allow for '{handle}'.");
    }
    if !access.domains.is_empty() && kind != CredentialKind::KvBundle {
        bail!("'{handle}' is a {kind} entry. Only personal records can get new hosts this way.");
    }
    let mut domains = cred.meta.allowed_domains.clone();
    let mut policy = cred.meta.injection_policy.clone();
    for domain in &access.domains {
        if !domains.contains(domain) {
            domains.push(domain.clone());
        }
        policy.allow_body_injection = true;
    }
    for (_, id) in &access.servers {
        if !policy.allowed_servers.contains(id) {
            policy.allowed_servers.push(id.clone());
        }
    }
    Ok(vault.upsert_credential(NewCredential {
        handle: cred.meta.handle.clone(),
        allowed_domains: domains,
        injection_policy: policy,
        tags: cred.meta.tags.clone(),
        provider_id: cred.meta.provider_id.clone(),
        account_label: cred.meta.account_label.clone(),
        payload: cred.payload().clone(),
    })?)
}

/// Mark a request as answered and record who was allowed what.
pub fn fulfil(
    vault: &dyn VaultRepository,
    request: &CredentialRequestRecord,
    meta: &CredentialMetadata,
    actor: &str,
) -> Result<CredentialRequestRecord> {
    let resolved = vault.resolve_credential_request(
        &request.id,
        CredentialRequestStatus::Fulfilled,
        Some(&meta.handle),
    )?;
    let _ = vault.append_audit(NewAuditEvent {
        agent_name: actor.to_string(),
        action: "credential_request_approve".to_string(),
        handle: Some(meta.handle.clone()),
        target_host: request.requested_domains.first().cloned(),
        decision: AuditDecision::Allow,
        reason: format!(
            "approved request {} for agent '{}'; domains={:?} scopes={:?}",
            request.id, request.agent_name, request.requested_domains, request.requested_scopes
        ),
    });
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use sealmux_core::{MasterKey, SqliteVault};

    use super::*;

    fn draft(text: &str) -> Draft {
        match recognise(text, ProviderRegistry::builtin()).expect("recognised") {
            Pasted::Entry(draft) => *draft,
            Pasted::SshKey => panic!("not a key"),
        }
    }

    fn fields(text: &str) -> BTreeMap<String, String> {
        match &draft(text).payload {
            CredentialPayload::KvBundle { fields } => fields.clone(),
            other => panic!("not a record: {}", other.kind()),
        }
    }

    #[test]
    fn labels_become_known_names_in_both_languages() {
        let got = fields(
            "Ad Soyad: Deniz Örnek\nEv Adresi: Örnek Mah. 1. Sok\nNo 5 Daire 2\nTELEFON: 0555 000 00 00\nİl: Ankara",
        );
        assert_eq!(got["full_name"], "Deniz Örnek");
        assert_eq!(got["address"], "Örnek Mah. 1. Sok\nNo 5 Daire 2");
        assert_eq!(got["phone"], "0555 000 00 00");
        assert_eq!(got["city"], "Ankara");
        assert_eq!(got.len(), 4);
    }

    #[test]
    fn names_never_repeat_pasted_text() {
        let text = "Deniz Örnek: 12345678\nGizli Proje Adı: kartal-7\nIBAN: TR00 0000";
        let draft = draft(text);
        assert_eq!(draft.base, "record");
        let got = fields(text);
        let names: Vec<&str> = got.keys().map(String::as_str).collect();
        assert_eq!(names, ["field_1", "field_2", "iban", "original"]);
        assert_eq!(got["original"], text);
        assert_eq!(
            fields("DENIZORNEK=12345678")["value"],
            "DENIZORNEK=12345678"
        );
    }

    #[test]
    fn nothing_is_lost_from_text_that_only_looks_labelled() {
        for text in [
            "dGVzdGluZy1iYXNlNjQ=",
            "https://example.com/path?token=abc",
            "sid=abcdef012345",
            "remember: call the plumber",
            "two lines\nof prose",
        ] {
            let got = fields(text);
            assert_eq!(got.len(), 1, "{text}");
            assert_eq!(got.values().next().map(String::as_str), Some(text));
        }
    }

    #[test]
    fn repeated_labels_keep_every_value() {
        let got = fields("phone: 111\ntelefon: 222\nDB_PASSWORD='quoted value'");
        assert_eq!(got["phone"], "111");
        assert_eq!(got["phone_2"], "222");
        assert_eq!(got["DB_PASSWORD"], "quoted value");
    }

    #[test]
    fn flat_json_becomes_fields() {
        let got = fields(r#"{"username": "deniz", "password": "p-123456", "port": 5432}"#);
        assert_eq!(got["port"], "5432");
        assert_eq!(draft(r#"{"username":"a","password":"b"}"#).base, "login");
    }

    #[test]
    fn provider_keys_keep_their_domain_lock() {
        let key = format!("github_pat_{}_{}", "A".repeat(22), "b".repeat(59));
        for text in [key.clone(), format!("GITHUB_TOKEN={key}")] {
            let draft = draft(&text);
            assert_eq!(draft.provider_id.as_deref(), Some("github"));
            assert!(draft.domains.contains(&"api.github.com".to_string()));
            assert!(
                matches!(&draft.payload, CredentialPayload::ApiKey { value, .. } if *value == key)
            );
        }
    }

    #[test]
    fn private_keys_and_totp_are_recognised() {
        let registry = ProviderRegistry::builtin();
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----";
        assert!(matches!(recognise(key, registry), Ok(Pasted::SshKey)));
        let totp = draft("otpauth://totp/GitHub:deniz?secret=JBSWY3DPEHPK3PXP&issuer=GitHub");
        assert_eq!(totp.base, "github_totp");
        let totp = draft("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=Deniz%20Bank");
        assert_eq!(totp.base, "totp");
        assert!(recognise("  ", registry).is_err());
    }

    fn open_vault() -> (tempfile::TempDir, SqliteVault) {
        let dir = tempfile::tempdir().expect("dir");
        let vault =
            SqliteVault::open(dir.path(), MasterKey::generate().expect("key")).expect("vault");
        (dir, vault)
    }

    #[test]
    fn storing_never_overwrites() {
        let (_dir, vault) = open_vault();
        let first = store(&vault, draft("iban: TR1"), None, vec![], "cli").expect("first");
        let second = store(&vault, draft("iban: TR2"), None, vec![], "cli").expect("second");
        assert_eq!(
            (first.handle.as_str(), second.handle.as_str()),
            ("iban", "iban_2")
        );
        assert!(first.allowed_domains.is_empty());
        assert!(store(&vault, draft("iban: TR3"), Some("IBAN"), vec![], "cli").is_err());
        let kept = vault
            .get_credential_by_handle("iban")
            .expect("read")
            .expect("kept");
        assert!(matches!(
            kept.payload(),
            CredentialPayload::KvBundle { fields } if fields["iban"] == "TR1"
        ));
    }

    #[test]
    fn only_records_get_new_hosts() {
        let (_dir, vault) = open_vault();
        store(&vault, draft("iban: TR1"), None, vec![], "cli").expect("record");
        let key = format!("github_pat_{}_{}", "A".repeat(22), "b".repeat(59));
        let api = store(&vault, draft(&key), None, vec![], "cli").expect("key");
        let access = Access {
            domains: vec!["shop.example.com".to_string()],
            servers: vec![],
        };
        let meta = grant(&vault, "iban", &access).expect("grant");
        assert_eq!(meta.allowed_domains, ["shop.example.com"]);
        assert!(meta.injection_policy.allow_body_injection);
        assert!(grant(&vault, &api.handle, &access).is_err());

        let server = Access {
            domains: vec![],
            servers: vec![("box".to_string(), "id-1".to_string())],
        };
        let meta = grant(&vault, &api.handle, &server).expect("server grant");
        assert_eq!(meta.injection_policy.allowed_servers, ["id-1"]);
        assert!(!meta.injection_policy.allow_body_injection);
        assert!(grant(&vault, "iban", &Access::default()).is_err());
    }
}
