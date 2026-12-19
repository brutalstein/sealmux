use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use secrecy::{CloneableSecret, ExposeSecret, SecretBox, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CoreError, Result};

/// Supported credential domain categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    /// Stateless API key or bearer secret.
    ApiKey,
    /// OAuth 2.0 / 2.1 access + refresh token pair.
    Oauth2,
    /// IMAP/SMTP mail account (password or XOAUTH2).
    MailAccount,
    /// Captured browser web portal session + optional self-healer login data.
    WebSession,
    /// Username + password (+ optional TOTP) pair.
    LoginPassword,
    /// Standalone RFC 6238 TOTP secret.
    TotpSecret,
    /// Arbitrary key-value secret bundle.
    KvBundle,
    /// SSH server login (key or password) used only by SealMux's own SSH client.
    SshServer,
}

impl CredentialKind {
    /// Canonical snake_case identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::Oauth2 => "oauth2",
            Self::MailAccount => "mail_account",
            Self::WebSession => "web_session",
            Self::LoginPassword => "login_password",
            Self::TotpSecret => "totp_secret",
            Self::KvBundle => "kv_bundle",
            Self::SshServer => "ssh_server",
        }
    }
}

impl fmt::Display for CredentialKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CredentialKind {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "api_key" => Ok(Self::ApiKey),
            "oauth2" => Ok(Self::Oauth2),
            "mail_account" => Ok(Self::MailAccount),
            "web_session" => Ok(Self::WebSession),
            "login_password" => Ok(Self::LoginPassword),
            "totp_secret" => Ok(Self::TotpSecret),
            "kv_bundle" => Ok(Self::KvBundle),
            "ssh_server" => Ok(Self::SshServer),
            other => Err(CoreError::Validation(format!(
                "unknown credential kind '{other}'"
            ))),
        }
    }
}

/// Tag of entries whose handle SealMux chose. Agents may rename only these.
pub const AUTO_NAME_TAG: &str = "auto_named";

/// How commands become root on an SSH server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SudoMode {
    /// Commands run as the login user.
    Off,
    /// `sudo` works without a password.
    #[default]
    Passwordless,
    /// `sudo` needs the stored password.
    Password,
}

/// Policy tier governing sensitive egress operations (for example `smx_mail_send`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalTier {
    /// Allowed autonomously without blocking.
    #[default]
    Autonomous,
    /// Allowed and highlighted in the audit log for user visibility.
    LogNotify,
    /// Strictly blocked.
    Block,
}

/// Deterministic egress policy bound to a credential.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InjectionPolicy {
    /// Permitted HTTP methods (empty = all methods allowed).
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Permitted URL path globs (empty = all paths allowed).
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    /// Optional header value template (default for API keys: `Bearer {{value}}`).
    #[serde(default)]
    pub header_template: Option<String>,
    /// Action tier enforced for side-effecting operations such as mail sending.
    #[serde(default)]
    pub approval_tier: ApprovalTier,
    /// Explicit opt-in allowing placeholder substitution inside HTTP request bodies (default false).
    #[serde(default)]
    pub allow_body_injection: bool,
    /// Explicitly allowlisted URL query parameter names where this credential may be injected.
    #[serde(default)]
    pub allowed_query_params: Vec<String>,
    /// Header allowlist saved when enrolling a credential with an explicit provider recipe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_headers: Option<Vec<String>>,
    /// IDs of `ssh_server` entries whose commands may receive this credential. IDs, not handles, so
    /// that a renamed or recreated entry never inherits a grant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_servers: Vec<String>,
}

/// Encrypted secret payload stored inside `credentials.encrypted_payload`.
///
/// Deliberately implements `Zeroize` + `ZeroizeOnDrop` and omits `Serialize` from any external
/// display types; serialization is restricted to envelope encryption inside `sealmux-core`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CredentialPayload {
    /// Stateless API key or webhook secret.
    ApiKey {
        /// Secret key or token string.
        value: String,
        /// Optional header format template (e.g. `Bearer {{value}}`).
        #[serde(default)]
        header_template: Option<String>,
    },
    /// OAuth 2.0 / 2.1 credential set.
    Oauth2 {
        /// Recipe/provider name (e.g. `google`, `github`).
        provider: String,
        /// OAuth client ID.
        client_id: String,
        /// Optional confidential client secret.
        #[serde(default)]
        client_secret: Option<String>,
        /// Current access token.
        #[serde(default)]
        access_token: Option<String>,
        /// Current refresh token.
        #[serde(default)]
        refresh_token: Option<String>,
        /// Last known token lifetime in seconds.
        #[serde(default)]
        expires_in: Option<i64>,
        /// Authorized scopes.
        #[serde(default)]
        scopes: Vec<String>,
        /// Optional override token endpoint URL (primarily for custom providers or tests).
        #[serde(default)]
        token_url_override: Option<String>,
    },
    /// IMAP/SMTP email account.
    MailAccount {
        /// Email address (`user@domain`).
        email: String,
        /// Login username (defaults to `email` if absent).
        #[serde(default)]
        username: Option<String>,
        /// App password / mailbox password (optional when `oauth_handle` is used).
        #[serde(default)]
        password: Option<String>,
        /// IMAP server hostname.
        imap_host: String,
        /// IMAP server TLS port (defaults to 993).
        #[serde(default = "default_imap_port")]
        imap_port: u16,
        /// SMTP server hostname.
        smtp_host: String,
        /// SMTP server port (defaults to 465).
        #[serde(default = "default_smtp_port")]
        smtp_port: u16,
        /// Optional handle of an OAuth2 credential used for XOAUTH2.
        #[serde(default)]
        oauth_handle: Option<String>,
    },
    /// Persistent web portal session and optional self-healing credentials.
    WebSession {
        /// Portal login URL.
        login_url: String,
        /// Login username for non-LLM self-healing.
        #[serde(default)]
        username: Option<String>,
        /// Login password for non-LLM self-healing.
        #[serde(default)]
        password: Option<String>,
        /// Base32 TOTP seed or `otpauth://` URI for self-healing.
        #[serde(default)]
        totp: Option<String>,
        /// Web-healer recipe name (e.g. `generic-form-totp`).
        #[serde(default)]
        recipe: Option<String>,
        /// Optional keep-alive target URL.
        #[serde(default)]
        keepalive_url: Option<String>,
    },
    /// Username/password (+ optional TOTP) credential.
    LoginPassword {
        /// Account username or email.
        username: String,
        /// Account password.
        password: String,
        /// Optional TOTP seed or `otpauth://` URI.
        #[serde(default)]
        totp: Option<String>,
        /// Optional portal login URL.
        #[serde(default)]
        login_url: Option<String>,
    },
    /// Standalone TOTP seed.
    TotpSecret {
        /// Raw Base32 seed or `otpauth://` URI.
        totp: String,
    },
    /// Arbitrary key-value bundle.
    KvBundle {
        /// Map of field name to secret value.
        fields: BTreeMap<String, String>,
    },
    /// SSH server login. No field is reachable through a placeholder.
    SshServer {
        /// Host name or IP address, entered by the owner.
        host: String,
        /// TCP port.
        #[serde(default = "default_ssh_port")]
        port: u16,
        /// Login user.
        username: String,
        /// Private key in OpenSSH, PEM or PuTTY format.
        #[serde(default)]
        private_key: Option<String>,
        /// Passphrase of the private key.
        #[serde(default)]
        passphrase: Option<String>,
        /// Login password, used when there is no key.
        #[serde(default)]
        password: Option<String>,
        /// How commands become root.
        #[serde(default)]
        sudo: SudoMode,
        /// Password for [`SudoMode::Password`].
        #[serde(default)]
        sudo_password: Option<String>,
        /// Pinned server key (`<type> <base64>`). Agents are refused while it is missing.
        #[serde(default)]
        host_key: Option<String>,
    },
}

fn default_imap_port() -> u16 {
    993
}

fn default_smtp_port() -> u16 {
    465
}

fn default_ssh_port() -> u16 {
    22
}

impl fmt::Debug for CredentialPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialPayload")
            .field("kind", &self.kind())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for CredentialPayload {
    fn zeroize(&mut self) {
        match self {
            Self::ApiKey {
                value,
                header_template,
            } => {
                value.zeroize();
                header_template.zeroize();
            }
            Self::Oauth2 {
                provider,
                client_id,
                client_secret,
                access_token,
                refresh_token,
                expires_in,
                scopes,
                token_url_override,
            } => {
                provider.zeroize();
                client_id.zeroize();
                client_secret.zeroize();
                access_token.zeroize();
                refresh_token.zeroize();
                expires_in.zeroize();
                for s in scopes.iter_mut() {
                    s.zeroize();
                }
                scopes.clear();
                token_url_override.zeroize();
            }
            Self::MailAccount {
                email,
                username,
                password,
                imap_host,
                imap_port,
                smtp_host,
                smtp_port,
                oauth_handle,
            } => {
                email.zeroize();
                username.zeroize();
                password.zeroize();
                imap_host.zeroize();
                imap_port.zeroize();
                smtp_host.zeroize();
                smtp_port.zeroize();
                oauth_handle.zeroize();
            }
            Self::WebSession {
                login_url,
                username,
                password,
                totp,
                recipe,
                keepalive_url,
            } => {
                login_url.zeroize();
                username.zeroize();
                password.zeroize();
                totp.zeroize();
                recipe.zeroize();
                keepalive_url.zeroize();
            }
            Self::LoginPassword {
                username,
                password,
                totp,
                login_url,
            } => {
                username.zeroize();
                password.zeroize();
                totp.zeroize();
                login_url.zeroize();
            }
            Self::TotpSecret { totp } => {
                totp.zeroize();
            }
            Self::KvBundle { fields } => {
                for val in fields.values_mut() {
                    val.zeroize();
                }
                fields.clear();
            }
            Self::SshServer {
                host,
                port: _,
                username,
                private_key,
                passphrase,
                password,
                sudo: _,
                sudo_password,
                host_key,
            } => {
                host.zeroize();
                username.zeroize();
                private_key.zeroize();
                passphrase.zeroize();
                password.zeroize();
                sudo_password.zeroize();
                host_key.zeroize();
            }
        }
    }
}

impl Drop for CredentialPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CredentialPayload {}

impl CloneableSecret for CredentialPayload {}

impl CredentialPayload {
    /// Return the matching [`CredentialKind`].
    pub fn kind(&self) -> CredentialKind {
        match self {
            Self::ApiKey { .. } => CredentialKind::ApiKey,
            Self::Oauth2 { .. } => CredentialKind::Oauth2,
            Self::MailAccount { .. } => CredentialKind::MailAccount,
            Self::WebSession { .. } => CredentialKind::WebSession,
            Self::LoginPassword { .. } => CredentialKind::LoginPassword,
            Self::TotpSecret { .. } => CredentialKind::TotpSecret,
            Self::KvBundle { .. } => CredentialKind::KvBundle,
            Self::SshServer { .. } => CredentialKind::SshServer,
        }
    }

    /// Parse a payload from an explicit `kind` and the untagged per-kind JSON object specified in `docs/API.md`.
    pub fn from_kind_and_json(
        kind: CredentialKind,
        mut secret_obj: serde_json::Value,
    ) -> Result<Self> {
        let obj = secret_obj.as_object_mut().ok_or_else(|| {
            CoreError::Validation("credential secret payload must be a JSON object".to_string())
        })?;
        obj.insert(
            "kind".to_string(),
            serde_json::Value::String(kind.as_str().to_string()),
        );
        serde_json::from_value(secret_obj)
            .map_err(|e| CoreError::Validation(format!("invalid {kind} secret payload: {e}")))
    }

    /// Extract all sensitive secret strings (`len >= 8`) for multi-encoding DLP scrubber indexing.
    pub fn extract_dlp_secrets(&self) -> Vec<SecretString> {
        let mut out = Vec::new();
        let mut push_if_sensitive = |s: &str| {
            if s.len() >= 8 {
                out.push(SecretString::from(s));
            }
        };

        match self {
            Self::ApiKey { value, .. } => {
                push_if_sensitive(value);
                // Key-as-Basic-username providers send `base64(key ":")` on the wire.
                push_if_sensitive(&http_basic_value(value, ""));
            }
            Self::Oauth2 {
                client_secret,
                access_token,
                refresh_token,
                ..
            } => {
                if let Some(s) = client_secret {
                    push_if_sensitive(s);
                }
                if let Some(s) = access_token {
                    push_if_sensitive(s);
                }
                if let Some(s) = refresh_token {
                    push_if_sensitive(s);
                }
            }
            Self::MailAccount { password, .. } => {
                if let Some(p) = password {
                    push_if_sensitive(p);
                }
            }
            Self::WebSession { password, totp, .. } => {
                if let Some(p) = password {
                    push_if_sensitive(p);
                }
                if let Some(t) = totp {
                    push_if_sensitive(t);
                }
            }
            Self::LoginPassword {
                username,
                password,
                totp,
                ..
            } => {
                push_if_sensitive(password);
                // The derived HTTP Basic value is sent on the wire, so DLP must know it too.
                push_if_sensitive(&http_basic_value(username, password));
                if let Some(t) = totp {
                    push_if_sensitive(t);
                }
            }
            Self::TotpSecret { totp } => push_if_sensitive(totp),
            Self::KvBundle { fields } => {
                for val in fields.values() {
                    push_if_sensitive(val);
                    for line in secret_lines(val) {
                        push_if_sensitive(line);
                    }
                }
            }
            Self::SshServer {
                private_key,
                passphrase,
                password,
                sudo_password,
                ..
            } => {
                for val in [private_key, passphrase, password, sudo_password]
                    .into_iter()
                    .flatten()
                {
                    push_if_sensitive(val);
                    for line in secret_lines(val) {
                        push_if_sensitive(line);
                    }
                }
            }
        }
        out
    }

    /// Resolve a placeholder field selector (e.g., `None`, `"api_key"`, `"bearer"`, `"password"`,
    /// `"basic"` (HTTP Basic `base64(username:password)`), `"basic_user"` (API key as Basic
    /// username with empty password), `"access_token"`, or KV key).
    pub fn resolve_field(&self, selector: Option<&str>) -> Option<SecretString> {
        let sel = selector.map(|s| s.trim()).filter(|s| !s.is_empty());
        match (self, sel) {
            (Self::ApiKey { value, .. }, None | Some("value" | "api_key" | "token")) => {
                Some(SecretString::from(value.as_str()))
            }
            (Self::ApiKey { value, .. }, Some("basic_user")) => {
                Some(SecretString::from(http_basic_value(value, "")))
            }
            (Self::ApiKey { value, .. }, Some("bearer")) => {
                Some(SecretString::from(format!("Bearer {value}")))
            }
            (
                Self::Oauth2 { access_token, .. },
                None | Some("access_token" | "token" | "value"),
            ) => access_token.as_deref().map(SecretString::from),
            (Self::Oauth2 { access_token, .. }, Some("bearer")) => access_token
                .as_deref()
                .map(|t| SecretString::from(format!("Bearer {t}"))),
            (Self::Oauth2 { refresh_token, .. }, Some("refresh_token")) => {
                refresh_token.as_deref().map(SecretString::from)
            }
            (Self::Oauth2 { client_secret, .. }, Some("client_secret")) => {
                client_secret.as_deref().map(SecretString::from)
            }
            (Self::Oauth2 { client_id, .. }, Some("client_id")) => {
                Some(SecretString::from(client_id.as_str()))
            }
            (Self::LoginPassword { password, .. }, None | Some("password" | "value")) => {
                Some(SecretString::from(password.as_str()))
            }
            (
                Self::LoginPassword {
                    username, password, ..
                },
                Some("basic"),
            ) => Some(SecretString::from(http_basic_value(username, password))),
            (Self::LoginPassword { username, .. }, Some("username")) => {
                Some(SecretString::from(username.as_str()))
            }
            (Self::LoginPassword { totp, .. }, Some("totp")) => {
                totp.as_deref().map(SecretString::from)
            }
            (Self::MailAccount { password, .. }, None | Some("password" | "value")) => {
                password.as_deref().map(SecretString::from)
            }
            (
                Self::MailAccount {
                    email, username, ..
                },
                Some("username" | "email"),
            ) => Some(SecretString::from(
                username.as_deref().unwrap_or(email.as_str()),
            )),
            (Self::WebSession { password, .. }, None | Some("password" | "value")) => {
                password.as_deref().map(SecretString::from)
            }
            (Self::WebSession { username, .. }, Some("username")) => {
                username.as_deref().map(SecretString::from)
            }
            (Self::WebSession { totp, .. }, Some("totp")) => {
                totp.as_deref().map(SecretString::from)
            }
            (Self::TotpSecret { totp }, None | Some("totp" | "value")) => {
                Some(SecretString::from(totp.as_str()))
            }
            (Self::KvBundle { fields }, Some(key)) => {
                fields.get(key).map(|v| SecretString::from(v.as_str()))
            }
            (Self::KvBundle { fields }, None) => fields
                .get("value")
                .or_else(|| fields.values().next())
                .map(|v| SecretString::from(v.as_str())),
            _ => None,
        }
    }
}

/// Lines of a multi-line secret, so a copy with other line endings or a partial print is masked too.
/// PEM armour is public text and would mask unrelated output.
fn secret_lines(value: &str) -> impl Iterator<Item = &str> {
    value
        .lines()
        .map(str::trim)
        .filter(move |line| line.len() < value.len() && !line.starts_with("-----"))
}

/// RFC 7617 HTTP Basic credential value: `base64(username ":" password)` (no `Basic ` prefix).
pub fn http_basic_value(username: &str, password: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
}

/// Non-secret metadata record for a stored credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialMetadata {
    /// Stable UUID.
    pub id: String,
    /// Unique handle name (e.g. `openai_prod`).
    pub handle: String,
    /// Credential category.
    pub kind: CredentialKind,
    /// Normalized allowlisted target host patterns.
    pub allowed_domains: Vec<String>,
    /// Deterministic egress policy.
    pub injection_policy: InjectionPolicy,
    /// Freeform tags.
    pub tags: Vec<String>,
    /// Optional built-in or user provider ID (`github`, `openai`, `google`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    /// Optional non-secret account label (`octocat`, `me@company.com`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    /// Monotonic version bound via AEAD AAD.
    pub version: i64,
    /// Creation timestamp (RFC 3339 UTC).
    pub created_at: String,
    /// Update timestamp (RFC 3339 UTC).
    pub updated_at: String,
}

/// Credential metadata paired with its decrypted payload wrapped in `SecretBox`.
#[derive(Debug, Clone)]
pub struct DecryptedCredential {
    /// Non-secret metadata.
    pub meta: CredentialMetadata,
    /// Secret payload held inside `SecretBox` with zeroize-on-drop.
    pub payload: SecretBox<CredentialPayload>,
}

impl DecryptedCredential {
    /// Convenience accessor for the secret payload.
    pub fn payload(&self) -> &CredentialPayload {
        self.payload.expose_secret()
    }
}

/// Input structure for creating or updating a credential in the vault.
#[derive(Clone)]
pub struct NewCredential {
    /// Unique handle name.
    pub handle: String,
    /// Normalized allowlisted target host patterns.
    pub allowed_domains: Vec<String>,
    /// Deterministic egress policy.
    pub injection_policy: InjectionPolicy,
    /// Freeform tags.
    pub tags: Vec<String>,
    /// Optional built-in or user provider ID (`github`, `openai`, ...).
    pub provider_id: Option<String>,
    /// Optional non-secret account label (`octocat`, `me@company.com`, ...).
    pub account_label: Option<String>,
    /// Decrypted secret payload to encrypt on write.
    pub payload: CredentialPayload,
}

impl fmt::Debug for NewCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewCredential")
            .field("handle", &self.handle)
            .field("kind", &self.payload.kind())
            .field("allowed_domains", &self.allowed_domains)
            .finish()
    }
}

/// Scoped agent token record (only prefix and SHA-256 hash are persisted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTokenRecord {
    /// Token record UUID.
    pub id: String,
    /// Agent identifier (e.g. `claude-code`, `opencode`).
    pub agent_name: String,
    /// First 8 characters for display (`smx_xxxx`).
    pub token_prefix: String,
    /// Lowercase hex SHA-256 hash of the bearer token.
    pub token_hash: String,
    /// Handle globs allowed for this token (`["*"]` or `["github_*"]`).
    pub allowed_handles: Vec<String>,
    /// MCP tool globs allowed for this token (`["*"]`).
    pub allowed_tools: Vec<String>,
    /// Requests per minute limit.
    pub rate_limit_rpm: u32,
    /// Whether the token has been revoked.
    pub revoked: bool,
    /// Creation timestamp (RFC 3339 UTC).
    pub created_at: String,
    /// Last authenticated usage timestamp.
    pub last_used_at: Option<String>,
}

/// Lifecycle state of an OAuth or web portal session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    /// Healthy and ready for use.
    Active,
    /// OAuth token refresh currently in progress.
    Refreshing,
    /// Non-LLM browser self-healing currently in progress.
    Healing,
    /// Session expired and requires refresh/heal.
    Expired,
    /// Hard failure (e.g., `invalid_grant` or CAPTCHA); human action required.
    NeedsHuman,
}

impl SessionStatus {
    /// Canonical snake_case string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Refreshing => "refreshing",
            Self::Healing => "healing",
            Self::Expired => "expired",
            Self::NeedsHuman => "needs_human",
        }
    }
}

impl fmt::Display for SessionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SessionStatus {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(Self::Active),
            "refreshing" => Ok(Self::Refreshing),
            "healing" => Ok(Self::Healing),
            "expired" => Ok(Self::Expired),
            "needs_human" => Ok(Self::NeedsHuman),
            other => Err(CoreError::Validation(format!(
                "unknown session status '{other}'"
            ))),
        }
    }
}

/// Persistent session record linked to a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Foreign key to `credentials.id`.
    pub credential_id: String,
    /// Current session state.
    pub status: SessionStatus,
    /// Expiration timestamp (RFC 3339 UTC).
    pub expires_at: Option<String>,
    /// Last refresh completion timestamp.
    pub last_refreshed_at: Option<String>,
    /// Last keep-alive heartbeat timestamp.
    pub last_heartbeat_at: Option<String>,
    /// Keep-alive heartbeat interval in seconds (`0` disables heartbeats).
    pub heartbeat_interval_secs: i64,
    /// Path to encrypted `.smxblob` file for web sessions.
    pub encrypted_blob_path: Option<String>,
    /// Associated OAuth provider or web-healer recipe identifier.
    pub recipe_name: Option<String>,
    /// Non-secret error message from last lifecycle failure.
    pub last_error: Option<String>,
    /// Update timestamp (RFC 3339 UTC).
    pub updated_at: String,
}

/// Audit log decision classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AuditDecision {
    /// Operation permitted and executed.
    Allow,
    /// Operation blocked by policy, scope, SSRF guard, or kill-switch.
    Deny,
    /// Output contained a secret pattern that was redacted by DLP.
    Scrubbed,
    /// Upstream or internal execution error.
    Error,
}

impl AuditDecision {
    /// Canonical uppercase string stored in `audit_log.decision`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
            Self::Scrubbed => "SCRUBBED",
            Self::Error => "ERROR",
        }
    }
}

impl fmt::Display for AuditDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuditDecision {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "ALLOW" => Ok(Self::Allow),
            "DENY" => Ok(Self::Deny),
            "SCRUBBED" => Ok(Self::Scrubbed),
            "ERROR" => Ok(Self::Error),
            other => Err(CoreError::Validation(format!(
                "unknown audit decision '{other}'"
            ))),
        }
    }
}

/// Hash-chained audit log row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonic sequence number starting at 1.
    pub seq: i64,
    /// Event timestamp (RFC 3339 UTC).
    pub timestamp: String,
    /// Agent or subsystem name.
    pub agent_name: String,
    /// Action identifier (`mcp_http`, `proxy_inject`, `oauth_refresh`, etc.).
    pub action: String,
    /// Target credential handle if applicable.
    pub handle: Option<String>,
    /// Target hostname if applicable.
    pub target_host: Option<String>,
    /// Policy decision.
    pub decision: AuditDecision,
    /// Human-readable machine reason code/summary.
    pub reason: String,
    /// SHA-256 hex of the previous audit entry (`"GENESIS"` for `seq = 1`).
    pub prev_hash: String,
    /// SHA-256 hex covering all fields and `prev_hash`.
    pub entry_hash: String,
}

/// Parameters for appending a new audit entry.
#[derive(Debug, Clone)]
pub struct NewAuditEvent {
    /// Agent or subsystem name.
    pub agent_name: String,
    /// Action identifier.
    pub action: String,
    /// Optional handle.
    pub handle: Option<String>,
    /// Optional target host.
    pub target_host: Option<String>,
    /// Decision classification.
    pub decision: AuditDecision,
    /// Non-secret reason description.
    pub reason: String,
}

/// Query filter for listing audit log entries.
#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    /// Maximum rows to return.
    pub limit: usize,
    /// Return entries with `seq < before_seq`.
    pub before_seq: Option<i64>,
    /// Filter by decision.
    pub decision: Option<AuditDecision>,
    /// Substring search over agent, action, handle, host, reason.
    pub query: Option<String>,
}

/// Result returned by cryptographic audit chain verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerificationReport {
    /// `true` when every row links cleanly from `GENESIS` without gaps or mutations.
    pub valid: bool,
    /// Total rows checked.
    pub total_entries: usize,
    /// First offending `seq` if invalid.
    pub first_invalid_seq: Option<i64>,
    /// Detailed description of detected integrity issues.
    pub issues: Vec<String>,
    /// Hash of the latest verified row, if any.
    pub head_hash: Option<String>,
}

/// Lifecycle state of an agent-initiated credential request awaiting local user approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CredentialRequestStatus {
    /// Created by an agent; waiting for the local human to approve or decline.
    #[default]
    Pending,
    /// Approved by the human and bound to a stored vault credential handle.
    Fulfilled,
    /// Explicitly declined by the human.
    Declined,
    /// Passed its TTL before human approval.
    Expired,
}

impl CredentialRequestStatus {
    /// Canonical lowercase database representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Fulfilled => "fulfilled",
            Self::Declined => "declined",
            Self::Expired => "expired",
        }
    }
}

impl fmt::Display for CredentialRequestStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CredentialRequestStatus {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pending" => Ok(Self::Pending),
            "fulfilled" => Ok(Self::Fulfilled),
            "declined" => Ok(Self::Declined),
            "expired" => Ok(Self::Expired),
            other => Err(CoreError::Validation(format!(
                "unknown credential request status '{other}'"
            ))),
        }
    }
}

/// Persistent non-secret request asking the local user to provide or approve a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialRequestRecord {
    /// Short human-friendly identifier (`req_<12 hex>`).
    pub id: String,
    /// Authenticated agent name that created the request.
    pub agent_name: String,
    /// Target provider ID or custom domain hint.
    pub provider: String,
    /// Human-readable reason the agent needs access.
    pub purpose: String,
    /// Optional suggested handle name (may be edited by the human before approval).
    pub requested_handle: Option<String>,
    /// Requested Domain-Lock patterns (human can narrow before approval).
    pub requested_domains: Vec<String>,
    /// Optional OAuth scopes requested.
    pub requested_scopes: Vec<String>,
    /// Current status.
    pub status: CredentialRequestStatus,
    /// Final stored credential handle once fulfilled (never contains secret material).
    pub fulfilled_handle: Option<String>,
    /// Creation timestamp (RFC 3339 UTC).
    pub created_at: String,
    /// Expiry timestamp (RFC 3339 UTC).
    pub expires_at: String,
    /// Resolution timestamp when fulfilled/declined/expired (RFC 3339 UTC).
    pub resolved_at: Option<String>,
}

/// Input payload for creating a new pending credential request.
#[derive(Debug, Clone)]
pub struct NewCredentialRequest {
    /// Authenticated agent name making the request.
    pub agent_name: String,
    /// Target provider ID.
    pub provider: String,
    /// Human-readable reason shown in CLI/UI.
    pub purpose: String,
    /// Optional handle suggestion.
    pub requested_handle: Option<String>,
    /// Requested Domain-Lock patterns.
    pub requested_domains: Vec<String>,
    /// Optional OAuth scopes.
    pub requested_scopes: Vec<String>,
    /// Request time-to-live in seconds (<= 0 uses default 900s / 15m).
    pub ttl_secs: i64,
}

/// Validate a credential handle name (alphanumeric, `_`, `-`, `.`, no spaces/slashes/empty).
pub fn validate_handle_name(handle: &str) -> Result<()> {
    if handle.is_empty() || handle.len() > 128 {
        return Err(CoreError::Validation(
            "handle must be 1..=128 characters".to_string(),
        ));
    }
    if !handle
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(CoreError::Validation(format!(
            "handle '{handle}' may only contain ASCII alphanumeric characters, '_', '-', or '.'"
        )));
    }
    Ok(())
}

/// Format current UTC timestamp in RFC 3339 format.
pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_server_round_trips_and_exposes_nothing_to_placeholders() {
        let payload = CredentialPayload::from_kind_and_json(
            CredentialKind::SshServer,
            serde_json::json!({
                "host": "203.0.113.7",
                "username": "ubuntu",
                "private_key": "-----BEGIN X-----\nAAAABBBBCCCCDDDD\nEEEEFFFFGGGGHHHH\n-----END X-----",
            }),
        )
        .expect("payload");
        let CredentialPayload::SshServer { port, sudo, .. } = &payload else {
            panic!("wrong kind");
        };
        assert_eq!((*port, *sudo), (22, SudoMode::Passwordless));
        for field in [None, Some("private_key"), Some("host"), Some("password")] {
            assert!(payload.resolve_field(field).is_none());
        }
        let dlp: Vec<String> = payload
            .extract_dlp_secrets()
            .iter()
            .map(|s| s.expose_secret().to_string())
            .collect();
        assert!(dlp.contains(&"EEEEFFFFGGGGHHHH".to_string()));
        assert!(!dlp.iter().any(|s| s == "-----BEGIN X-----"));
    }

    #[test]
    fn policies_saved_before_allowed_servers_still_load() {
        let policy: InjectionPolicy = serde_json::from_str("{}").expect("old policy");
        assert!(policy.allowed_servers.is_empty());
        assert!(
            !serde_json::to_string(&policy)
                .expect("json")
                .contains("allowed_servers")
        );
    }

    #[test]
    fn basic_selectors_encode_rfc7617_and_are_covered_by_dlp() {
        let login = CredentialPayload::LoginPassword {
            username: "api".to_string(),
            password: "key-0123456789abcdef".to_string(),
            totp: None,
            login_url: None,
        };
        let basic = login.resolve_field(Some("basic")).expect("basic selector");
        assert_eq!(basic.expose_secret(), "YXBpOmtleS0wMTIzNDU2Nzg5YWJjZGVm");
        let dlp: Vec<String> = login
            .extract_dlp_secrets()
            .iter()
            .map(|s| s.expose_secret().to_string())
            .collect();
        assert!(dlp.contains(&"YXBpOmtleS0wMTIzNDU2Nzg5YWJjZGVm".to_string()));

        let key = CredentialPayload::ApiKey {
            value: "sk_test_abcdef123456".to_string(),
            header_template: None,
        };
        let user = key.resolve_field(Some("basic_user")).expect("basic_user");
        assert_eq!(
            user.expose_secret(),
            http_basic_value("sk_test_abcdef123456", "")
        );
        assert!(
            key.extract_dlp_secrets()
                .iter()
                .any(|s| s.expose_secret() == user.expose_secret())
        );
        // `basic` is not a valid selector for an API key: never guess a username.
        assert!(key.resolve_field(Some("basic")).is_none());
    }
}
