use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures::TryStreamExt;
use lettre::transport::smtp::authentication::{Credentials as SmtpCredentials, Mechanism};
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message as SmtpMessage, Tokio1Executor};
use mail_parser::MessageParser;
use regex::Regex;
use sealmux_core::{
    ApprovalTier, AuditDecision, CredentialPayload, DecryptedCredential, NewAuditEvent,
    VaultRepository, now_rfc3339,
};
use sealmux_policy::{DlpEngine, DlpScrubber, extract_placeholders};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::error::{LifecycleError, Result};
use crate::oauth::OAuthRefresher;

/// Upper bound for one complete mail server exchange.
const MAIL_TIMEOUT: Duration = Duration::from_secs(60);
/// Bytes fetched per message when listing: headers and a text preview, not attachments.
const LIST_FETCH: &str = "(UID BODY.PEEK[]<0.65536>)";

static HTML_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<[^>]+>").expect("valid html tag regex"));
static OTP_CONTEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:verification|security|login|auth|one[- ]time|otp|passcode|pin|code)\s*(?:is|:|\-)?\s*([0-9]{4,8})\b")
        .expect("valid otp context regex")
});
static STANDALONE_OTP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([0-9]{6,8})\b").expect("valid standalone otp regex"));
static VERIFY_LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"https?://[^\s<>"'\)]*(?:verify|confirm|auth|magic|token|login|otp)[^\s<>"'\)]*"#)
        .expect("valid verify link regex")
});

/// Validate an IMAP mailbox folder name to prevent command injection or wildcard traversal.
pub fn validate_imap_folder(folder: &str) -> Result<String> {
    let trimmed = folder.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(LifecycleError::PolicyDenied(
            "invalid IMAP folder: must be 1..=256 characters".to_string(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| (c as u32) < 0x20 || c as u32 == 0x7F || c == '*' || c == '%')
    {
        return Err(LifecycleError::PolicyDenied(
            "invalid IMAP folder: control characters and wildcards (*, %) are forbidden"
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate and escape an IMAP quoted search string, rejecting control characters and CR/LF.
pub fn sanitize_imap_search_query(query: &str) -> Result<String> {
    let trimmed = query.trim();
    if trimmed.len() > 256 {
        return Err(LifecycleError::PolicyDenied(
            "invalid IMAP search query: exceeds 256 characters".to_string(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| (c as u32) < 0x20 || c as u32 == 0x7F)
    {
        return Err(LifecycleError::PolicyDenied(
            "invalid IMAP search query: control characters (CR/LF/NUL) are forbidden".to_string(),
        ));
    }
    let mut escaped = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            other => escaped.push(other),
        }
    }
    Ok(escaped)
}

/// Strictly validate an IMAP message UID as a positive 32-bit unsigned integer (rejects `1:*`, CR/LF).
pub fn validate_imap_uid(uid: &str) -> Result<u32> {
    let trimmed = uid.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LifecycleError::PolicyDenied(
            "invalid IMAP UID: must be a strictly numeric positive integer".to_string(),
        ));
    }
    let parsed = trimmed.parse::<u32>().map_err(|_| {
        LifecycleError::PolicyDenied(
            "invalid IMAP UID: must be a strictly numeric positive u32".to_string(),
        )
    })?;
    if parsed == 0 {
        return Err(LifecycleError::PolicyDenied(
            "invalid IMAP UID: must be greater than 0".to_string(),
        ));
    }
    Ok(parsed)
}

/// Lightweight email summary returned by `smx_mail_list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailSummary {
    /// Mailbox UID string.
    pub uid: String,
    /// Sender address/display string.
    pub from: String,
    /// Recipient address list.
    pub to: Vec<String>,
    /// Subject line (DLP-scrubbed).
    pub subject: String,
    /// Date header string.
    pub date: String,
    /// Short body preview (DLP-scrubbed).
    pub snippet: String,
}

/// Full parsed email message returned by `smx_mail_read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailMessage {
    /// Mailbox UID string.
    pub uid: String,
    /// Sender.
    pub from: String,
    /// Recipients.
    pub to: Vec<String>,
    /// Subject (DLP-scrubbed).
    pub subject: String,
    /// Date header string.
    pub date: String,
    /// Plaintext body (or HTML stripped to text, DLP-scrubbed).
    pub text_body: String,
    /// Optional raw HTML body (DLP-scrubbed; used for magic-link extraction).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_body: Option<String>,
    /// RFC 3339 reception timestamp if available.
    pub received_at: Option<String>,
}

/// Result returned by `extract_verification_code` (`smx_mail_extract_otp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpExtractionResult {
    /// Whether a matching verification code or link was found.
    pub found: bool,
    /// Extracted 4–8 digit OTP code, if present.
    pub code: Option<String>,
    /// Extracted verification / magic URL, if present.
    pub link: Option<String>,
    /// Timestamp of the matched message.
    pub received_at: Option<String>,
}

/// Pluggable mail transport backend (real TLS IMAP/SMTP or deterministic mock for tests).
#[async_trait]
pub trait MailBackend: Send + Sync {
    /// List recent messages in `folder` optionally filtered by substring `query`.
    async fn list_messages(
        &self,
        handle: &str,
        cred: &DecryptedCredential,
        oauth_token: Option<&str>,
        folder: &str,
        query: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MailSummary>>;

    /// Read a specific message by UID from `folder`.
    async fn read_message(
        &self,
        handle: &str,
        cred: &DecryptedCredential,
        oauth_token: Option<&str>,
        folder: &str,
        uid: &str,
    ) -> Result<MailMessage>;

    /// Send an email via SMTP.
    async fn send_message(
        &self,
        handle: &str,
        cred: &DecryptedCredential,
        oauth_token: Option<&str>,
        to: &[String],
        subject: &str,
        body: &str,
    ) -> Result<()>;
}

struct Xoauth2Auth {
    user: String,
    access_token: Zeroizing<String>,
}

impl async_imap::Authenticator for Xoauth2Auth {
    type Response = String;

    fn process(&mut self, _challenge: &[u8]) -> Self::Response {
        format!(
            "user={}\x01auth=Bearer {}\x01\x01",
            self.user,
            self.access_token.as_str()
        )
    }
}

/// Production pure-Rust (`rustls`) IMAP + SMTP mail backend supporting both password and XOAUTH2.
#[derive(Debug, Default)]
pub struct NativeImapSmtpBackend;

impl NativeImapSmtpBackend {
    async fn connect_imap(
        &self,
        cred: &DecryptedCredential,
        oauth_token: Option<&str>,
    ) -> Result<async_imap::Session<tokio_rustls::client::TlsStream<TcpStream>>> {
        let (email, username, password, imap_host, imap_port) = match cred.payload() {
            CredentialPayload::MailAccount {
                email,
                username,
                password,
                imap_host,
                imap_port,
                ..
            } => (
                email.clone(),
                username.clone().unwrap_or_else(|| email.clone()),
                password.clone(),
                imap_host.clone(),
                *imap_port,
            ),
            other => {
                return Err(LifecycleError::Mail(format!(
                    "credential '{}' has kind {}, expected mail_account",
                    cred.meta.handle,
                    other.kind()
                )));
            }
        };

        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| LifecycleError::Mail(format!("rustls config error: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let tcp = TcpStream::connect((imap_host.as_str(), imap_port)).await?;
        let server_name =
            rustls_pki_types::ServerName::try_from(imap_host.clone()).map_err(|e| {
                LifecycleError::Mail(format!("invalid IMAP server name '{imap_host}': {e}"))
            })?;
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| LifecycleError::Mail(format!("IMAP TLS handshake failed: {e}")))?;

        let mut client = async_imap::Client::new(tls_stream);
        client
            .read_response()
            .await
            .map_err(|e| LifecycleError::Mail(format!("IMAP greeting read failed: {e}")))?;

        if let Some(token) = oauth_token {
            let auth = Xoauth2Auth {
                user: email,
                access_token: Zeroizing::new(token.to_string()),
            };
            client
                .authenticate("XOAUTH2", auth)
                .await
                .map_err(|(e, _)| LifecycleError::Mail(format!("IMAP XOAUTH2 auth failed: {e}")))
        } else {
            let pass = password.ok_or_else(|| {
                LifecycleError::Mail("mail_account missing password and oauth_handle".to_string())
            })?;
            client
                .login(&username, &pass)
                .await
                .map_err(|(e, _)| LifecycleError::Mail(format!("IMAP login failed: {e}")))
        }
    }
}

/// List the newest messages of `folder`, newest first. `examine` and `PEEK` keep the mailbox
/// read-only: an agent looking at mail must not mark it as read.
async fn list_in_session<T>(
    session: &mut async_imap::Session<T>,
    folder: &str,
    search: &str,
    limit: usize,
) -> Result<Vec<MailSummary>>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    session
        .examine(folder)
        .await
        .map_err(|e| LifecycleError::Mail(format!("IMAP examine '{folder}' failed: {e}")))?;

    let uids_set = session
        .uid_search(search)
        .await
        .map_err(|e| LifecycleError::Mail(format!("IMAP uid_search failed: {e}")))?;

    let mut uids: Vec<u32> = uids_set.into_iter().collect();
    uids.sort_unstable();
    let take_n = limit.clamp(1, 50);
    let selected: Vec<String> = uids
        .into_iter()
        .rev()
        .take(take_n)
        .map(|u| u.to_string())
        .collect();

    if selected.is_empty() {
        return Ok(Vec::new());
    }

    let seq_set = selected.join(",");
    let fetches_stream = session
        .uid_fetch(&seq_set, LIST_FETCH)
        .await
        .map_err(|e| LifecycleError::Mail(format!("IMAP uid_fetch failed: {e}")))?;
    let mut fetches: Vec<_> = fetches_stream
        .try_collect()
        .await
        .map_err(|e| LifecycleError::Mail(format!("IMAP fetch stream failed: {e}")))?;
    // Servers answer in mailbox order; callers (OTP extraction) rely on newest first.
    fetches.sort_unstable_by_key(|f| std::cmp::Reverse(f.uid));

    let parser = MessageParser::default();
    let mut summaries = Vec::new();
    for fetch in fetches {
        let uid = fetch
            .uid
            .map(|u| u.to_string())
            .unwrap_or_else(|| fetch.message.to_string());
        if let Some(raw) = fetch.body()
            && let Some(parsed) = parser.parse(raw)
        {
            let msg = parsed_mail_to_message(&uid, &parsed);
            let snippet: String = msg.text_body.chars().take(160).collect();
            summaries.push(MailSummary {
                uid: msg.uid,
                from: msg.from,
                to: msg.to,
                subject: msg.subject,
                date: msg.date,
                snippet,
            });
        }
    }
    Ok(summaries)
}

#[async_trait]
impl MailBackend for NativeImapSmtpBackend {
    async fn list_messages(
        &self,
        _handle: &str,
        cred: &DecryptedCredential,
        oauth_token: Option<&str>,
        folder: &str,
        query: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MailSummary>> {
        let valid_folder = validate_imap_folder(folder)?;
        let search_expr = match query.map(str::trim).filter(|s| !s.is_empty()) {
            Some(q) => format!("TEXT \"{}\"", sanitize_imap_search_query(q)?),
            None => "ALL".to_string(),
        };
        let mut session = self.connect_imap(cred, oauth_token).await?;
        let summaries = list_in_session(&mut session, &valid_folder, &search_expr, limit).await?;
        let _ = session.logout().await;
        Ok(summaries)
    }

    async fn read_message(
        &self,
        _handle: &str,
        cred: &DecryptedCredential,
        oauth_token: Option<&str>,
        folder: &str,
        uid: &str,
    ) -> Result<MailMessage> {
        let valid_folder = validate_imap_folder(folder)?;
        let valid_uid = validate_imap_uid(uid)?.to_string();
        let mut session = self.connect_imap(cred, oauth_token).await?;
        session.examine(&valid_folder).await.map_err(|e| {
            LifecycleError::Mail(format!("IMAP examine '{valid_folder}' failed: {e}"))
        })?;

        let fetches_stream = session
            .uid_fetch(&valid_uid, "(UID BODY.PEEK[])")
            .await
            .map_err(|e| LifecycleError::Mail(format!("IMAP uid_fetch failed: {e}")))?;
        let fetches: Vec<_> = fetches_stream
            .try_collect()
            .await
            .map_err(|e| LifecycleError::Mail(format!("IMAP fetch stream failed: {e}")))?;

        let first = fetches
            .into_iter()
            .next()
            .ok_or_else(|| LifecycleError::NotFound(format!("message uid '{uid}' not found")))?;
        let raw = first
            .body()
            .ok_or_else(|| LifecycleError::Mail("fetched message has empty body".to_string()))?;

        let parsed = MessageParser::default()
            .parse(raw)
            .ok_or_else(|| LifecycleError::Mail("failed to parse RFC 5322 email".to_string()))?;
        let msg = parsed_mail_to_message(uid, &parsed);
        let _ = session.logout().await;
        Ok(msg)
    }

    async fn send_message(
        &self,
        _handle: &str,
        cred: &DecryptedCredential,
        oauth_token: Option<&str>,
        to: &[String],
        subject: &str,
        body: &str,
    ) -> Result<()> {
        let (email, username, password, smtp_host, smtp_port) = match cred.payload() {
            CredentialPayload::MailAccount {
                email,
                username,
                password,
                smtp_host,
                smtp_port,
                ..
            } => (
                email.clone(),
                username.clone().unwrap_or_else(|| email.clone()),
                password.clone(),
                smtp_host.clone(),
                *smtp_port,
            ),
            _ => return Err(LifecycleError::Mail("expected mail_account".to_string())),
        };

        let mut builder = SmtpMessage::builder()
            .from(
                email
                    .parse()
                    .map_err(|e| LifecycleError::Mail(format!("invalid from address: {e}")))?,
            )
            .subject(subject);

        for recip in to {
            builder = builder.to(recip
                .parse()
                .map_err(|e| LifecycleError::Mail(format!("invalid recipient '{recip}': {e}")))?);
        }
        let message = builder
            .body(body.to_string())
            .map_err(|e| LifecycleError::Mail(format!("failed to build SMTP email: {e}")))?;

        let tls_params = TlsParameters::new(smtp_host.clone())
            .map_err(|e| LifecycleError::Mail(format!("SMTP TLS parameters failed: {e}")))?;
        let tls = if smtp_port == 465 {
            Tls::Wrapper(tls_params)
        } else {
            Tls::Required(tls_params)
        };

        let mut transport_builder =
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp_host)
                .port(smtp_port)
                .tls(tls);

        if let Some(tok) = oauth_token {
            transport_builder = transport_builder
                .credentials(SmtpCredentials::new(email, tok.to_string()))
                .authentication(vec![Mechanism::Xoauth2]);
        } else {
            let pass = password.ok_or_else(|| {
                LifecycleError::Mail("mail_account missing SMTP password".to_string())
            })?;
            transport_builder = transport_builder.credentials(SmtpCredentials::new(username, pass));
        }

        let mailer = transport_builder.build();
        mailer
            .send(message)
            .await
            .map_err(|e| LifecycleError::Mail(format!("SMTP send failed: {e}")))?;
        Ok(())
    }
}

/// Stored raw email inside [`MockMailBackend`] for deterministic integration testing.
#[derive(Debug, Clone)]
pub struct StoredMockEmail {
    /// Mailbox folder (e.g. `INBOX`).
    pub folder: String,
    /// UID string.
    pub uid: String,
    /// Raw RFC 5322 email bytes (parsed with real `mail-parser`!).
    pub raw_rfc822: Vec<u8>,
    /// Optional explicit received timestamp override (RFC 3339).
    pub received_at: Option<String>,
}

/// Recorded outbound email captured by [`MockMailBackend`].
pub type SentMockEmail = (String, Vec<String>, String, String);

/// Deterministic in-memory [`MailBackend`] backed by real `mail-parser` RFC 5322/HTML parsing.
#[derive(Debug, Default, Clone)]
pub struct MockMailBackend {
    mailboxes: Arc<Mutex<HashMap<String, Vec<StoredMockEmail>>>>,
    sent: Arc<Mutex<Vec<SentMockEmail>>>,
}

impl MockMailBackend {
    /// Create an empty mock mail backend.
    pub fn new() -> Self {
        Self::default()
    }

    /// Push a raw RFC 5322 email into `handle`'s mailbox.
    pub fn push_rfc822(
        &self,
        handle: &str,
        folder: &str,
        uid: &str,
        raw_rfc822: Vec<u8>,
        received_at: Option<String>,
    ) {
        if let Ok(mut guard) = self.mailboxes.lock() {
            guard
                .entry(handle.to_string())
                .or_default()
                .push(StoredMockEmail {
                    folder: folder.to_string(),
                    uid: uid.to_string(),
                    raw_rfc822,
                    received_at,
                });
        }
    }

    /// Inspect all emails dispatched via `send_message`.
    pub fn sent_messages(&self) -> Vec<SentMockEmail> {
        self.sent.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl MailBackend for MockMailBackend {
    async fn list_messages(
        &self,
        handle: &str,
        _cred: &DecryptedCredential,
        _oauth_token: Option<&str>,
        folder: &str,
        query: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MailSummary>> {
        let parser = MessageParser::default();
        let items = self
            .mailboxes
            .lock()
            .map_err(|_| LifecycleError::Mail("mock mailbox lock poisoned".to_string()))?
            .get(handle)
            .cloned()
            .unwrap_or_default();

        let q_lower = query.map(|q| q.to_ascii_lowercase());
        let mut out = Vec::new();
        for item in items.into_iter().rev() {
            if !item.folder.eq_ignore_ascii_case(folder) {
                continue;
            }
            if let Some(parsed) = parser.parse(&item.raw_rfc822) {
                let msg = parsed_mail_to_message(&item.uid, &parsed);
                if let Some(ref q) = q_lower
                    && !msg.subject.to_ascii_lowercase().contains(q)
                    && !msg.from.to_ascii_lowercase().contains(q)
                    && !msg.text_body.to_ascii_lowercase().contains(q)
                {
                    continue;
                }
                let snippet: String = msg.text_body.chars().take(160).collect();
                out.push(MailSummary {
                    uid: msg.uid,
                    from: msg.from,
                    to: msg.to,
                    subject: msg.subject,
                    date: msg.date,
                    snippet,
                });
                if out.len() >= limit.clamp(1, 50) {
                    break;
                }
            }
        }
        Ok(out)
    }

    async fn read_message(
        &self,
        handle: &str,
        _cred: &DecryptedCredential,
        _oauth_token: Option<&str>,
        folder: &str,
        uid: &str,
    ) -> Result<MailMessage> {
        let parser = MessageParser::default();
        let items = self
            .mailboxes
            .lock()
            .map_err(|_| LifecycleError::Mail("mock mailbox lock poisoned".to_string()))?
            .get(handle)
            .cloned()
            .unwrap_or_default();

        for item in items {
            if item.folder.eq_ignore_ascii_case(folder) && item.uid == uid {
                let parsed = parser.parse(&item.raw_rfc822).ok_or_else(|| {
                    LifecycleError::Mail("failed to parse mock RFC 822".to_string())
                })?;
                let mut msg = parsed_mail_to_message(&item.uid, &parsed);
                if item.received_at.is_some() {
                    msg.received_at = item.received_at;
                }
                return Ok(msg);
            }
        }
        Err(LifecycleError::NotFound(format!(
            "message uid '{uid}' not found in '{folder}'"
        )))
    }

    async fn send_message(
        &self,
        handle: &str,
        _cred: &DecryptedCredential,
        _oauth_token: Option<&str>,
        to: &[String],
        subject: &str,
        body: &str,
    ) -> Result<()> {
        if let Ok(mut guard) = self.sent.lock() {
            guard.push((
                handle.to_string(),
                to.to_vec(),
                subject.to_string(),
                body.to_string(),
            ));
        }
        Ok(())
    }
}

/// Zero-exposure Mail Engine enforcing DLP scrubbing, policy-gated sending, XOAUTH2 token
/// injection, and OTP / verification link extraction.
pub struct MailEngine {
    vault: Arc<dyn VaultRepository>,
    dlp: DlpEngine,
    backend: Arc<dyn MailBackend>,
    oauth: Option<Arc<OAuthRefresher>>,
}

impl MailEngine {
    /// Construct a `MailEngine`.
    pub fn new(
        vault: Arc<dyn VaultRepository>,
        dlp: DlpEngine,
        backend: Arc<dyn MailBackend>,
        oauth: Option<Arc<OAuthRefresher>>,
    ) -> Self {
        Self {
            vault,
            dlp,
            backend,
            oauth,
        }
    }

    async fn load_mail_cred_and_token(
        &self,
        handle: &str,
    ) -> Result<(DecryptedCredential, Option<Zeroizing<String>>)> {
        let cred = self
            .vault
            .get_credential_by_handle(handle)?
            .ok_or_else(|| LifecycleError::NotFound(format!("mail handle '{handle}' not found")))?;

        let oauth_handle = match cred.payload() {
            CredentialPayload::MailAccount { oauth_handle, .. } => oauth_handle.clone(),
            other => {
                return Err(LifecycleError::Mail(format!(
                    "handle '{handle}' is '{}', expected mail_account",
                    other.kind()
                )));
            }
        };

        let oauth_token = if let Some(oh) = oauth_handle {
            let refresher = self.oauth.as_ref().ok_or_else(|| {
                LifecycleError::OAuth(format!(
                    "mail handle '{handle}' uses oauth_handle '{oh}' but OAuthRefresher is absent"
                ))
            })?;
            Some(refresher.ensure_fresh_access_token(&oh, false).await?)
        } else {
            None
        };

        Ok((cred, oauth_token))
    }

    /// List messages for `handle` with all returned fields scrubbed through `DlpEngine`.
    pub async fn list_messages(
        &self,
        agent_name: &str,
        handle: &str,
        folder: Option<&str>,
        query: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<MailSummary>> {
        let (cred, oauth_token) = self.load_mail_cred_and_token(handle).await?;
        let folder = validate_imap_folder(folder.unwrap_or("INBOX"))?;
        if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = sanitize_imap_search_query(q)?;
        }
        let limit = limit.unwrap_or(20);
        let raw_list = within_mail_timeout(self.backend.list_messages(
            handle,
            &cred,
            oauth_token.as_deref().map(|s| s.as_str()),
            &folder,
            query,
            limit,
        ))
        .await?;

        let mut total_scrubbed = 0usize;
        let scrubbed: Vec<MailSummary> = raw_list
            .into_iter()
            .map(|mut item| {
                let (subj, r1) = self.dlp.scrub_text(&item.subject);
                let (snip, r2) = self.dlp.scrub_text(&item.snippet);
                total_scrubbed += r1.total_redactions + r2.total_redactions;
                item.subject = subj;
                item.snippet = snip;
                item
            })
            .collect();

        let _ = self.vault.append_audit(NewAuditEvent {
            agent_name: agent_name.to_string(),
            action: "mail_list".to_string(),
            handle: Some(handle.to_string()),
            target_host: extract_imap_host(&cred),
            decision: if total_scrubbed > 0 {
                AuditDecision::Scrubbed
            } else {
                AuditDecision::Allow
            },
            reason: format!("listed {} messages", scrubbed.len()),
        });

        Ok(scrubbed)
    }

    /// Read a message by UID for `handle`, scrubbing headers and body through `DlpEngine`.
    pub async fn read_message(
        &self,
        agent_name: &str,
        handle: &str,
        uid: &str,
        folder: Option<&str>,
    ) -> Result<MailMessage> {
        let (cred, oauth_token) = self.load_mail_cred_and_token(handle).await?;
        let folder = validate_imap_folder(folder.unwrap_or("INBOX"))?;
        let valid_uid = validate_imap_uid(uid)?.to_string();
        let mut msg = within_mail_timeout(self.backend.read_message(
            handle,
            &cred,
            oauth_token.as_deref().map(|s| s.as_str()),
            &folder,
            &valid_uid,
        ))
        .await?;

        let (subj, r1) = self.dlp.scrub_text(&msg.subject);
        let (body, r2) = self.dlp.scrub_text(&msg.text_body);
        msg.subject = subj;
        msg.text_body = body;
        let mut scrubbed_count = r1.total_redactions + r2.total_redactions;
        if let Some(ref html) = msg.html_body {
            let (scrubbed_html, r3) = self.dlp.scrub_text(html);
            scrubbed_count += r3.total_redactions;
            msg.html_body = Some(scrubbed_html);
        }

        let _ = self.vault.append_audit(NewAuditEvent {
            agent_name: agent_name.to_string(),
            action: "mail_read".to_string(),
            handle: Some(handle.to_string()),
            target_host: extract_imap_host(&cred),
            decision: if scrubbed_count > 0 {
                AuditDecision::Scrubbed
            } else {
                AuditDecision::Allow
            },
            reason: format!("read uid={uid}"),
        });

        Ok(msg)
    }

    /// Policy-gated email dispatch: `approval_tier == Block` denies immediately with audit log `DENY`.
    pub async fn send_message(
        &self,
        agent_name: &str,
        handle: &str,
        to: &[String],
        subject: &str,
        body: &str,
    ) -> Result<()> {
        let (cred, oauth_token) = self.load_mail_cred_and_token(handle).await?;
        let smtp_host = extract_smtp_host(&cred);

        if cred.meta.injection_policy.approval_tier == ApprovalTier::Block {
            let _ = self.vault.append_audit(NewAuditEvent {
                agent_name: agent_name.to_string(),
                action: "mail_send".to_string(),
                handle: Some(handle.to_string()),
                target_host: smtp_host,
                decision: AuditDecision::Deny,
                reason: "mail_send blocked by approval_tier=block".to_string(),
            });
            return Err(LifecycleError::PolicyDenied(format!(
                "mail_send is blocked by policy on handle '{handle}'"
            )));
        }

        // Outbound DLP + placeholder exfiltration guard across subject, body, and recipients
        let empty_allowed = HashSet::new();
        let mut dlp_violation: Option<(Option<String>, String)> = None;
        if !extract_placeholders(subject).is_empty()
            || !extract_placeholders(body).is_empty()
            || to.iter().any(|r| !extract_placeholders(r).is_empty())
        {
            dlp_violation = Some((
                Some(handle.to_string()),
                "mail_send_outbound_dlp_blocked: placeholder tokens are forbidden in outbound email"
                    .to_string(),
            ));
        } else {
            let subj_dlp = self.dlp.scan_outbound(subject.as_bytes(), &empty_allowed);
            let body_dlp = self.dlp.scan_outbound(body.as_bytes(), &empty_allowed);
            let mut to_dlp = sealmux_policy::ScrubReport::default();
            for rcpt in to {
                to_dlp.merge(self.dlp.scan_outbound(rcpt.as_bytes(), &empty_allowed));
            }
            if subj_dlp.was_scrubbed() || body_dlp.was_scrubbed() || to_dlp.was_scrubbed() {
                let leak_handle = subj_dlp
                    .handles
                    .keys()
                    .chain(body_dlp.handles.keys())
                    .chain(to_dlp.handles.keys())
                    .next()
                    .cloned();
                dlp_violation = Some((
                    leak_handle,
                    "mail_send_outbound_dlp_blocked: raw or encoded vault secret detected in outbound email"
                        .to_string(),
                ));
            }
        }

        if let Some((leak_handle, reason)) = dlp_violation {
            let _ = self.vault.append_audit(NewAuditEvent {
                agent_name: agent_name.to_string(),
                action: "mail_send_outbound_dlp_blocked".to_string(),
                handle: leak_handle,
                target_host: smtp_host,
                decision: AuditDecision::Deny,
                reason: reason.clone(),
            });
            return Err(LifecycleError::PolicyDenied(reason));
        }

        within_mail_timeout(self.backend.send_message(
            handle,
            &cred,
            oauth_token.as_deref().map(|s| s.as_str()),
            to,
            subject,
            body,
        ))
        .await?;

        let _ = self.vault.append_audit(NewAuditEvent {
            agent_name: agent_name.to_string(),
            action: "mail_send".to_string(),
            handle: Some(handle.to_string()),
            target_host: smtp_host,
            decision: AuditDecision::Allow,
            reason: format!("sent email to {} recipient(s)", to.len()),
        });

        Ok(())
    }

    /// Poll recent messages matching sender/subject filters and extract ONLY an OTP code or
    /// verification URL without exposing mail credentials or unrelated emails.
    pub async fn extract_verification_code(
        &self,
        agent_name: &str,
        handle: &str,
        sender_contains: Option<&str>,
        subject_contains: Option<&str>,
        max_age_secs: Option<i64>,
    ) -> Result<OtpExtractionResult> {
        let (cred, oauth_token) = self.load_mail_cred_and_token(handle).await?;
        let summaries = within_mail_timeout(self.backend.list_messages(
            handle,
            &cred,
            oauth_token.as_deref().map(|s| s.as_str()),
            "INBOX",
            subject_contains,
            25,
        ))
        .await?;

        let sender_filter = sender_contains.map(|s| s.trim().to_ascii_lowercase());
        let subject_filter = subject_contains.map(|s| s.trim().to_ascii_lowercase());
        let max_age = max_age_secs.unwrap_or(600);
        let now = OffsetDateTime::now_utc();

        for summary in summaries {
            if let Some(ref sf) = sender_filter
                && !summary.from.to_ascii_lowercase().contains(sf)
            {
                continue;
            }
            if let Some(ref subf) = subject_filter
                && !summary.subject.to_ascii_lowercase().contains(subf)
            {
                continue;
            }

            let full = within_mail_timeout(self.backend.read_message(
                handle,
                &cred,
                oauth_token.as_deref().map(|s| s.as_str()),
                "INBOX",
                &summary.uid,
            ))
            .await?;

            if max_age > 0
                && let Some(ref ts) = full.received_at
                && let Ok(parsed_dt) =
                    OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339)
                && (now - parsed_dt).whole_seconds() > max_age
            {
                continue;
            }

            let link_haystack = match &full.html_body {
                Some(html) => format!("{}\n{}", full.text_body, html),
                None => full.text_body.clone(),
            };
            let (code, link) = extract_otp_and_link(&full.subject, &full.text_body, &link_haystack);
            if code.is_some() || link.is_some() {
                let _ = self.vault.append_audit(NewAuditEvent {
                    agent_name: agent_name.to_string(),
                    action: "mail_otp".to_string(),
                    handle: Some(handle.to_string()),
                    target_host: extract_imap_host(&cred),
                    decision: AuditDecision::Allow,
                    reason: format!(
                        "extracted verification token (code={}, link={})",
                        code.is_some(),
                        link.is_some()
                    ),
                });
                return Ok(OtpExtractionResult {
                    found: true,
                    code,
                    link,
                    received_at: full.received_at.or(Some(full.date)),
                });
            }
        }

        let _ = self.vault.append_audit(NewAuditEvent {
            agent_name: agent_name.to_string(),
            action: "mail_otp".to_string(),
            handle: Some(handle.to_string()),
            target_host: extract_imap_host(&cred),
            decision: AuditDecision::Allow,
            reason: "no matching OTP or verification link found".to_string(),
        });

        Ok(OtpExtractionResult {
            found: false,
            code: None,
            link: None,
            received_at: None,
        })
    }
}

async fn within_mail_timeout<T>(call: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(MAIL_TIMEOUT, call)
        .await
        .map_err(|_| {
            LifecycleError::Mail(format!(
                "mail server did not answer within {} seconds",
                MAIL_TIMEOUT.as_secs()
            ))
        })?
}

fn parsed_mail_to_message(uid: &str, parsed: &mail_parser::Message<'_>) -> MailMessage {
    let from = parsed
        .from()
        .and_then(|addrs| addrs.first())
        .map(|a| a.address().unwrap_or_default().to_string())
        .unwrap_or_default();

    let to = parsed
        .to()
        .map(|addrs| {
            addrs
                .iter()
                .filter_map(|a| a.address().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let subject = parsed.subject().unwrap_or("").to_string();
    let date_dt = parsed.date();
    let (date, received_at) = match date_dt {
        Some(dt) => {
            let rfc = dt.to_rfc3339();
            (rfc.clone(), Some(rfc))
        }
        None => (now_rfc3339(), None),
    };

    let html_body = parsed.body_html(0).map(|h| h.into_owned());
    let text_body = if let Some(txt) = parsed.body_text(0) {
        txt.into_owned()
    } else if let Some(ref html) = html_body {
        strip_html(html)
    } else {
        String::new()
    };

    MailMessage {
        uid: uid.to_string(),
        from,
        to,
        subject,
        date,
        text_body,
        html_body,
        received_at,
    }
}

/// Strip HTML tags and normalize whitespace for clean OTP extraction.
pub fn strip_html(html: &str) -> String {
    let without_tags = HTML_TAG_RE.replace_all(html, " ");
    without_tags
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Extract prioritized 4–8 digit OTP code and verification link from subject, plaintext, and HTML.
pub fn extract_otp_and_link(
    subject: &str,
    text_body: &str,
    link_haystack: &str,
) -> (Option<String>, Option<String>) {
    let combined = format!("{subject}\n{text_body}");
    let code = OTP_CONTEXT_RE
        .captures(&combined)
        .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
        .or_else(|| {
            STANDALONE_OTP_RE
                .captures(&combined)
                .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
        });

    let link_combined = format!("{subject}\n{link_haystack}");
    let link = VERIFY_LINK_RE
        .find(&link_combined)
        .map(|m| m.as_str().trim_end_matches(['.', ',', ';']).to_string());

    (code, link)
}

fn extract_imap_host(cred: &DecryptedCredential) -> Option<String> {
    match cred.payload() {
        CredentialPayload::MailAccount { imap_host, .. } => Some(imap_host.clone()),
        _ => None,
    }
}

fn extract_smtp_host(cred: &DecryptedCredential) -> Option<String> {
    match cred.payload() {
        CredentialPayload::MailAccount { smtp_host, .. } => Some(smtp_host.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scripted IMAP server: answers each command in turn and returns what the client sent.
    async fn scripted_imap(stream: tokio::io::DuplexStream, answers: Vec<String>) -> Vec<String> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (read, mut write) = tokio::io::split(stream);
        let mut lines = BufReader::new(read).lines();
        let mut seen = Vec::new();
        for answer in answers {
            let line = lines.next_line().await.unwrap().unwrap();
            let (tag, command) = line.split_once(' ').unwrap();
            seen.push(command.to_string());
            write
                .write_all(format!("{answer}{tag} OK done\r\n").as_bytes())
                .await
                .unwrap();
        }
        seen
    }

    #[tokio::test]
    async fn imap_listing_is_read_only_partial_and_newest_first() {
        let mail = |uid: u32| {
            let raw = format!("From: a@example.com\r\nSubject: mail {uid}\r\n\r\nbody {uid}\r\n");
            format!(
                "* {uid} FETCH (UID {uid} BODY[]<0> {{{}}}\r\n{raw})\r\n",
                raw.len()
            )
        };
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(scripted_imap(
            server,
            vec![
                String::new(),
                "* 3 EXISTS\r\n".to_string(),
                "* SEARCH 1 2 3\r\n".to_string(),
                format!("{}{}", mail(2), mail(3)),
            ],
        ));
        let mut session = async_imap::Client::new(client)
            .login("user", "placeholder")
            .await
            .map_err(|(e, _)| e)
            .unwrap();
        let listed = list_in_session(&mut session, "INBOX", "ALL", 2)
            .await
            .unwrap();

        let uids: Vec<_> = listed.iter().map(|m| m.uid.as_str()).collect();
        assert_eq!(uids, ["3", "2"]);
        assert_eq!(listed[0].subject, "mail 3");
        let commands = server.await.unwrap();
        assert!(commands[1].starts_with("EXAMINE"), "{commands:?}");
        assert!(commands[3].contains("BODY.PEEK[]<0.65536>"), "{commands:?}");
    }

    #[test]
    fn imap_validators_block_command_injection_wildcards_and_bad_uids() {
        assert_eq!(validate_imap_folder("INBOX").unwrap(), "INBOX");
        assert_eq!(validate_imap_folder("Sent/2026").unwrap(), "Sent/2026");
        assert!(validate_imap_folder("").is_err());
        assert!(validate_imap_folder("INBOX\r\nLOGOUT").is_err());
        assert!(validate_imap_folder("INBOX\nNOOP").is_err());
        assert!(validate_imap_folder("INBOX\0").is_err());
        assert!(validate_imap_folder("INBOX*").is_err());
        assert!(validate_imap_folder("INBOX%").is_err());
        assert!(validate_imap_folder(&"a".repeat(257)).is_err());

        assert_eq!(
            sanitize_imap_search_query(r#"hello "world" \test"#).unwrap(),
            r#"hello \"world\" \\test"#
        );
        assert!(sanitize_imap_search_query("ok\r\nA2 LOGOUT").is_err());
        assert!(sanitize_imap_search_query("ok\nfoo").is_err());
        assert!(sanitize_imap_search_query("ok\0foo").is_err());
        assert!(sanitize_imap_search_query(&"q".repeat(257)).is_err());

        assert_eq!(validate_imap_uid("42").unwrap(), 42);
        assert!(validate_imap_uid("0").is_err());
        assert!(validate_imap_uid("1:*").is_err());
        assert!(validate_imap_uid("1,2").is_err());
        assert!(validate_imap_uid("1\r\nLOGOUT").is_err());
        assert!(validate_imap_uid("").is_err());
    }
}
