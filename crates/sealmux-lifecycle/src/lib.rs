//! `sealmux-lifecycle`: OAuth 2.0/2.1 PKCE + single-flight proactive refresher,
//! RFC 6238 TOTP, zero-exposure native IMAP/SMTP + OTP extractor, and browser sidecar coordinator.

pub mod browser;
pub mod error;
pub mod mail;
pub mod oauth;
pub mod ssh;
pub mod totp;

pub use browser::{
    AuthHealer, BrowserActionOutcome, BrowserActionParams, BrowserSidecarCoordinator, SessionKeeper,
};
pub use error::{LifecycleError, Result};
pub use mail::{
    MailBackend, MailEngine, MailMessage, MailSummary, MockMailBackend, NativeImapSmtpBackend,
    OtpExtractionResult, extract_otp_and_link, sanitize_imap_search_query, strip_html,
    validate_imap_folder, validate_imap_uid,
};
pub use oauth::{
    DeviceCodeResponse, LoopbackCallbackServer, OAuthRecipe, OAuthRecipeRegistry, OAuthRefresher,
    OAuthTokenResponse, PkceSession, build_authorize_url, session_needs_proactive_refresh,
};
pub use ssh::{SshCommand, SshEngine, SshOutput};
pub use totp::{generate_totp_at, generate_totp_now, parse_totp};
