use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Query, State};
use axum::response::Html;
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngExt;
use sealmux_core::{
    AuditDecision, CredentialKind, CredentialPayload, InjectionPolicy, NewAuditEvent,
    NewCredential, SessionRecord, SessionStatus, VaultRepository, now_rfc3339,
};
use sealmux_policy::DlpEngine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::task::JoinHandle;
use url::Url;
use zeroize::Zeroizing;

use crate::error::{LifecycleError, Result};

const BUNDLED_RECIPES: &[(&str, &str)] = &[
    ("google", include_str!("../../../recipes/oauth/google.yaml")),
    ("github", include_str!("../../../recipes/oauth/github.yaml")),
    (
        "microsoft",
        include_str!("../../../recipes/oauth/microsoft.yaml"),
    ),
    ("slack", include_str!("../../../recipes/oauth/slack.yaml")),
    ("notion", include_str!("../../../recipes/oauth/notion.yaml")),
    ("linear", include_str!("../../../recipes/oauth/linear.yaml")),
];

/// Declarative OAuth 2.0 / 2.1 provider recipe (`recipes/oauth/*.yaml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthRecipe {
    /// Canonical provider name (`google`, `github`, etc.).
    pub provider: String,
    /// Human-readable display label.
    pub display_name: String,
    /// Authorization endpoint URL.
    pub authorize_url: String,
    /// Token exchange and refresh endpoint URL.
    pub token_url: String,
    /// Whether PKCE S256 is required/enabled.
    #[serde(default = "default_true")]
    pub pkce_required: bool,
    /// Default requested OAuth scopes.
    #[serde(default)]
    pub default_scopes: Vec<String>,
    /// Allowed API target domains for tokens minted under this recipe.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Extra query parameters appended to authorization URL (e.g. `access_type=offline`).
    #[serde(default)]
    pub extra_auth_params: HashMap<String, String>,
}

fn default_true() -> bool {
    true
}

/// Registry loading bundled OAuth recipes plus optional user overrides in `<vault_dir>/recipes/oauth/`.
#[derive(Debug, Clone)]
pub struct OAuthRecipeRegistry {
    recipes: HashMap<String, OAuthRecipe>,
}

impl OAuthRecipeRegistry {
    /// Load bundled recipes and overlay any `.yaml` files from `<vault_dir>/recipes/oauth/`.
    pub fn load(vault_dir: Option<&Path>) -> Result<Self> {
        let mut recipes = HashMap::new();
        for (name, yaml_str) in BUNDLED_RECIPES {
            let parsed: OAuthRecipe = serde_norway::from_str(yaml_str)?;
            recipes.insert((*name).to_string(), parsed);
        }

        if let Some(dir) = vault_dir {
            let custom_dir = dir.join("recipes").join("oauth");
            if custom_dir.is_dir() {
                for entry in std::fs::read_dir(custom_dir)? {
                    let entry = entry?;
                    let path = entry.path();
                    if matches!(
                        path.extension().and_then(|s| s.to_str()),
                        Some("yaml" | "yml")
                    ) {
                        let raw = std::fs::read_to_string(&path)?;
                        let parsed: OAuthRecipe = serde_norway::from_str(&raw)?;
                        recipes.insert(parsed.provider.to_ascii_lowercase(), parsed);
                    }
                }
            }
        }

        Ok(Self { recipes })
    }

    /// Look up a recipe by provider name (case-insensitive).
    pub fn get(&self, provider: &str) -> Result<&OAuthRecipe> {
        self.recipes
            .get(&provider.trim().to_ascii_lowercase())
            .ok_or_else(|| LifecycleError::NotFound(format!("unknown OAuth provider '{provider}'")))
    }

    /// Insert or override a recipe programmatically (useful for testing against mock servers).
    pub fn register(&mut self, recipe: OAuthRecipe) {
        self.recipes
            .insert(recipe.provider.to_ascii_lowercase(), recipe);
    }

    /// List all registered provider names.
    pub fn list_providers(&self) -> Vec<String> {
        let mut names: Vec<_> = self.recipes.keys().cloned().collect();
        names.sort();
        names
    }
}

/// Generated PKCE S256 verifier, challenge, and anti-CSRF `state`.
#[derive(Debug, Clone)]
pub struct PkceSession {
    /// Random 32-byte URL-safe Base64 verifier kept confidential during auth flow.
    pub code_verifier: Zeroizing<String>,
    /// `BASE64URL(SHA-256(code_verifier))`.
    pub code_challenge: String,
    /// Random anti-CSRF state string.
    pub state: String,
}

impl PkceSession {
    /// Generate a new cryptographically random PKCE S256 session.
    pub fn generate() -> Result<Self> {
        let mut verifier_bytes = [0u8; 32];
        getrandom::fill(&mut verifier_bytes)
            .map_err(|e| LifecycleError::OAuth(format!("csprng error: {e}")))?;
        let code_verifier = Zeroizing::new(URL_SAFE_NO_PAD.encode(verifier_bytes));

        let mut hasher = Sha256::new();
        hasher.update(code_verifier.as_bytes());
        let code_challenge = URL_SAFE_NO_PAD.encode(hasher.finalize());

        let mut state_bytes = [0u8; 16];
        getrandom::fill(&mut state_bytes)
            .map_err(|e| LifecycleError::OAuth(format!("state csprng error: {e}")))?;
        let state = URL_SAFE_NO_PAD.encode(state_bytes);

        Ok(Self {
            code_verifier,
            code_challenge,
            state,
        })
    }
}

/// Build an authorization URL for interactive OAuth 2.0/2.1 + PKCE login.
pub fn build_authorize_url(
    recipe: &OAuthRecipe,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    pkce: &PkceSession,
) -> Result<String> {
    let mut url = Url::parse(&recipe.authorize_url)
        .map_err(|e| LifecycleError::OAuth(format!("invalid authorize_url: {e}")))?;

    let scope_str = if scopes.is_empty() {
        recipe.default_scopes.join(" ")
    } else {
        scopes.join(" ")
    };

    {
        let mut q = url.query_pairs_mut();
        q.append_pair("response_type", "code");
        q.append_pair("client_id", client_id);
        q.append_pair("redirect_uri", redirect_uri);
        q.append_pair("state", &pkce.state);
        if !scope_str.is_empty() {
            q.append_pair("scope", &scope_str);
        }
        if recipe.pkce_required {
            q.append_pair("code_challenge", &pkce.code_challenge);
            q.append_pair("code_challenge_method", "S256");
        }
        for (k, v) in &recipe.extra_auth_params {
            q.append_pair(k, v);
        }
    }

    Ok(url.to_string())
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthErrorResponse {
    #[serde(default)]
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

type CallbackTx = Arc<Mutex<Option<oneshot::Sender<std::result::Result<String, String>>>>>;

/// Loopback OAuth callback listener bound on `127.0.0.1:0` for one-time interactive `oauth connect`.
pub struct LoopbackCallbackServer {
    /// Redirect URI (`http://127.0.0.1:<port>/oauth/callback`).
    pub redirect_uri: String,
    rx: oneshot::Receiver<std::result::Result<String, String>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LoopbackCallbackServer {
    /// Bind an ephemeral `127.0.0.1:0` listener expecting `expected_state`.
    pub async fn bind(expected_state: String) -> Result<Self> {
        #[derive(Clone)]
        struct CallbackState {
            expected_state: String,
            tx: CallbackTx,
        }

        #[derive(Deserialize)]
        struct CallbackQuery {
            code: Option<String>,
            state: Option<String>,
            error: Option<String>,
        }

        async fn callback_handler(
            State(st): State<CallbackState>,
            Query(q): Query<CallbackQuery>,
        ) -> Html<&'static str> {
            let outcome = if let Some(err) = q.error {
                Err(format!("authorization error: {err}"))
            } else if q.state.as_deref() != Some(st.expected_state.as_str()) {
                Err("state mismatch".to_string())
            } else if let Some(code) = q.code {
                Ok(code)
            } else {
                Err("missing authorization code".to_string())
            };

            let ok = outcome.is_ok();
            if let Ok(mut guard) = st.tx.lock()
                && let Some(sender) = guard.take()
            {
                let _ = sender.send(outcome);
            }

            if ok {
                Html(
                    "<!doctype html><html><body><h2>SealMux OAuth Connected</h2><p>You may close this tab and return to your terminal.</p></body></html>",
                )
            } else {
                Html(
                    "<!doctype html><html><body><h2>SealMux OAuth Failed</h2><p>Authorization could not be verified. Check your terminal for details.</p></body></html>",
                )
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let redirect_uri = format!("http://{addr}/oauth/callback");
        let (tx, rx) = oneshot::channel();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        let state = CallbackState {
            expected_state,
            tx: Arc::new(Mutex::new(Some(tx))),
        };
        let app = Router::new()
            .route("/oauth/callback", get(callback_handler))
            .with_state(state);

        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Ok(Self {
            redirect_uri,
            rx,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    /// Wait up to `timeout` for the authorization code callback.
    pub async fn wait_for_code(mut self, timeout: Duration) -> Result<String> {
        let res = tokio::time::timeout(timeout, &mut self.rx)
            .await
            .map_err(|_| LifecycleError::OAuth("OAuth callback timed out".to_string()))?
            .map_err(|_| LifecycleError::OAuth("OAuth callback channel closed".to_string()))?;
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        res.map_err(LifecycleError::OAuth)
    }
}

/// Single-flight proactive OAuth 2.0/2.1 token refresher and connector.
pub struct OAuthRefresher {
    vault: Arc<dyn VaultRepository>,
    dlp: DlpEngine,
    registry: Arc<Mutex<OAuthRecipeRegistry>>,
    http: reqwest::Client,
    handle_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    refresh_margin_secs: i64,
}

impl std::fmt::Debug for OAuthRefresher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthRefresher").finish_non_exhaustive()
    }
}

impl OAuthRefresher {
    /// Construct an `OAuthRefresher` with a pure-Rust `rustls` HTTP client.
    pub fn new(
        vault: Arc<dyn VaultRepository>,
        dlp: DlpEngine,
        registry: OAuthRecipeRegistry,
        extra_roots: Vec<reqwest::Certificate>,
    ) -> Result<Self> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .use_preconfigured_tls(build_rustls_client_config(&extra_roots)?);
        if !extra_roots.is_empty() {
            builder = builder.tls_certs_merge(extra_roots);
        }
        let http = builder.build()?;

        Ok(Self {
            vault,
            dlp,
            registry: Arc::new(Mutex::new(registry)),
            http,
            handle_locks: Mutex::new(HashMap::new()),
            refresh_margin_secs: 300,
        })
    }

    /// Construct an `OAuthRefresher` with default `reqwest` TLS configuration (simplest path when
    /// `extra_roots` are passed via `tls_certs_merge`).
    pub fn with_client(
        vault: Arc<dyn VaultRepository>,
        dlp: DlpEngine,
        registry: OAuthRecipeRegistry,
        http: reqwest::Client,
    ) -> Self {
        Self {
            vault,
            dlp,
            registry: Arc::new(Mutex::new(registry)),
            http,
            handle_locks: Mutex::new(HashMap::new()),
            refresh_margin_secs: 300,
        }
    }

    /// Register or override a provider recipe at runtime.
    pub fn register_recipe(&self, recipe: OAuthRecipe) -> Result<()> {
        let mut guard = self
            .registry
            .lock()
            .map_err(|_| LifecycleError::OAuth("registry lock poisoned".to_string()))?;
        guard.register(recipe);
        Ok(())
    }

    fn lock_for_handle(&self, handle: &str) -> Result<Arc<AsyncMutex<()>>> {
        let mut guard = self
            .handle_locks
            .lock()
            .map_err(|_| LifecycleError::OAuth("handle lock map poisoned".to_string()))?;
        Ok(Arc::clone(
            guard
                .entry(handle.to_string())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        ))
    }

    fn lookup_recipe(&self, provider: &str) -> Result<OAuthRecipe> {
        let guard = self
            .registry
            .lock()
            .map_err(|_| LifecycleError::OAuth("registry lock poisoned".to_string()))?;
        guard.get(provider).cloned()
    }

    /// Exchange an authorization `code` + PKCE `code_verifier` at `recipe.token_url`, encrypt the
    /// resulting tokens in the vault, and register the active `sessions` row.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_authorization_code(
        &self,
        handle: &str,
        provider: &str,
        client_id: &str,
        client_secret: Option<&str>,
        code: &str,
        redirect_uri: &str,
        pkce: Option<&PkceSession>,
        allowed_domains_override: Option<Vec<String>>,
        scopes: Vec<String>,
    ) -> Result<SessionRecord> {
        let recipe = self.lookup_recipe(provider)?;

        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
        ];
        if let Some(secret) = client_secret {
            form.push(("client_secret", secret));
        }
        if let Some(p) = pkce
            && recipe.pkce_required
        {
            form.push(("code_verifier", p.code_verifier.as_str()));
        }

        let resp = self
            .http
            .post(&recipe.token_url)
            .header("Accept", "application/json")
            .form(&form)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(LifecycleError::OAuth(format!(
                "token exchange failed ({status}): {text}"
            )));
        }

        let tok: OAuthTokenResponse = resp.json().await?;
        let expires_in = tok.expires_in.unwrap_or(3600).max(1);
        let now_dt = OffsetDateTime::now_utc();
        let expires_dt = now_dt + time::Duration::seconds(expires_in);
        let now_str = format_rfc3339(now_dt);
        let expires_str = format_rfc3339(expires_dt);

        let final_scopes = if let Some(s) = tok.scope {
            s.split_whitespace().map(str::to_string).collect()
        } else if !scopes.is_empty() {
            scopes
        } else {
            recipe.default_scopes.clone()
        };

        let allowed_domains = allowed_domains_override.unwrap_or(recipe.allowed_domains.clone());

        let meta = self.vault.upsert_credential(NewCredential {
            handle: handle.to_string(),
            allowed_domains,
            injection_policy: InjectionPolicy::default(),
            tags: vec![format!("oauth:{provider}")],
            payload: CredentialPayload::Oauth2 {
                provider: recipe.provider.clone(),
                client_id: client_id.to_string(),
                client_secret: client_secret.map(str::to_string),
                access_token: Some(tok.access_token),
                refresh_token: tok.refresh_token,
                expires_in: Some(expires_in),
                scopes: final_scopes,
                token_url_override: Some(recipe.token_url),
            },
        })?;

        let session = self.vault.upsert_session(SessionRecord {
            credential_id: meta.id,
            status: SessionStatus::Active,
            expires_at: Some(expires_str),
            last_refreshed_at: Some(now_str.clone()),
            last_heartbeat_at: None,
            heartbeat_interval_secs: 0,
            encrypted_blob_path: None,
            recipe_name: Some(recipe.provider),
            last_error: None,
            updated_at: now_str,
        })?;

        self.dlp.rebuild_from_vault(self.vault.as_ref())?;
        let _ = self.vault.append_audit(NewAuditEvent {
            agent_name: "lifecycle".to_string(),
            action: "oauth_connect".to_string(),
            handle: Some(handle.to_string()),
            target_host: extract_host(&meta.allowed_domains),
            decision: AuditDecision::Allow,
            reason: "oauth_authorization_code_exchanged".to_string(),
        });

        Ok(session)
    }

    /// Return a valid OAuth access token for `handle`, performing a single-flight locked refresh
    /// when `force == true` or the session is expired / within the proactive refresh window.
    pub async fn ensure_fresh_access_token(
        &self,
        handle: &str,
        force: bool,
    ) -> Result<Zeroizing<String>> {
        let handle_lock = self.lock_for_handle(handle)?;
        let _guard = handle_lock.lock().await;

        let cred = self
            .vault
            .get_credential_by_handle(handle)?
            .ok_or_else(|| LifecycleError::NotFound(format!("handle '{handle}' not found")))?;

        let session = self.vault.get_session(&cred.meta.id)?;
        let (
            provider,
            client_id,
            client_secret,
            access_token,
            refresh_token,
            expires_in,
            scopes,
            token_url_override,
        ) = match cred.payload() {
            CredentialPayload::Oauth2 {
                provider,
                client_id,
                client_secret,
                access_token,
                refresh_token,
                expires_in,
                scopes,
                token_url_override,
            } => (
                provider.clone(),
                client_id.clone(),
                client_secret.clone(),
                access_token.clone(),
                refresh_token.clone(),
                *expires_in,
                scopes.clone(),
                token_url_override.clone(),
            ),
            other => {
                return Err(LifecycleError::OAuth(format!(
                    "handle '{handle}' is '{}', not oauth2",
                    other.kind()
                )));
            }
        };

        let needs_refresh = force
            || access_token.as_deref().unwrap_or("").is_empty()
            || session_needs_proactive_refresh(
                session.as_ref(),
                expires_in,
                self.refresh_margin_secs,
            );

        if !needs_refresh && let Some(token) = access_token {
            return Ok(Zeroizing::new(token));
        }

        let Some(ref_token) = refresh_token.as_deref().filter(|s| !s.is_empty()) else {
            return Err(LifecycleError::NeedsHuman {
                handle: handle.to_string(),
                reason: "missing refresh_token; re-run `sealmux oauth connect`".to_string(),
            });
        };

        let token_url = match token_url_override {
            Some(u) if !u.is_empty() => u,
            _ => self.lookup_recipe(&provider)?.token_url,
        };

        let token_resp = self
            .post_refresh_with_backoff(
                handle,
                &cred.meta.id,
                session.as_ref(),
                &token_url,
                &client_id,
                client_secret.as_deref(),
                ref_token,
            )
            .await?;

        let new_access = token_resp.access_token;
        let new_refresh = token_resp.refresh_token.or(refresh_token);
        let new_expires_in = token_resp.expires_in.or(expires_in).unwrap_or(3600).max(1);
        let now_dt = OffsetDateTime::now_utc();
        let expires_dt = now_dt + time::Duration::seconds(new_expires_in);
        let now_str = format_rfc3339(now_dt);
        let expires_str = format_rfc3339(expires_dt);

        let updated_meta = self.vault.upsert_credential(NewCredential {
            handle: handle.to_string(),
            allowed_domains: cred.meta.allowed_domains.clone(),
            injection_policy: cred.meta.injection_policy.clone(),
            tags: cred.meta.tags.clone(),
            payload: CredentialPayload::Oauth2 {
                provider: provider.clone(),
                client_id,
                client_secret,
                access_token: Some(new_access.clone()),
                refresh_token: new_refresh,
                expires_in: Some(new_expires_in),
                scopes,
                token_url_override: Some(token_url),
            },
        })?;

        self.vault.upsert_session(SessionRecord {
            credential_id: updated_meta.id,
            status: SessionStatus::Active,
            expires_at: Some(expires_str),
            last_refreshed_at: Some(now_str.clone()),
            last_heartbeat_at: session.as_ref().and_then(|s| s.last_heartbeat_at.clone()),
            heartbeat_interval_secs: session
                .as_ref()
                .map(|s| s.heartbeat_interval_secs)
                .unwrap_or(0),
            encrypted_blob_path: session.as_ref().and_then(|s| s.encrypted_blob_path.clone()),
            recipe_name: Some(provider),
            last_error: None,
            updated_at: now_str,
        })?;

        self.dlp.rebuild_from_vault(self.vault.as_ref())?;
        let _ = self.vault.append_audit(NewAuditEvent {
            agent_name: "lifecycle".to_string(),
            action: "oauth_refresh".to_string(),
            handle: Some(handle.to_string()),
            target_host: extract_host(&updated_meta.allowed_domains),
            decision: AuditDecision::Allow,
            reason: "single_flight_oauth_refresh_succeeded".to_string(),
        });

        Ok(Zeroizing::new(new_access))
    }

    /// Scan all OAuth2 sessions and refresh any that crossed 75% TTL (or within `margin_secs`).
    pub async fn run_proactive_refresh_tick(&self) -> Result<usize> {
        let sessions = self.vault.list_sessions()?;
        let mut refreshed = 0usize;
        for (handle, kind, session) in sessions {
            if kind != CredentialKind::Oauth2 {
                continue;
            }
            if session.status == SessionStatus::NeedsHuman {
                continue;
            }
            if session_needs_proactive_refresh(Some(&session), None, self.refresh_margin_secs) {
                match self.ensure_fresh_access_token(&handle, false).await {
                    Ok(_) => refreshed += 1,
                    Err(err) => {
                        tracing::warn!(handle = %handle, error = %err, "proactive OAuth refresh failed");
                    }
                }
            }
        }
        Ok(refreshed)
    }

    /// Spawn the background proactive OAuth refresh loop ticking every `interval`.
    pub fn spawn_background_refresher(
        self: &Arc<Self>,
        interval: Duration,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> JoinHandle<()> {
        let refresher = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {
                        let _ = refresher.run_proactive_refresh_tick().await;
                    }
                }
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn post_refresh_with_backoff(
        &self,
        handle: &str,
        credential_id: &str,
        existing_session: Option<&SessionRecord>,
        token_url: &str,
        client_id: &str,
        client_secret: Option<&str>,
        refresh_token: &str,
    ) -> Result<OAuthTokenResponse> {
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ];
        if let Some(sec) = client_secret {
            form.push(("client_secret", sec));
        }

        let max_attempts = 3usize;
        let mut last_err = String::new();

        for attempt in 0..max_attempts {
            match self
                .http
                .post(token_url)
                .header("Accept", "application/json")
                .form(&form)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    return Ok(resp.json::<OAuthTokenResponse>().await?);
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    let is_invalid_grant = body.to_ascii_lowercase().contains("invalid_grant");

                    if (status == reqwest::StatusCode::BAD_REQUEST
                        || status == reqwest::StatusCode::UNAUTHORIZED)
                        && is_invalid_grant
                    {
                        let msg = serde_json::from_str::<OAuthErrorResponse>(&body)
                            .ok()
                            .and_then(|e| e.error_description.or(Some(e.error)))
                            .unwrap_or_else(|| "invalid_grant".to_string());
                        self.mark_needs_human(credential_id, existing_session, &msg)?;
                        let _ = self.vault.append_audit(NewAuditEvent {
                            agent_name: "lifecycle".to_string(),
                            action: "oauth_refresh".to_string(),
                            handle: Some(handle.to_string()),
                            target_host: Url::parse(token_url)
                                .ok()
                                .and_then(|u| u.host_str().map(str::to_string)),
                            decision: AuditDecision::Error,
                            reason: format!("invalid_grant: {msg}"),
                        });
                        return Err(LifecycleError::NeedsHuman {
                            handle: handle.to_string(),
                            reason: msg,
                        });
                    }

                    last_err = format!("HTTP {status}: {body}");
                    if !status.is_server_error() && status != reqwest::StatusCode::TOO_MANY_REQUESTS
                    {
                        return Err(LifecycleError::OAuth(last_err));
                    }
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }

            if attempt + 1 < max_attempts {
                let jitter_ms = rand::rng().random_range(10..60);
                let backoff_ms = (50u64 << attempt) + jitter_ms;
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            }
        }

        Err(LifecycleError::OAuth(format!(
            "refresh failed after {max_attempts} attempts for '{handle}': {last_err}"
        )))
    }

    fn mark_needs_human(
        &self,
        credential_id: &str,
        existing_session: Option<&SessionRecord>,
        reason: &str,
    ) -> Result<()> {
        let now_str = now_rfc3339();
        let mut sess = existing_session.cloned().unwrap_or_else(|| SessionRecord {
            credential_id: credential_id.to_string(),
            status: SessionStatus::NeedsHuman,
            expires_at: None,
            last_refreshed_at: None,
            last_heartbeat_at: None,
            heartbeat_interval_secs: 0,
            encrypted_blob_path: None,
            recipe_name: None,
            last_error: None,
            updated_at: now_str.clone(),
        });
        sess.status = SessionStatus::NeedsHuman;
        sess.last_error = Some(reason.to_string());
        sess.updated_at = now_str;
        self.vault.upsert_session(sess)?;
        Ok(())
    }
}

/// Evaluate whether an OAuth session has reached >= 75% of its TTL (or within `margin_secs` of expiry).
pub fn session_needs_proactive_refresh(
    session: Option<&SessionRecord>,
    fallback_expires_in: Option<i64>,
    margin_secs: i64,
) -> bool {
    let Some(sess) = session else {
        return true;
    };
    if matches!(
        sess.status,
        SessionStatus::Expired | SessionStatus::NeedsHuman
    ) {
        return true;
    }
    let Some(expires_str) = sess.expires_at.as_deref() else {
        return false;
    };
    let Ok(expires_at) =
        OffsetDateTime::parse(expires_str, &time::format_description::well_known::Rfc3339)
    else {
        return true;
    };

    let now = OffsetDateTime::now_utc();
    if now >= expires_at {
        return true;
    }

    // Check 75% TTL rule when `last_refreshed_at` is known
    if let Some(refreshed_str) = sess.last_refreshed_at.as_deref()
        && let Ok(issued_at) = OffsetDateTime::parse(
            refreshed_str,
            &time::format_description::well_known::Rfc3339,
        )
    {
        let total_ttl = (expires_at - issued_at).whole_seconds();
        if total_ttl > 0 {
            let threshold_secs = (total_ttl * 3) / 4;
            let elapsed = (now - issued_at).whole_seconds();
            if elapsed >= threshold_secs {
                return true;
            }
            // If TTL itself is smaller than margin (e.g. short-lived test tokens), rely on the
            // 75% threshold so a freshly minted 20s test token doesn't refresh on every call!
            if total_ttl <= margin_secs {
                return false;
            }
        }
    } else if let Some(ttl) = fallback_expires_in
        && ttl > 0
        && ttl <= margin_secs
    {
        return (expires_at - now).whole_seconds() <= ttl / 4;
    }

    (expires_at - now).whole_seconds() <= margin_secs
}

fn format_rfc3339(dt: OffsetDateTime) -> String {
    dt.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| now_rfc3339())
}

fn extract_host(domains: &[String]) -> Option<String> {
    domains.first().cloned()
}

fn build_rustls_client_config(
    extra_roots: &[reqwest::Certificate],
) -> Result<rustls::ClientConfig> {
    let mut store = rustls::RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let _ = extra_roots;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| LifecycleError::OAuth(format!("rustls protocol config error: {e}")))
        .map(|b| b.with_root_certificates(store).with_no_client_auth())
}
