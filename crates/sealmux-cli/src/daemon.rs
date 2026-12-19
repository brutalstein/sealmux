use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use bytes::Bytes;
use rust_embed::RustEmbed;
use sealmux_connectors::{ConnectOptions, ConnectorRegistry, DiscoveryContext};
use sealmux_core::{
    ApprovalTier, AuditDecision, AuditQuery, CredentialKind, CredentialMetadata, CredentialPayload,
    CredentialRequestRecord, CredentialRequestStatus, InjectionPolicy, NewAuditEvent,
    NewCredential, SessionRecord, SessionStatus, SudoMode, VaultRepository, now_rfc3339,
};
use sealmux_importers::{apply_import, importer_for_format};
use sealmux_lifecycle::{
    AuthHealer, BrowserSidecarCoordinator, LifecycleError, MailEngine, NativeImapSmtpBackend,
    OAuthRecipeRegistry, OAuthRefresher, SessionKeeper,
};
use sealmux_mcp::{
    ACCESS_REQUEST_PROVIDER, McpAppContext, RECORD_REQUEST_PROVIDER, SSH_REQUEST_PROVIDER,
    build_mcp_http_router, validate_loopback_host_and_origin,
};
use sealmux_policy::{
    AgentRateLimiter, DlpEngine, DomainPolicy, KillSwitch, normalize_host, propose_handle,
    ssrf_block_reason, validate_domain_pattern,
};
use secrecy::SecretString;
use secrecy::zeroize::Zeroizing;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::paste::{self, Pasted};
use crate::paths::{
    consume_disk_bootstrap_token, resolve_app_data_dir, resolve_home_dir, should_use_headless,
};
use crate::servers::{self, Identity};

#[derive(RustEmbed)]
#[folder = "../../web-ui/dist"]
struct WebUiAssets;

const CSRF_HEADER: &str = "x-sealmux-csrf";
const SESSION_COOKIE_NAME: &str = "smx_session";
const CSP_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";

#[derive(Debug, Clone)]
struct UiSession {
    csrf_token: String,
    expires_at: OffsetDateTime,
}

/// Thread-safe store managing one-time Web UI bootstrap tokens and active cookie sessions.
#[derive(Debug, Default)]
pub struct UiAuthStore {
    in_memory_bootstrap: Mutex<HashSet<String>>,
    disk_bootstrap_lock: Mutex<()>,
    sessions: Mutex<HashMap<String, UiSession>>,
}

impl UiAuthStore {
    /// Mint an in-memory one-time bootstrap token (primarily for direct daemon tests).
    pub fn mint_memory_bootstrap(&self) -> anyhow::Result<String> {
        let mut raw = [0u8; 24];
        getrandom::fill(&mut raw)?;
        let tok = hex::encode(raw);
        let mut guard = self
            .in_memory_bootstrap
            .lock()
            .map_err(|_| anyhow::anyhow!("bootstrap lock poisoned"))?;
        guard.insert(tok.clone());
        Ok(tok)
    }

    /// Consume a one-time bootstrap token (in-memory or disk-backed) with strict serialization
    /// so concurrent requests using the same disk token can succeed at most once.
    pub fn consume_bootstrap(&self, vault_dir: &std::path::Path, candidate: &str) -> bool {
        let cand = candidate.trim();
        if cand.is_empty() {
            return false;
        }
        let Ok(_disk_guard) = self.disk_bootstrap_lock.lock() else {
            return false;
        };
        if let Ok(mut guard) = self.in_memory_bootstrap.lock()
            && guard.remove(cand)
        {
            return true;
        }
        consume_disk_bootstrap_token(vault_dir, cand)
    }

    fn create_session(&self) -> Result<(String, String), ApiError> {
        let mut s_raw = [0u8; 24];
        let mut c_raw = [0u8; 24];
        getrandom::fill(&mut s_raw).map_err(|e| ApiError::internal(e.to_string()))?;
        getrandom::fill(&mut c_raw).map_err(|e| ApiError::internal(e.to_string()))?;
        let sid = hex::encode(s_raw);
        let csrf = hex::encode(c_raw);
        let expires_at = OffsetDateTime::now_utc() + time::Duration::hours(24);
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| ApiError::internal("session store poisoned"))?;
        guard.retain(|_, v| v.expires_at > OffsetDateTime::now_utc());
        guard.insert(
            sid.clone(),
            UiSession {
                csrf_token: csrf.clone(),
                expires_at,
            },
        );
        Ok((sid, csrf))
    }

    fn lookup_session(&self, sid: &str) -> Option<UiSession> {
        let guard = self.sessions.lock().ok()?;
        guard
            .get(sid)
            .filter(|s| s.expires_at > OffsetDateTime::now_utc())
            .cloned()
    }
}

/// Complete daemon runtime state shared across Web UI `/api/v1/*` and `/mcp`.
pub struct DaemonAppState {
    pub mcp: Arc<McpAppContext>,
    pub vault_dir: PathBuf,
    pub unsealer_name: String,
    pub listen_port: u16,
    pub proxy_port: u16,
    pub ca_path: PathBuf,
    pub discovery_ctx: DiscoveryContext,
    pub ui_auth: Arc<UiAuthStore>,
    audit_chain_check: Mutex<Option<(Instant, bool)>>,
}

/// How long `GET /status` reuses one audit-chain verification.
const AUDIT_CHAIN_CHECK_TTL: Duration = Duration::from_secs(60);

impl DaemonAppState {
    /// Audit-chain validity for the polled status view. A check re-hashes the whole log while it
    /// holds the vault connection, so each poll must not repeat it; `/audit/verify` always does.
    fn audit_chain_valid(&self) -> sealmux_core::Result<bool> {
        let mut last = self
            .audit_chain_check
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, valid)) = *last
            && at.elapsed() < AUDIT_CHAIN_CHECK_TTL
        {
            return Ok(valid);
        }
        let valid = self.mcp.vault.verify_audit_chain()?.valid;
        *last = Some((Instant::now(), valid));
        Ok(valid)
    }

    /// Synchronize KillSwitch and DLP scrubber from SQLite when `data_version` changes.
    pub fn sync_external_vault_changes(&self) -> anyhow::Result<bool> {
        Ok(sealmux_policy::sync_external_vault_changes(
            self.mcp.vault.as_ref(),
            &self.mcp.kill_switch,
            &self.mcp.dlp,
        )?)
    }

    /// Construct daemon services from an opened vault.
    pub fn build(
        vault: Arc<dyn VaultRepository>,
        vault_dir: PathBuf,
        unsealer_name: String,
        listen_port: u16,
        proxy_port: u16,
        ca_path: PathBuf,
        policy: DomainPolicy,
    ) -> anyhow::Result<Arc<Self>> {
        let dlp = DlpEngine::new();
        dlp.rebuild_from_vault(vault.as_ref())?;
        let kill_switch = KillSwitch::load_from_vault(vault.as_ref())?;
        let _ = sealmux_policy::sync_external_vault_changes(vault.as_ref(), &kill_switch, &dlp)?;
        let oauth = Arc::new(OAuthRefresher::new(
            Arc::clone(&vault),
            dlp.clone(),
            OAuthRecipeRegistry::load(Some(&vault_dir))?,
            Vec::new(),
        )?);
        let mail = Arc::new(MailEngine::new(
            Arc::clone(&vault),
            dlp.clone(),
            Arc::new(NativeImapSmtpBackend),
            Some(Arc::clone(&oauth)),
        ));
        let browser = Arc::new(BrowserSidecarCoordinator::new(
            Arc::clone(&vault),
            dlp.clone(),
            policy,
            Some(Arc::clone(&mail)),
        ));
        let http =
            McpAppContext::build_direct_http_client(Vec::new(), policy.allow_loopback_for_tests)?;

        let mcp = Arc::new(McpAppContext {
            providers_dir: crate::wizard::provider_dir(&vault_dir),
            vault: Arc::clone(&vault),
            dlp,
            kill_switch,
            policy,
            oauth,
            mail,
            browser,
            http,
        });

        let binary_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("sealmux"));
        let discovery_ctx = DiscoveryContext {
            home_dir: resolve_home_dir(),
            app_data_dir: resolve_app_data_dir(),
            project_dir: None,
            mcp_url: format!("http://127.0.0.1:{listen_port}/mcp"),
            proxy_url: format!("http://127.0.0.1:{proxy_port}"),
            ca_path: ca_path.clone(),
            binary_path,
        };

        Ok(Arc::new(Self {
            mcp,
            vault_dir,
            unsealer_name,
            listen_port,
            proxy_port,
            ca_path,
            discovery_ctx,
            ui_auth: Arc::new(UiAuthStore::default()),
            audit_chain_check: Mutex::new(None),
        }))
    }
}

/// Build the unified `axum::Router` serving `/mcp`, `/api/v1/*`, and embedded Web UI assets.
pub fn build_daemon_router(
    state: Arc<DaemonAppState>,
    rate_limiter: AgentRateLimiter,
    ct: CancellationToken,
) -> Router {
    let mcp_router = build_mcp_http_router(Arc::clone(&state.mcp), rate_limiter, ct);

    let protected_api = Router::new()
        .route("/status", get(api_status))
        .route("/killswitch", post(api_killswitch))
        .route(
            "/credentials",
            get(api_list_credentials).post(api_create_credential),
        )
        .route("/credentials/{handle}", delete(api_delete_credential))
        .route("/import", post(api_import))
        .route("/agents", get(api_list_agents))
        .route("/agents/{name}/connect", post(api_agent_connect))
        .route("/agents/{name}/disconnect", post(api_agent_disconnect))
        .route("/agents/{name}/rotate", post(api_agent_rotate))
        .route("/agents/{name}/snippet", post(api_agent_snippet))
        .route("/sessions", get(api_list_sessions))
        .route("/sessions/capture", post(api_session_capture))
        .route("/sessions/{handle}/refresh", post(api_session_refresh))
        .route("/sessions/{handle}/heartbeat", post(api_session_heartbeat))
        .route("/audit", get(api_audit_list))
        .route("/audit/verify", post(api_audit_verify))
        .route("/providers", get(api_list_providers))
        .route("/providers/detect", post(api_detect_secret))
        .route("/suggest", post(api_suggest_setup))
        .route("/howto", post(api_howto))
        .route("/paste", post(api_paste))
        .route("/requests", get(api_list_requests))
        .route("/requests/{id}/approve", post(api_approve_request))
        .route("/requests/{id}/decline", post(api_decline_request))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            ui_auth_middleware,
        ));

    let api_router = Router::new()
        .route("/session/bootstrap", post(api_session_bootstrap))
        .route("/session", get(api_session_check))
        .merge(protected_api)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            dns_rebinding_middleware,
        ))
        .with_state(Arc::clone(&state));

    let ui_router = Router::new()
        .fallback(serve_embedded_ui)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            dns_rebinding_middleware,
        ))
        .with_state(state);

    Router::new()
        .merge(mcp_router)
        .nest("/api/v1", api_router)
        .merge(ui_router)
}

/// A restarted service can start before the old process has released its ports. Task Scheduler
/// does not retry a daemon that exits, so wait here. After 10 seconds the real bind reports it.
async fn wait_for_free_port(addr: SocketAddr) {
    for _ in 0..40 {
        match TcpListener::bind(addr).await {
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            _ => return,
        }
    }
}

/// Start daemon services (HTTP MCP/UI server, MITM egress proxy, OAuth refresher loop, browser
/// keep-alive loop) until `shutdown_rx` or Ctrl-C fires.
pub async fn run_daemon(
    vault_dir: PathBuf,
    host: &str,
    port: u16,
    proxy_port: u16,
    allow_non_loopback: bool,
    headless: bool,
) -> anyhow::Result<()> {
    let parsed_ip: std::net::IpAddr = host.parse().unwrap_or_else(|_| {
        tracing::warn!(host, "non-IP host provided; defaulting bind to 127.0.0.1");
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    });
    if !parsed_ip.is_loopback() {
        if !allow_non_loopback {
            anyhow::bail!(
                "Refusing to bind non-loopback address '{parsed_ip}' without --allow-non-loopback (security invariant)"
            );
        }
        tracing::warn!(
            %parsed_ip,
            "Daemon bound to non-loopback address via --allow-non-loopback; ensure firewall/TLS protects access"
        );
    }

    let (vault_concrete, unsealer, dek) =
        crate::paths::open_vault(&vault_dir, false, should_use_headless(headless, &vault_dir))?;
    let vault: Arc<dyn VaultRepository> = vault_concrete;
    let ca_material = sealmux_proxy::ensure_root_ca(&vault_dir, &dek)?;
    let ca_path = ca_material.ca_cert_path.clone();

    let state = DaemonAppState::build(
        Arc::clone(&vault),
        vault_dir.clone(),
        unsealer.name().to_string(),
        port,
        proxy_port,
        ca_path,
        DomainPolicy::strict(),
    )?;

    let ct = CancellationToken::new();

    // 1. Spawn MITM egress proxy on 127.0.0.1:<proxy_port>
    let proxy_state = Arc::new(sealmux_proxy::ProxyState {
        vault: Arc::clone(&vault),
        dlp: state.mcp.dlp.clone(),
        kill_switch: state.mcp.kill_switch.clone(),
        rate_limiter: AgentRateLimiter::new(),
        policy: state.mcp.policy,
        require_agent_auth: true,
        default_agent_token: None,
    });
    let proxy_bind = SocketAddr::new(parsed_ip, proxy_port);
    let http_bind = SocketAddr::new(parsed_ip, port);
    wait_for_free_port(proxy_bind).await;
    wait_for_free_port(http_bind).await;
    let proxy_handle = sealmux_proxy::spawn_proxy_server(
        proxy_bind,
        ca_material.into_authority()?,
        proxy_state,
        Vec::new(),
    )
    .await?;

    // 2. Background proactive OAuth2 refresher loop (every 30s)
    let oauth_task = state
        .mcp
        .oauth
        .spawn_background_refresher(Duration::from_secs(30), ct.clone());

    // 3. Background web-session heartbeat keep-alive loop (every 30s check)
    let keepalive_browser = Arc::clone(&state.mcp.browser);
    let keepalive_ct = ct.clone();
    let keepalive_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = keepalive_ct.cancelled() => break,
                _ = ticker.tick() => {
                    if let Err(err) = keepalive_browser.tick_keepalive().await {
                        tracing::debug!(error = %err, "browser keep-alive tick error");
                    }
                }
            }
        }
    });

    // 3b. Background external vault watcher (500ms) for CLI kill-switch & credential updates
    let sync_state = Arc::clone(&state);
    let sync_ct = ct.clone();
    let vault_sync_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = sync_ct.cancelled() => break,
                _ = ticker.tick() => {
                    if let Err(err) = sync_state.sync_external_vault_changes() {
                        tracing::debug!(error = %err, "vault cross-process sync tick error");
                    }
                }
            }
        }
    });

    // 4. Unified HTTP server (/mcp + /api/v1/* + Web UI)
    let listener = TcpListener::bind(http_bind).await?;
    let router = build_daemon_router(Arc::clone(&state), AgentRateLimiter::new(), ct.clone());

    tracing::info!(
        mcp_ui_url = %format!("http://{http_bind}"),
        proxy_url = %format!("http://{}", proxy_handle.addr),
        "SealMux daemon listening"
    );

    let (sig_tx, sig_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = sig_tx.send(());
    });

    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = sig_rx.await;
        })
        .await?;

    ct.cancel();
    oauth_task.abort();
    keepalive_task.abort();
    vault_sync_task.abort();
    let _ = proxy_handle.shutdown().await;
    Ok(())
}

// ---------- Middleware & Error Handling ----------

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({ "error": self.code, "message": self.message });
        let mut resp = (self.status, axum::Json(body)).into_response();
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        resp
    }
}

async fn dns_rebinding_middleware(
    State(state): State<Arc<DaemonAppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if let Err(reason) = validate_loopback_host_and_origin(req.headers(), req.uri()) {
        let code = if reason.to_ascii_lowercase().contains("origin") {
            "origin_rejected"
        } else {
            "host_rejected"
        };
        let _ = state.mcp.vault.append_audit(NewAuditEvent {
            agent_name: "web-ui".to_string(),
            action: "ui_dns_rebinding_guard".to_string(),
            handle: None,
            target_host: req
                .headers()
                .get(axum::http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            decision: AuditDecision::Deny,
            reason: reason.to_string(),
        });
        return ApiError::new(StatusCode::FORBIDDEN, code, reason).into_response();
    }
    next.run(req).await
}

async fn ui_auth_middleware(
    State(state): State<Arc<DaemonAppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let Some(sid) = extract_cookie(req.headers(), SESSION_COOKIE_NAME) else {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Missing or expired session cookie. Run `sealmux ui` to authenticate.",
        )
        .into_response();
    };
    let Some(sess) = state.ui_auth.lookup_session(&sid) else {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Session expired or unknown. Run `sealmux ui` to authenticate.",
        )
        .into_response();
    };

    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        let provided = req
            .headers()
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let matches = provided.len() == sess.csrf_token.len()
            && bool::from(provided.as_bytes().ct_eq(sess.csrf_token.as_bytes()));
        if !matches {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "csrf_invalid",
                "Missing or invalid X-SealMux-CSRF token header",
            )
            .into_response();
        }
    }

    next.run(req).await
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for hv in headers.get_all(COOKIE) {
        let Ok(raw) = hv.to_str() else { continue };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
            {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn parse_json_or_empty<T: DeserializeOwned + Default>(bytes: &[u8]) -> Result<T, ApiError> {
    let trimmed = std::str::from_utf8(bytes)
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid UTF-8 body",
            )
        })?
        .trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(T::default());
    }
    serde_json::from_str::<T>(trimmed).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("Invalid JSON payload: {e}"),
        )
    })
}

fn parse_json_required<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice::<T>(bytes).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("Invalid JSON payload: {e}"),
        )
    })
}

// ---------- Embedded Web UI SPA ----------

async fn serve_embedded_ui(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let rel_path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    let (asset, chosen_path) = match WebUiAssets::get(rel_path) {
        Some(f) => (f, rel_path),
        None => match WebUiAssets::get("index.html") {
            Some(f) => (f, "index.html"),
            None => {
                return (StatusCode::NOT_FOUND, "Embedded Web UI assets not found").into_response();
            }
        },
    };

    let mime = guess_mime(chosen_path);
    let mut resp = Response::new(Body::from(asset.data.into_owned()));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_POLICY),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

fn guess_mime(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else if lower.ends_with(".woff2") {
        "font/woff2"
    } else {
        "application/octet-stream"
    }
}

// ---------- `/api/v1/*` Handlers ----------

#[derive(Deserialize)]
struct BootstrapRequest {
    token: String,
}

async fn api_session_bootstrap(
    State(state): State<Arc<DaemonAppState>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req: BootstrapRequest = parse_json_required(&body)?;
    if !state
        .ui_auth
        .consume_bootstrap(&state.vault_dir, &req.token)
    {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "bootstrap_invalid",
            "Bootstrap token is invalid, expired, or already used",
        ));
    }

    let (sid, csrf) = state.ui_auth.create_session()?;
    let cookie = format!("{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/");
    let mut resp = axum::Json(json!({ "csrf_token": csrf })).into_response();
    resp.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|e| ApiError::internal(e.to_string()))?,
    );
    Ok(resp)
}

async fn api_session_check(
    State(state): State<Arc<DaemonAppState>>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, ApiError> {
    let sid = extract_cookie(&headers, SESSION_COOKIE_NAME).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Not authenticated. Run `sealmux ui` to open a new session.",
        )
    })?;
    let sess = state.ui_auth.lookup_session(&sid).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Session expired. Run `sealmux ui` to open a new session.",
        )
    })?;
    Ok(axum::Json(json!({ "csrf_token": sess.csrf_token })))
}

async fn api_status(
    State(state): State<Arc<DaemonAppState>>,
) -> Result<axum::Json<Value>, ApiError> {
    let _ = state.sync_external_vault_changes();
    let vault = &state.mcp.vault;
    let creds = vault
        .list_credentials()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let sessions = vault
        .list_sessions()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let agent_statuses =
        ConnectorRegistry::new().discover_all(&state.discovery_ctx, Some(vault.as_ref()));
    let chain_valid = state
        .audit_chain_valid()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let (_, audit_entries) = vault
        .query_audit(&AuditQuery {
            limit: 1,
            ..Default::default()
        })
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let detected_agents = agent_statuses.iter().filter(|a| a.detected).count();
    let connected_agents = agent_statuses.iter().filter(|a| a.connected).count();

    let mut healthy_sess = 0usize;
    let mut expiring_sess = 0usize;
    let mut needs_human_sess = 0usize;
    let now = OffsetDateTime::now_utc();
    for (_h, _k, s) in &sessions {
        if s.status == SessionStatus::NeedsHuman || s.status == SessionStatus::Expired {
            needs_human_sess += 1;
        } else if s.expires_at.as_deref().is_some_and(|exp| {
            OffsetDateTime::parse(exp, &Rfc3339).is_ok_and(|dt| (dt - now).whole_seconds() <= 300)
        }) {
            expiring_sess += 1;
        } else {
            healthy_sess += 1;
        }
    }

    let db_path_str = vault
        .db_path()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| {
            state
                .vault_dir
                .join("vault.db")
                .to_string_lossy()
                .to_string()
        });

    Ok(axum::Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "vault": {
            "unlocked": true,
            "cipher_mode": vault.storage_cipher_mode(),
            "unsealer": state.unsealer_name,
            "credentials_count": creds.len(),
            "path": db_path_str,
        },
        "kill_switch": { "active": state.mcp.kill_switch.is_active() },
        "agents": {
            "connected": connected_agents,
            "detected": detected_agents,
            "total": agent_statuses.len(),
        },
        "sessions": {
            "total": sessions.len(),
            "healthy": healthy_sess,
            "expiring": expiring_sess,
            "needs_human": needs_human_sess,
        },
        "endpoints": {
            "mcp_url": format!("http://127.0.0.1:{}/mcp", state.listen_port),
            "proxy_url": format!("http://127.0.0.1:{}", state.proxy_port),
            "ca_path": state.ca_path.to_string_lossy().to_string(),
        },
        "audit": {
            "entries": audit_entries,
            "chain_valid": chain_valid,
        }
    })))
}

#[derive(Deserialize)]
struct KillSwitchRequest {
    active: bool,
}

async fn api_killswitch(
    State(state): State<Arc<DaemonAppState>>,
    body: Bytes,
) -> Result<axum::Json<Value>, ApiError> {
    let req: KillSwitchRequest = parse_json_required(&body)?;
    if req.active {
        state
            .mcp
            .kill_switch
            .activate(state.mcp.vault.as_ref(), "web-ui")
            .map_err(|e| ApiError::internal(e.to_string()))?;
    } else {
        state
            .mcp
            .kill_switch
            .resume(state.mcp.vault.as_ref(), "web-ui")
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    let _ = state.sync_external_vault_changes();
    Ok(axum::Json(json!({ "active": req.active })))
}

#[derive(Serialize)]
struct CredentialSummaryDto {
    id: String,
    handle: String,
    kind: CredentialKind,
    allowed_domains: Vec<String>,
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_label: Option<String>,
    approval_tier: ApprovalTier,
    allow_body_injection: bool,
    version: i64,
    created_at: String,
    updated_at: String,
    session_status: Option<SessionStatus>,
    expires_at: Option<String>,
}

async fn api_list_credentials(
    State(state): State<Arc<DaemonAppState>>,
) -> Result<axum::Json<Vec<CredentialSummaryDto>>, ApiError> {
    let creds = state
        .mcp
        .vault
        .list_credentials()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let sessions: HashMap<String, SessionRecord> = state
        .mcp
        .vault
        .list_sessions()
        .map_err(|e| ApiError::internal(e.to_string()))?
        .into_iter()
        .map(|(_, _, s)| (s.credential_id.clone(), s))
        .collect();

    let out = creds
        .into_iter()
        .map(|c| {
            let sess = sessions.get(&c.id);
            CredentialSummaryDto {
                id: c.id,
                handle: c.handle,
                kind: c.kind,
                allowed_domains: c.allowed_domains,
                tags: c.tags,
                provider_id: c.provider_id,
                account_label: c.account_label,
                approval_tier: c.injection_policy.approval_tier,
                allow_body_injection: c.injection_policy.allow_body_injection,
                version: c.version,
                created_at: c.created_at,
                updated_at: c.updated_at,
                session_status: sess.map(|s| s.status),
                expires_at: sess.and_then(|s| s.expires_at.clone()),
            }
        })
        .collect();
    Ok(axum::Json(out))
}

#[derive(Deserialize)]
struct CreateCredentialRequest {
    handle: String,
    kind: CredentialKind,
    #[serde(default)]
    allowed_domains: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    approval_tier: ApprovalTier,
    #[serde(default)]
    allowed_methods: Vec<String>,
    #[serde(default)]
    allowed_paths: Vec<String>,
    #[serde(default)]
    allow_body_injection: bool,
    #[serde(default)]
    provider_id: Option<String>,
    secret: Value,
}

async fn api_create_credential(
    State(state): State<Arc<DaemonAppState>>,
    body: Bytes,
) -> Result<(StatusCode, axum::Json<CredentialSummaryDto>), ApiError> {
    let req: CreateCredentialRequest = parse_json_required(&body)?;
    sealmux_core::validate_handle_name(&req.handle)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()))?;

    if state
        .mcp
        .vault
        .get_credential_by_handle(&req.handle)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .is_some()
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "handle_exists",
            format!("Credential handle '{}' already exists", req.handle),
        ));
    }

    let mut normalized_domains = Vec::with_capacity(req.allowed_domains.len());
    for raw_dom in &req.allowed_domains {
        let pat = validate_domain_pattern(raw_dom).map_err(|e| {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string())
        })?;
        normalized_domains.push(pat);
    }

    let payload = CredentialPayload::from_kind_and_json(req.kind, req.secret)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()))?;

    let spec = req.provider_id.as_deref().and_then(|id| {
        crate::wizard::load_provider_registry(&state.vault_dir)
            .get(id)
            .cloned()
    });
    let meta = state
        .mcp
        .vault
        .upsert_credential(NewCredential {
            handle: req.handle.clone(),
            allowed_domains: normalized_domains,
            injection_policy: InjectionPolicy {
                allowed_methods: req.allowed_methods,
                allowed_paths: req.allowed_paths,
                header_template: None,
                approval_tier: req.approval_tier,
                allow_body_injection: req.allow_body_injection,
                allowed_query_params: spec
                    .as_ref()
                    .map(sealmux_policy::ProviderSpec::enrollment_query_params)
                    .unwrap_or_default(),
                allowed_headers: spec
                    .as_ref()
                    .and_then(sealmux_policy::ProviderSpec::enrollment_headers),
                allowed_servers: Vec::new(),
            },
            tags: req.tags,
            provider_id: req.provider_id,
            account_label: None,
            payload,
        })
        .map_err(|e| ApiError::internal(e.to_string()))?;

    state
        .mcp
        .dlp
        .rebuild_from_vault(state.mcp.vault.as_ref())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let _ = state.sync_external_vault_changes();

    if matches!(
        meta.kind,
        CredentialKind::Oauth2 | CredentialKind::WebSession
    ) {
        let _ = state.mcp.vault.upsert_session(SessionRecord {
            credential_id: meta.id.clone(),
            status: SessionStatus::Active,
            expires_at: None,
            last_refreshed_at: Some(now_rfc3339()),
            last_heartbeat_at: None,
            heartbeat_interval_secs: 0,
            encrypted_blob_path: None,
            recipe_name: None,
            last_error: None,
            updated_at: now_rfc3339(),
        });
    }

    let _ = state.mcp.vault.append_audit(NewAuditEvent {
        agent_name: "web-ui".to_string(),
        action: "credential_create".to_string(),
        handle: Some(meta.handle.clone()),
        target_host: None,
        decision: AuditDecision::Allow,
        reason: format!("created {} credential", meta.kind.as_str()),
    });

    Ok((
        StatusCode::CREATED,
        axum::Json(CredentialSummaryDto {
            id: meta.id,
            handle: meta.handle,
            kind: meta.kind,
            allowed_domains: meta.allowed_domains,
            tags: meta.tags,
            provider_id: meta.provider_id,
            account_label: meta.account_label,
            approval_tier: meta.injection_policy.approval_tier,
            allow_body_injection: meta.injection_policy.allow_body_injection,
            version: meta.version,
            created_at: meta.created_at,
            updated_at: meta.updated_at,
            session_status: None,
            expires_at: None,
        }),
    ))
}

async fn api_delete_credential(
    State(state): State<Arc<DaemonAppState>>,
    AxumPath(handle): AxumPath<String>,
) -> Result<axum::Json<Value>, ApiError> {
    let deleted = state
        .mcp
        .vault
        .delete_credential_by_handle(&handle)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("Credential handle '{handle}' not found"),
        ));
    }
    state
        .mcp
        .dlp
        .rebuild_from_vault(state.mcp.vault.as_ref())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let _ = state.sync_external_vault_changes();

    let _ = state.mcp.vault.append_audit(NewAuditEvent {
        agent_name: "web-ui".to_string(),
        action: "credential_delete".to_string(),
        handle: Some(handle),
        target_host: None,
        decision: AuditDecision::Allow,
        reason: "deleted credential".to_string(),
    });
    Ok(axum::Json(json!({ "deleted": true })))
}

async fn api_list_providers(
    State(state): State<Arc<DaemonAppState>>,
) -> Result<axum::Json<Value>, ApiError> {
    let reg = crate::wizard::load_provider_registry(&state.vault_dir);
    let providers: Vec<Value> = reg
        .list()
        .map(|p| {
            json!({
                "id": p.id,
                "display_name": p.display_name,
                "kind": p.kind.as_str(),
                "default_handle": p.base_handle(),
                "allowed_domains": p.allowed_domains,
                "docs_url": p.docs_url,
                "has_verify": p.verify.is_some(),
                "scope_presets": p.scope_presets,
            })
        })
        .collect();
    Ok(axum::Json(json!({ "providers": providers })))
}

#[derive(Deserialize)]
struct DetectSecretRequest {
    secret: String,
}

async fn api_detect_secret(
    State(state): State<Arc<DaemonAppState>>,
    body: Bytes,
) -> Result<axum::Json<Value>, ApiError> {
    let req: DetectSecretRequest = parse_json_required(&body)?;
    let secret = SecretString::from(req.secret);
    let reg = crate::wizard::load_provider_registry(&state.vault_dir);
    let det = reg.detect(&secret);
    let existing_handles: Vec<String> = state
        .mcp
        .vault
        .list_credentials()
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.handle)
        .collect();
    let existing_refs: Vec<&str> = existing_handles.iter().map(String::as_str).collect();

    let top_spec = det.candidates.first().and_then(|c| reg.get(&c.provider_id));
    let proposed_handle = top_spec.map(|p| propose_handle(&p.base_handle(), &existing_refs));
    let allowed_domains = top_spec
        .map(|p| p.allowed_domains.clone())
        .unwrap_or_default();

    Ok(axum::Json(json!({
        "candidates": det.candidates,
        "non_secret_warning": det.non_secret_warning,
        "proposed_handle": proposed_handle,
        "allowed_domains": allowed_domains,
    })))
}

#[derive(Deserialize)]
struct SuggestSetupApiRequest {
    need: String,
}

async fn api_suggest_setup(
    State(state): State<Arc<DaemonAppState>>,
    body: Bytes,
) -> Result<axum::Json<Value>, ApiError> {
    let req: SuggestSetupApiRequest = parse_json_required(&body)?;
    let reg = crate::wizard::load_provider_registry(&state.vault_dir);
    let existing_handles: Vec<String> = state
        .mcp
        .vault
        .list_credentials()
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.handle)
        .collect();
    let existing_refs: Vec<&str> = existing_handles.iter().map(String::as_str).collect();

    let suggestions: Vec<Value> = reg
        .suggest_by_text(&req.need)
        .into_iter()
        .take(5)
        .map(|p| {
            let rec_handle = propose_handle(&p.base_handle(), &existing_refs);
            json!({
                "provider_id": p.id,
                "display_name": p.display_name,
                "kind": p.kind.as_str(),
                "recommended_handle": rec_handle,
                "allowed_domains": p.allowed_domains,
                "docs_url": p.docs_url,
            })
        })
        .collect();
    Ok(axum::Json(json!({ "suggestions": suggestions })))
}

#[derive(Deserialize)]
struct HowtoApiRequest {
    query: String,
    #[serde(default)]
    shell: Option<String>,
}

async fn api_howto(
    State(state): State<Arc<DaemonAppState>>,
    body: Bytes,
) -> Result<axum::Json<Value>, ApiError> {
    let req: HowtoApiRequest = parse_json_required(&body)?;
    if req.query.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "query must not be empty",
        ));
    }
    let shell = match req.shell.as_deref() {
        Some(raw) if !raw.trim().is_empty() => sealmux_policy::ShellKind::parse(raw)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e))?,
        _ => sealmux_policy::ShellKind::detect_default(),
    };
    let reg = crate::wizard::load_provider_registry(&state.vault_dir);
    let existing_handles: Vec<String> = state
        .mcp
        .vault
        .list_credentials()
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.handle)
        .collect();
    let existing_refs: Vec<&str> = existing_handles.iter().map(String::as_str).collect();
    let out = sealmux_policy::resolve_howto(&reg, &req.query, shell, &existing_refs);
    Ok(axum::Json(
        serde_json::to_value(out).map_err(|e| ApiError::internal(e.to_string()))?,
    ))
}

async fn api_list_requests(
    State(state): State<Arc<DaemonAppState>>,
) -> Result<axum::Json<Value>, ApiError> {
    let requests = state
        .mcp
        .vault
        .list_credential_requests(None)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(axum::Json(json!({ "requests": requests })))
}

#[derive(Deserialize)]
struct ApproveCredentialRequestBody {
    #[serde(default)]
    handle: Option<String>,
    #[serde(default)]
    domains: Option<Vec<String>>,
    #[serde(default)]
    kind: Option<CredentialKind>,
    #[serde(default)]
    allow_body_injection: bool,
    #[serde(default)]
    secret: String,
}

async fn api_approve_request(
    State(state): State<Arc<DaemonAppState>>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Result<axum::Json<Value>, ApiError> {
    let req_body: ApproveCredentialRequestBody = parse_json_required(&body)?;
    let pending = pending_request(&state, &id)?;
    if pending.provider == ACCESS_REQUEST_PROVIDER {
        let vault = state.mcp.vault.as_ref();
        let handle = pending.requested_handle.as_deref().unwrap_or_default();
        let access = paste::Access::from_request(vault, &pending).map_err(bad_request)?;
        let meta = paste::grant(vault, handle, &access).map_err(bad_request)?;
        let resolved = paste::fulfil(vault, &pending, &meta, "web-ui").map_err(bad_request)?;
        let _ = state.sync_external_vault_changes();
        return Ok(approved_response(&resolved, &meta));
    }
    if [SSH_REQUEST_PROVIDER, RECORD_REQUEST_PROVIDER].contains(&pending.provider.as_str()) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Answer this request through /api/v1/paste",
        ));
    }

    let trimmed_secret = Zeroizing::new(req_body.secret.trim().to_string());
    if trimmed_secret.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Secret value cannot be empty",
        ));
    }

    let reg = crate::wizard::load_provider_registry(&state.vault_dir);
    let existing_handles: Vec<String> = state
        .mcp
        .vault
        .list_credentials()
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.handle)
        .collect();
    let existing_refs: Vec<&str> = existing_handles.iter().map(String::as_str).collect();

    let final_handle = match req_body
        .handle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(h) => h.to_string(),
        None => pending.requested_handle.clone().unwrap_or_else(|| {
            let base = format!("{}_personal", pending.provider);
            propose_handle(&base, &existing_refs)
        }),
    };
    sealmux_core::validate_handle_name(&final_handle)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()))?;

    let raw_domains = req_body
        .domains
        .unwrap_or_else(|| pending.requested_domains.clone());
    let mut normalized_domains = Vec::new();
    for d in raw_domains {
        if !d.trim().is_empty() {
            let norm = validate_domain_pattern(&d).map_err(|e| {
                ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string())
            })?;
            normalized_domains.push(norm);
        }
    }

    let kind = req_body.kind.unwrap_or(CredentialKind::ApiKey);
    let payload = if trimmed_secret.starts_with('{') {
        let obj: Value = serde_json::from_str(&trimmed_secret).map_err(|e| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("Invalid JSON payload: {e}"),
            )
        })?;
        CredentialPayload::from_kind_and_json(kind, obj)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()))?
    } else {
        CredentialPayload::ApiKey {
            value: trimmed_secret.as_str().to_string(),
            header_template: None,
        }
    };

    let provider_id = reg
        .get(&pending.provider)
        .map(|p| p.id.clone())
        .or_else(|| {
            if pending.provider == "custom" {
                None
            } else {
                Some(pending.provider.clone())
            }
        });

    let meta = state
        .mcp
        .vault
        .upsert_credential(NewCredential {
            handle: final_handle.clone(),
            allowed_domains: normalized_domains,
            injection_policy: InjectionPolicy {
                allow_body_injection: req_body.allow_body_injection,
                allowed_headers: reg
                    .get(&pending.provider)
                    .and_then(sealmux_policy::ProviderSpec::enrollment_headers),
                allowed_query_params: reg
                    .get(&pending.provider)
                    .map(sealmux_policy::ProviderSpec::enrollment_query_params)
                    .unwrap_or_default(),
                ..Default::default()
            },
            tags: vec![format!("agent_request:{}", pending.agent_name)],
            provider_id,
            account_label: None,
            payload,
        })
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let resolved = state
        .mcp
        .vault
        .resolve_credential_request(&id, CredentialRequestStatus::Fulfilled, Some(&final_handle))
        .map_err(|e| {
            ApiError::new(
                StatusCode::CONFLICT,
                "request_resolve_failed",
                e.to_string(),
            )
        })?;

    state
        .mcp
        .dlp
        .rebuild_from_vault(state.mcp.vault.as_ref())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let _ = state.sync_external_vault_changes();

    let _ = state.mcp.vault.append_audit(NewAuditEvent {
        agent_name: "web-ui".to_string(),
        action: "credential_request_approve".to_string(),
        handle: Some(meta.handle.clone()),
        target_host: meta.allowed_domains.first().cloned(),
        decision: AuditDecision::Allow,
        reason: format!("approved request {id} for agent '{}'", pending.agent_name),
    });

    Ok(approved_response(&resolved, &meta))
}

fn approved_response(
    request: &CredentialRequestRecord,
    meta: &CredentialMetadata,
) -> axum::Json<Value> {
    axum::Json(json!({
        "request": request,
        "credential": {
            "id": meta.id,
            "handle": meta.handle,
            "kind": meta.kind,
            "allowed_domains": meta.allowed_domains,
            "provider_id": meta.provider_id,
            "allow_body_injection": meta.injection_policy.allow_body_injection,
        }
    }))
}

fn bad_request(err: impl std::fmt::Display) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", err.to_string())
}

fn pending_request(state: &DaemonAppState, id: &str) -> Result<CredentialRequestRecord, ApiError> {
    let pending = state
        .mcp
        .vault
        .get_credential_request(id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("Credential request '{id}' not found"),
            )
        })?;
    if pending.status != CredentialRequestStatus::Pending {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "request_not_pending",
            format!("Credential request '{id}' is already '{}'", pending.status),
        ));
    }
    Ok(pending)
}

#[derive(Deserialize)]
struct PasteRequest {
    text: String,
    /// `user@host` or an alias, when the text is a server login.
    #[serde(default)]
    server: Option<String>,
    /// Server fingerprint the owner confirmed.
    #[serde(default)]
    fingerprint: Option<String>,
    /// Agent request this answers.
    #[serde(default)]
    request_id: Option<String>,
}

/// Store pasted text: recognise it, pick a free name, and answer the agent request if there is one.
async fn api_paste(
    State(state): State<Arc<DaemonAppState>>,
    body: Bytes,
) -> Result<axum::Json<Value>, ApiError> {
    let mut req: PasteRequest = parse_json_required(&body)?;
    let text = Zeroizing::new(std::mem::take(&mut req.text));
    let vault = state.mcp.vault.as_ref();
    let pending = match &req.request_id {
        Some(id) => Some(pending_request(&state, id)?),
        None => None,
    };
    let provider = pending.as_ref().map(|p| p.provider.as_str());
    if !matches!(
        provider,
        None | Some(SSH_REQUEST_PROVIDER | RECORD_REQUEST_PROVIDER)
    ) {
        return Err(bad_request(
            "This request needs a provider key, not pasted text.",
        ));
    }
    let tags: Vec<String> = pending
        .iter()
        .map(|p| format!("agent_request:{}", p.agent_name))
        .collect();
    let registry = crate::wizard::load_provider_registry(&state.vault_dir);
    let pasted = paste::recognise(&text, &registry);
    let server = req.server.as_deref().map(str::trim).unwrap_or_default();

    let mut meta = if server.is_empty() {
        if provider == Some(SSH_REQUEST_PROVIDER) || matches!(pasted, Ok(Pasted::SshKey)) {
            return Err(bad_request(
                "This is a server login. Fill in the server too.",
            ));
        }
        let draft = if let Some(request) = &pending {
            let mut draft = paste::record_from(&text);
            if let Some(wanted) = &request.requested_handle {
                draft.base.clone_from(wanted);
            }
            draft
        } else {
            match pasted.map_err(bad_request)? {
                Pasted::Entry(draft) => *draft,
                Pasted::SshKey => return Err(bad_request("Fill in the server too.")),
            }
        };
        if text.trim().is_empty() {
            return Err(bad_request("There is nothing to store: the text is empty."));
        }
        paste::store(vault, draft, None, tags, "web-ui").map_err(bad_request)?
    } else {
        if provider == Some(RECORD_REQUEST_PROVIDER) {
            return Err(bad_request(
                "The agent asked for a record, not for a server.",
            ));
        }
        let login = servers::login_from_text(&text).map_err(bad_request)?;
        let address = servers::resolve_address(server).map_err(bad_request)?;
        let identity = servers::identify(&address.host, address.port)
            .await
            .map_err(bad_request)?;
        let fingerprint =
            sealmux_lifecycle::ssh::host_key_fingerprint(identity.key()).map_err(bad_request)?;
        let confirmed = matches!(identity, Identity::Known(_))
            || req.fingerprint.as_deref() == Some(fingerprint.as_str());
        if !confirmed {
            return Ok(axum::Json(json!({
                "status": "confirm_server",
                "fingerprint": fingerprint,
                "differs": matches!(identity, Identity::Differs(_)),
            })));
        }
        let payload =
            servers::server_payload(&address, &login, identity.key(), SudoMode::default(), None);
        sealmux_lifecycle::ssh::check_login(&payload)
            .await
            .map_err(|e| {
                let mut reason = e.to_string();
                if reason.contains("SMX-E0028") {
                    reason.push_str(
                        ". If sudo needs a password, use `sealmux ssh add` in a terminal.",
                    );
                }
                bad_request(reason)
            })?;
        servers::store_server(vault, &address, payload, None, "web-ui", tags)
            .map_err(bad_request)?
    };

    if let Some(request) = &pending {
        if provider == Some(RECORD_REQUEST_PROVIDER) {
            let access = paste::Access::from_request(vault, request).map_err(bad_request)?;
            if !access.is_empty() {
                meta = paste::grant(vault, &meta.handle, &access).map_err(bad_request)?;
            }
        }
        paste::fulfil(vault, request, &meta, "web-ui").map_err(bad_request)?;
    }
    state
        .mcp
        .dlp
        .rebuild_from_vault(vault)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let _ = state.sync_external_vault_changes();
    let fields = paste::field_names(vault, &meta.handle).map_err(bad_request)?;
    Ok(axum::Json(json!({
        "status": "stored",
        "handle": meta.handle,
        "kind": meta.kind,
        "fields": fields,
    })))
}

async fn api_decline_request(
    State(state): State<Arc<DaemonAppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<axum::Json<Value>, ApiError> {
    let pending = state
        .mcp
        .vault
        .get_credential_request(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("Credential request '{id}' not found"),
            )
        })?;

    if pending.status != CredentialRequestStatus::Pending {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "request_not_pending",
            format!("Credential request '{id}' is already '{}'", pending.status),
        ));
    }

    let resolved = state
        .mcp
        .vault
        .resolve_credential_request(&id, CredentialRequestStatus::Declined, None)
        .map_err(|e| {
            ApiError::new(
                StatusCode::CONFLICT,
                "request_resolve_failed",
                e.to_string(),
            )
        })?;
    let _ = state.sync_external_vault_changes();

    let _ = state.mcp.vault.append_audit(NewAuditEvent {
        agent_name: "web-ui".to_string(),
        action: "credential_request_decline".to_string(),
        handle: pending.requested_handle,
        target_host: pending.requested_domains.first().cloned(),
        decision: AuditDecision::Deny,
        reason: format!("declined request {id} from agent '{}'", pending.agent_name),
    });

    Ok(axum::Json(json!({ "request": resolved })))
}

#[derive(Deserialize)]
struct ImportApiRequest {
    format: String,
    content: String,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    domains: Vec<String>,
}

async fn api_import(
    State(state): State<Arc<DaemonAppState>>,
    body: Bytes,
) -> Result<axum::Json<Value>, ApiError> {
    let req: ImportApiRequest = parse_json_required(&body)?;
    let importer = importer_for_format(&req.format)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()))?;
    let plan = importer
        .parse(&req.content, &req.domains)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()))?;
    let report = apply_import(state.mcp.vault.as_ref(), plan, req.dry_run)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if !req.dry_run {
        state
            .mcp
            .dlp
            .rebuild_from_vault(state.mcp.vault.as_ref())
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let _ = state.sync_external_vault_changes();
    }
    let val = serde_json::to_value(report).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(axum::Json(val))
}

async fn api_list_agents(
    State(state): State<Arc<DaemonAppState>>,
) -> Result<axum::Json<Value>, ApiError> {
    let list =
        ConnectorRegistry::new().discover_all(&state.discovery_ctx, Some(state.mcp.vault.as_ref()));
    let val = serde_json::to_value(list).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(axum::Json(val))
}

#[derive(Default, Deserialize)]
struct ConnectAgentBody {
    #[serde(default)]
    stdio: bool,
}

#[derive(Default, Deserialize)]
struct DisconnectAgentBody {
    #[serde(default)]
    restore: bool,
}

fn resolve_agent_kind(raw: &str) -> Result<sealmux_connectors::AgentKind, ApiError> {
    sealmux_connectors::AgentKind::parse(raw)
        .map_err(|e| ApiError::new(StatusCode::NOT_FOUND, "not_found", e.to_string()))
}

async fn api_agent_connect(
    State(state): State<Arc<DaemonAppState>>,
    AxumPath(name): AxumPath<String>,
    body: Bytes,
) -> Result<axum::Json<Value>, ApiError> {
    let kind = resolve_agent_kind(&name)?;
    let parsed: ConnectAgentBody = parse_json_or_empty(&body)?;
    let registry = ConnectorRegistry::new();
    let outcome = registry
        .get(kind)
        .connect(
            &state.discovery_ctx,
            state.mcp.vault.as_ref(),
            &ConnectOptions {
                stdio: parsed.stdio,
                ..Default::default()
            },
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(axum::Json(
        serde_json::to_value(outcome).map_err(|e| ApiError::internal(e.to_string()))?,
    ))
}

async fn api_agent_disconnect(
    State(state): State<Arc<DaemonAppState>>,
    AxumPath(name): AxumPath<String>,
    body: Bytes,
) -> Result<axum::Json<Value>, ApiError> {
    let kind = resolve_agent_kind(&name)?;
    let parsed: DisconnectAgentBody = parse_json_or_empty(&body)?;
    let registry = ConnectorRegistry::new();
    let outcome = registry
        .get(kind)
        .disconnect(
            &state.discovery_ctx,
            state.mcp.vault.as_ref(),
            parsed.restore,
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(axum::Json(
        serde_json::to_value(outcome).map_err(|e| ApiError::internal(e.to_string()))?,
    ))
}

async fn api_agent_rotate(
    State(state): State<Arc<DaemonAppState>>,
    AxumPath(name): AxumPath<String>,
) -> Result<axum::Json<Value>, ApiError> {
    let kind = resolve_agent_kind(&name)?;
    let registry = ConnectorRegistry::new();
    let outcome = registry
        .get(kind)
        .connect(
            &state.discovery_ctx,
            state.mcp.vault.as_ref(),
            &ConnectOptions {
                rotate: true,
                ..Default::default()
            },
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(axum::Json(
        serde_json::to_value(outcome).map_err(|e| ApiError::internal(e.to_string()))?,
    ))
}

async fn api_agent_snippet(
    State(state): State<Arc<DaemonAppState>>,
    AxumPath(name): AxumPath<String>,
) -> Result<axum::Json<Value>, ApiError> {
    let kind = resolve_agent_kind(&name)?;
    let registry = ConnectorRegistry::new();
    let snippet = registry
        .get(kind)
        .snippet(
            &state.discovery_ctx,
            state.mcp.vault.as_ref(),
            &ConnectOptions::default(),
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(axum::Json(
        serde_json::to_value(snippet).map_err(|e| ApiError::internal(e.to_string()))?,
    ))
}

#[derive(Serialize)]
struct SessionInfoDto {
    handle: String,
    kind: CredentialKind,
    status: SessionStatus,
    expires_at: Option<String>,
    last_refreshed_at: Option<String>,
    last_heartbeat_at: Option<String>,
    heartbeat_interval_secs: i64,
    recipe_name: Option<String>,
    last_error: Option<String>,
    needs_human: bool,
}

fn to_session_dto(handle: String, kind: CredentialKind, s: SessionRecord) -> SessionInfoDto {
    let needs_human = s.status == SessionStatus::NeedsHuman || s.status == SessionStatus::Expired;
    SessionInfoDto {
        handle,
        kind,
        status: s.status,
        expires_at: s.expires_at,
        last_refreshed_at: s.last_refreshed_at,
        last_heartbeat_at: s.last_heartbeat_at,
        heartbeat_interval_secs: s.heartbeat_interval_secs,
        recipe_name: s.recipe_name,
        last_error: s.last_error,
        needs_human,
    }
}

async fn api_list_sessions(
    State(state): State<Arc<DaemonAppState>>,
) -> Result<axum::Json<Vec<SessionInfoDto>>, ApiError> {
    let rows = state
        .mcp
        .vault
        .list_sessions()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let out = rows
        .into_iter()
        .map(|(h, k, s)| to_session_dto(h, k, s))
        .collect();
    Ok(axum::Json(out))
}

async fn api_session_refresh(
    State(state): State<Arc<DaemonAppState>>,
    AxumPath(handle): AxumPath<String>,
) -> Result<axum::Json<SessionInfoDto>, ApiError> {
    let cred = state
        .mcp
        .vault
        .get_credential_by_handle(&handle)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("Session handle '{handle}' not found"),
            )
        })?;

    match cred.meta.kind {
        CredentialKind::Oauth2 => {
            state
                .mcp
                .oauth
                .ensure_fresh_access_token(&handle, true)
                .await
                .map_err(|e| {
                    ApiError::new(StatusCode::BAD_GATEWAY, "refresh_failed", e.to_string())
                })?;
        }
        CredentialKind::WebSession => {
            let recipe = state
                .mcp
                .vault
                .get_session(&cred.meta.id)
                .ok()
                .flatten()
                .and_then(|s| s.recipe_name)
                .unwrap_or_else(|| "generic-form-totp".to_string());
            state
                .mcp
                .browser
                .heal_session(&handle, &recipe)
                .await
                .map_err(|e| match e {
                    LifecycleError::SidecarUnavailable(msg) => {
                        ApiError::new(StatusCode::FAILED_DEPENDENCY, "sidecar_unavailable", msg)
                    }
                    other => {
                        ApiError::new(StatusCode::BAD_GATEWAY, "heal_failed", other.to_string())
                    }
                })?;
        }
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("Credential '{handle}' is not a refreshable session"),
            ));
        }
    }

    let sess = state
        .mcp
        .vault
        .get_session(&cred.meta.id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::internal("session disappeared after refresh"))?;
    Ok(axum::Json(to_session_dto(handle, cred.meta.kind, sess)))
}

#[derive(Deserialize)]
struct HeartbeatRequest {
    interval_secs: i64,
}

async fn api_session_heartbeat(
    State(state): State<Arc<DaemonAppState>>,
    AxumPath(handle): AxumPath<String>,
    body: Bytes,
) -> Result<axum::Json<SessionInfoDto>, ApiError> {
    let req: HeartbeatRequest = parse_json_required(&body)?;
    let cred = state
        .mcp
        .vault
        .get_credential_by_handle(&handle)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("Session handle '{handle}' not found"),
            )
        })?;

    let mut sess = state
        .mcp
        .vault
        .get_session(&cred.meta.id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .unwrap_or_else(|| SessionRecord {
            credential_id: cred.meta.id.clone(),
            status: SessionStatus::Active,
            expires_at: None,
            last_refreshed_at: None,
            last_heartbeat_at: None,
            heartbeat_interval_secs: 0,
            encrypted_blob_path: None,
            recipe_name: None,
            last_error: None,
            updated_at: now_rfc3339(),
        });

    sess.heartbeat_interval_secs = req.interval_secs.max(0);
    sess.updated_at = now_rfc3339();
    let saved = state
        .mcp
        .vault
        .upsert_session(sess)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(axum::Json(to_session_dto(handle, cred.meta.kind, saved)))
}

#[derive(Deserialize)]
struct CaptureSessionRequest {
    url: String,
    handle: String,
    #[serde(default)]
    recipe: Option<String>,
    #[serde(default)]
    allowed_domains: Option<Vec<String>>,
}

async fn api_session_capture(
    State(state): State<Arc<DaemonAppState>>,
    body: Bytes,
) -> Result<(StatusCode, axum::Json<Value>), ApiError> {
    let req: CaptureSessionRequest = parse_json_required(&body)?;
    sealmux_core::validate_handle_name(&req.handle)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()))?;

    let parsed_url = url::Url::parse(&req.url).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("Invalid capture URL: {e}"),
        )
    })?;
    if !matches!(parsed_url.scheme(), "http" | "https") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!(
                "Capture URL scheme '{}' is forbidden; only http and https are allowed",
                parsed_url.scheme()
            ),
        ));
    }
    let host = parsed_url.host_str().ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "URL missing host",
        )
    })?;
    let norm_host = normalize_host(host)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()))?;
    if let Some(reason) = ssrf_block_reason(&norm_host, state.mcp.policy.allow_loopback_for_tests) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "ssrf_blocked",
            format!("Capture target blocked by SSRF guard: {reason}"),
        ));
    }

    let (avail, detail) = state.mcp.browser.availability_status();
    if !avail {
        return Err(ApiError::new(
            StatusCode::FAILED_DEPENDENCY,
            "sidecar_unavailable",
            format!("Playwright browser sidecar is not available: {detail}"),
        ));
    }

    let existing = state
        .mcp
        .vault
        .get_credential_by_handle(&req.handle)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if existing.is_none() {
        let mut domains = req.allowed_domains.unwrap_or_else(|| vec![norm_host]);
        for d in &mut domains {
            *d = validate_domain_pattern(d).map_err(|e| {
                ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string())
            })?;
        }
        let meta = state
            .mcp
            .vault
            .upsert_credential(NewCredential {
                handle: req.handle.clone(),
                allowed_domains: domains,
                injection_policy: InjectionPolicy::default(),
                tags: vec!["web".to_string()],
                provider_id: None,
                account_label: None,
                payload: CredentialPayload::WebSession {
                    login_url: req.url.clone(),
                    username: None,
                    password: None,
                    totp: None,
                    recipe: req.recipe.clone(),
                    keepalive_url: Some(req.url.clone()),
                },
            })
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let _ = state.mcp.vault.upsert_session(SessionRecord {
            credential_id: meta.id,
            status: SessionStatus::NeedsHuman,
            expires_at: None,
            last_refreshed_at: None,
            last_heartbeat_at: None,
            heartbeat_interval_secs: 0,
            encrypted_blob_path: None,
            recipe_name: req.recipe.clone(),
            last_error: None,
            updated_at: now_rfc3339(),
        });
    }

    let browser = Arc::clone(&state.mcp.browser);
    let handle_clone = req.handle.clone();
    let url_clone = req.url;
    let recipe_clone = req.recipe;
    tokio::spawn(async move {
        if let Err(err) = browser
            .capture_session(
                &handle_clone,
                &url_clone,
                recipe_clone.as_deref(),
                false,
                180_000,
            )
            .await
        {
            tracing::warn!(handle = %handle_clone, error = %err, "background capture failed");
        }
    });

    Ok((
        StatusCode::ACCEPTED,
        axum::Json(json!({ "started": true, "handle": req.handle })),
    ))
}

#[derive(Deserialize)]
struct AuditQueryParams {
    #[serde(default = "default_audit_limit")]
    limit: usize,
    before_seq: Option<i64>,
    decision: Option<String>,
    q: Option<String>,
}

fn default_audit_limit() -> usize {
    100
}

async fn api_audit_list(
    State(state): State<Arc<DaemonAppState>>,
    Query(q): Query<AuditQueryParams>,
) -> Result<axum::Json<Value>, ApiError> {
    let decision = q
        .decision
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::parse::<AuditDecision>)
        .transpose()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()))?;

    let (entries, total) = state
        .mcp
        .vault
        .query_audit(&AuditQuery {
            limit: q.limit.clamp(1, 500),
            before_seq: q.before_seq,
            decision,
            query: q.q.filter(|s| !s.trim().is_empty()),
        })
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(axum::Json(json!({
        "entries": entries,
        "total": total
    })))
}

async fn api_audit_verify(
    State(state): State<Arc<DaemonAppState>>,
) -> Result<axum::Json<Value>, ApiError> {
    let report = state
        .mcp
        .vault
        .verify_audit_chain()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(axum::Json(
        serde_json::to_value(report).map_err(|e| ApiError::internal(e.to_string()))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::mint_disk_bootstrap_token;
    use axum::body::Body as AxumBody;
    use sealmux_core::{MasterKey, SqliteVault};
    use tower::ServiceExt;

    #[tokio::test]
    async fn concurrent_disk_bootstrap_consumption_succeeds_exactly_once() {
        let tmp = tempfile::tempdir().unwrap();
        let token = mint_disk_bootstrap_token(tmp.path()).unwrap();
        let store = Arc::new(UiAuthStore::default());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = Arc::clone(&store);
            let dir = tmp.path().to_path_buf();
            let tok = token.clone();
            handles.push(tokio::spawn(async move { s.consume_bootstrap(&dir, &tok) }));
        }

        let mut successes = 0usize;
        for h in handles {
            if h.await.unwrap() {
                successes += 1;
            }
        }
        assert_eq!(
            successes, 1,
            "one-time disk bootstrap token MUST succeed exactly once under 8 concurrent attempts"
        );
    }

    #[tokio::test]
    async fn api_session_capture_rejects_bad_schemes_and_ssrf_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let vault: Arc<dyn VaultRepository> =
            Arc::new(SqliteVault::open(tmp.path(), MasterKey::generate().unwrap()).unwrap());
        let state = DaemonAppState::build(
            vault,
            tmp.path().to_path_buf(),
            "test-unsealer".to_string(),
            47821,
            47822,
            tmp.path().join("ca.pem"),
            DomainPolicy::with_loopback_for_tests(false),
        )
        .unwrap();
        let bootstrap = state.ui_auth.mint_memory_bootstrap().unwrap();
        let router = build_daemon_router(
            Arc::clone(&state),
            AgentRateLimiter::new(),
            CancellationToken::new(),
        );

        // Bootstrap UI session
        let boot_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/session/bootstrap")
            .header("host", "127.0.0.1:47821")
            .header("content-type", "application/json")
            .body(AxumBody::from(json!({ "token": bootstrap }).to_string()))
            .unwrap();
        let boot_res = router.clone().oneshot(boot_req).await.unwrap();
        assert_eq!(boot_res.status(), StatusCode::OK);
        let cookie = boot_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let boot_body = axum::body::to_bytes(boot_res.into_body(), 1024 * 64)
            .await
            .unwrap();
        let csrf = serde_json::from_slice::<Value>(&boot_body).unwrap()["csrf_token"]
            .as_str()
            .unwrap()
            .to_string();

        for (bad_url, expected_status) in [
            ("file:///etc/passwd", StatusCode::BAD_REQUEST),
            ("javascript:alert(1)", StatusCode::BAD_REQUEST),
            (
                "http://169.254.169.254/latest/meta-data",
                StatusCode::FORBIDDEN,
            ),
            ("http://127.0.0.1:8080/admin", StatusCode::FORBIDDEN),
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/sessions/capture")
                .header("host", "127.0.0.1:47821")
                .header("content-type", "application/json")
                .header(COOKIE, &cookie)
                .header(CSRF_HEADER, &csrf)
                .body(AxumBody::from(
                    json!({ "url": bad_url, "handle": "test_cap" }).to_string(),
                ))
                .unwrap();
            let res = router.clone().oneshot(req).await.unwrap();
            assert_eq!(
                res.status(),
                expected_status,
                "api_session_capture must reject `{bad_url}` with {expected_status}"
            );
        }
    }
}
