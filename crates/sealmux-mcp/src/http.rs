use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use sealmux_core::{AuditDecision, NewAuditEvent};
use sealmux_policy::{AgentRateLimiter, AuthenticatedAgent, PolicyError, authenticate_agent_token};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::security::validate_loopback_host_and_origin;
use crate::server::{McpAppContext, SealMuxMcpServer};

const MAX_REJECTED_BODY_DRAIN: usize = 256 * 1024;
const REJECTED_BODY_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Shared auth/security middleware state for the Streamable HTTP `/mcp` route.
#[derive(Clone)]
pub struct McpHttpAuthState {
    /// Core MCP service context.
    pub ctx: Arc<McpAppContext>,
    /// Shared per-agent rate limiter.
    pub rate_limiter: AgentRateLimiter,
}

/// Build an `axum::Router` exposing `/mcp` over `rmcp`'s Streamable HTTP transport, protected by
/// loopback `Host`/`Origin` DNS-rebinding guards, `KillSwitch` enforcement, and constant-time Bearer auth.
pub fn build_mcp_http_router(
    ctx: Arc<McpAppContext>,
    rate_limiter: AgentRateLimiter,
    cancellation_token: CancellationToken,
) -> Router {
    let factory_ctx = Arc::clone(&ctx);
    let session_manager = Arc::new(LocalSessionManager::default());
    let mut cfg = StreamableHttpServerConfig::default()
        .with_cancellation_token(cancellation_token)
        .with_json_response(true);
    cfg.allowed_hosts = vec![
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "::1".to_string(),
    ];

    let mcp_service = StreamableHttpService::new(
        move || Ok(SealMuxMcpServer::new(Arc::clone(&factory_ctx), None)),
        session_manager,
        cfg,
    );

    let auth_state = McpHttpAuthState { ctx, rate_limiter };

    Router::new()
        .nest_service("/mcp", mcp_service)
        .layer(middleware::from_fn_with_state(
            auth_state,
            mcp_guard_middleware,
        ))
}

async fn mcp_guard_middleware(
    State(state): State<McpHttpAuthState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    match authorize_request(&state, &req) {
        Ok(agent) => {
            req.extensions_mut().insert(agent);
            next.run(req).await
        }
        Err(rejection) => {
            // Read the body first: closing a socket with unread data resets the connection,
            // and the client never sees the reason.
            let _ = tokio::time::timeout(
                REJECTED_BODY_DRAIN_TIMEOUT,
                to_bytes(req.into_body(), MAX_REJECTED_BODY_DRAIN),
            )
            .await;
            *rejection
        }
    }
}

fn authorize_request(
    state: &McpHttpAuthState,
    req: &Request<Body>,
) -> Result<AuthenticatedAgent, Box<Response>> {
    if let Err(reason) = validate_loopback_host_and_origin(req.headers(), req.uri()) {
        let _ = state.ctx.vault.append_audit(NewAuditEvent {
            agent_name: "mcp-http".to_string(),
            action: "mcp_dns_rebinding_guard".to_string(),
            handle: None,
            target_host: req
                .headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            decision: AuditDecision::Deny,
            reason: reason.to_string(),
        });
        return reject(StatusCode::FORBIDDEN, "dns_rebinding_rejected", reason);
    }

    let _ = sealmux_policy::sync_external_vault_changes(
        state.ctx.vault.as_ref(),
        &state.ctx.kill_switch,
        &state.ctx.dlp,
    );

    if state.ctx.kill_switch.is_active() {
        return reject(
            StatusCode::SERVICE_UNAVAILABLE,
            "SEALMUX_KILL_SWITCH_ACTIVE",
            "Emergency kill-switch is active",
        );
    }

    let Some(token) = req
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return reject(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Missing Authorization: Bearer <agent_token> header",
        );
    };

    match authenticate_agent_token(state.ctx.vault.as_ref(), &state.rate_limiter, token) {
        Ok(agent) => Ok(agent),
        Err(PolicyError::Unauthorized(msg)) => {
            reject(StatusCode::UNAUTHORIZED, "unauthorized", &msg)
        }
        Err(PolicyError::Forbidden(msg)) => reject(StatusCode::FORBIDDEN, "forbidden", &msg),
        Err(PolicyError::RateLimited(agent)) => reject(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            &format!("rate limit exceeded for '{agent}'"),
        ),
        Err(e) => reject(StatusCode::FORBIDDEN, "forbidden", &e.to_string()),
    }
}

fn reject<T>(status: StatusCode, code: &str, message: &str) -> Result<T, Box<Response>> {
    Err(Box::new(json_err(status, code, message)))
}

fn json_err(status: StatusCode, code: &str, message: &str) -> Response {
    let body = serde_json::to_vec(&json!({
        "error": code,
        "message": message,
    }))
    .unwrap_or_default();
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}
