use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use http::header::{
    CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, HeaderValue, PROXY_AUTHORIZATION,
    TRANSFER_ENCODING, UPGRADE,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hudsucker::futures::stream;
use hudsucker::hyper::body::Body as _;
use hudsucker::hyper_util::client::legacy;
use hudsucker::tokio_tungstenite::tungstenite::Message;
use hudsucker::{
    Body, HttpContext, HttpHandler, RequestOrResponse, WebSocketContext, WebSocketHandler,
    decode_request, decode_response,
};
use sealmux_core::{AuditDecision, NewAuditEvent, VaultRepository};
use sealmux_policy::{
    AgentRateLimiter, AuthenticatedAgent, DlpEngine, DlpScrubber, DlpStream, DomainPolicy,
    KillSwitch, PlaceholderLocation, PolicyError, ProviderRegistry, ScrubReport,
    authenticate_agent_token, check_resolved_addrs, extract_placeholders,
    extract_url_placeholder_locations, normalize_host, ssrf_block_reason, substitute_placeholders,
    sync_external_vault_changes, validate_placeholder_location,
};
use secrecy::SecretString;
use serde_json::json;

const AGENT_TOKEN_HEADER: &str = "x-sealmux-agent-token";

/// Maximum HTTP payload size buffered by the MITM egress proxy (16 MiB). Larger requests are
/// rejected; larger or unsized responses are scrubbed as a stream.
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Failure mode when reading a bounded HTTP body.
#[derive(Debug)]
pub enum BodyCollectError {
    /// Body exceeded the configured maximum byte cap.
    TooLarge(usize),
    /// Underlying HTTP stream read error.
    Read(String),
}

/// Collect a `hudsucker::Body` up to `max_bytes`, failing cleanly without unbounded allocation.
pub async fn collect_body_limited(
    body: Body,
    max_bytes: usize,
) -> std::result::Result<Bytes, BodyCollectError> {
    match Limited::new(body, max_bytes).collect().await {
        Ok(c) => Ok(c.to_bytes()),
        Err(err) => {
            if err.downcast_ref::<LengthLimitError>().is_some() {
                Err(BodyCollectError::TooLarge(max_bytes))
            } else {
                Err(BodyCollectError::Read(err.to_string()))
            }
        }
    }
}

/// Shared runtime state backing the MITM egress proxy.
pub struct ProxyState {
    /// Vault persistence backend.
    pub vault: Arc<dyn VaultRepository>,
    /// Multi-encoding response DLP scrubber.
    pub dlp: DlpEngine,
    /// Global emergency kill-switch.
    pub kill_switch: KillSwitch,
    /// Per-token rate limiter.
    pub rate_limiter: AgentRateLimiter,
    /// Domain-Lock + SSRF policy evaluator.
    pub policy: DomainPolicy,
    /// Require caller authentication when placeholders are injected or on proxy requests.
    pub require_agent_auth: bool,
    /// Optional default bearer token bound to a dedicated `sealmux run` proxy listener.
    pub default_agent_token: Option<String>,
}

impl std::fmt::Debug for ProxyState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyState")
            .field("require_agent_auth", &self.require_agent_auth)
            .field("has_default_token", &self.default_agent_token.is_some())
            .finish()
    }
}

/// Per-connection `hudsucker` HTTP handler enforcing Domain-Lock, SSRF, Kill-Switch,
/// placeholder injection, and multi-encoding response DLP scrubbing.
#[derive(Clone)]
pub struct SealMuxProxyHandler {
    state: Arc<ProxyState>,
    connect_authority: Option<String>,
    connect_token: Option<String>,
}

impl SealMuxProxyHandler {
    /// Construct a new proxy handler backed by `state`.
    pub fn new(state: Arc<ProxyState>) -> Self {
        Self {
            state,
            connect_authority: None,
            connect_token: None,
        }
    }

    fn record_audit(
        &self,
        agent_name: &str,
        action: &str,
        handle: Option<String>,
        target_host: Option<String>,
        decision: AuditDecision,
        reason: impl Into<String>,
    ) {
        let _ = self.state.vault.append_audit(NewAuditEvent {
            agent_name: agent_name.to_string(),
            action: action.to_string(),
            handle,
            target_host,
            decision,
            reason: reason.into(),
        });
    }

    /// Reason to refuse `host` when its DNS answer contains an address the SSRF guard blocks.
    /// An unresolvable name is left to fail at connect time.
    async fn blocked_dns_answer(&self, host: &str) -> Option<String> {
        // Plain HTTP(S) is also checked inside the connector. hudsucker dials raw tunnels and
        // WebSockets itself, so for those two an answer that changes after this is not seen.
        let addrs: Vec<_> = tokio::net::lookup_host((host, 0)).await.ok()?.collect();
        check_resolved_addrs(host, &addrs, self.state.policy.allow_loopback_for_tests)
            .err()
            .map(|e| e.to_string())
    }

    fn deny_ssrf(&self, action: &str, host: String, reason: &str) -> RequestOrResponse {
        self.record_audit(
            "proxy",
            action,
            None,
            Some(host),
            AuditDecision::Deny,
            reason,
        );
        Self::json_error_response(StatusCode::FORBIDDEN, "sealmux_ssrf_blocked", None, reason)
            .into()
    }

    fn record_scrub(&self, report: &ScrubReport) {
        let handles = report.handles.keys().cloned().collect::<Vec<_>>().join(",");
        self.record_audit(
            "proxy",
            "dlp_response_scrub",
            Some(handles),
            self.connect_authority.clone(),
            AuditDecision::Scrubbed,
            format!(
                "redacted {} reflected secret occurrences",
                report.total_redactions
            ),
        );
    }

    fn json_error_response(
        status: StatusCode,
        error_code: &str,
        handle: Option<&str>,
        reason: &str,
    ) -> Response<Body> {
        let body_json = json!({
            "error": error_code,
            "handle": handle,
            "reason": reason,
        });
        let bytes = Bytes::from(serde_json::to_vec(&body_json).unwrap_or_default());
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, bytes.len().to_string())
            .body(Body::from(Full::new(bytes)))
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }

    fn authenticate(
        &self,
        presented: Option<&str>,
    ) -> std::result::Result<AuthenticatedAgent, (StatusCode, String)> {
        let token = presented
            .or(self.connect_token.as_deref())
            .or(self.state.default_agent_token.as_deref());

        let Some(tok) = token else {
            return Err((
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                "missing proxy agent token".to_string(),
            ));
        };

        match authenticate_agent_token(self.state.vault.as_ref(), &self.state.rate_limiter, tok) {
            Ok(agent) => Ok(agent),
            Err(PolicyError::Unauthorized(msg)) => Err((StatusCode::UNAUTHORIZED, msg)),
            Err(PolicyError::Forbidden(msg)) => Err((StatusCode::FORBIDDEN, msg)),
            Err(PolicyError::RateLimited(agent)) => Err((
                StatusCode::TOO_MANY_REQUESTS,
                format!("rate limit exceeded for agent '{agent}'"),
            )),
            Err(e) => Err((StatusCode::FORBIDDEN, e.to_string())),
        }
    }
}

impl HttpHandler for SealMuxProxyHandler {
    async fn handle_request(
        &mut self,
        _ctx: &HttpContext,
        req: Request<Body>,
    ) -> RequestOrResponse {
        if let Err(e) = sync_external_vault_changes(
            self.state.vault.as_ref(),
            &self.state.kill_switch,
            &self.state.dlp,
        ) {
            // Without a current kill-switch and secret list nothing may leave.
            return Self::json_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "sealmux_vault_error",
                None,
                &format!("vault state could not be verified: {e}"),
            )
            .into();
        }

        if self.state.kill_switch.is_active() {
            self.record_audit(
                "proxy",
                "proxy_inject",
                None,
                req.uri().host().map(str::to_string),
                AuditDecision::Deny,
                "SEALMUX_KILL_SWITCH_ACTIVE",
            );
            return Self::json_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "SEALMUX_KILL_SWITCH_ACTIVE",
                None,
                "Emergency kill-switch is active; all outbound proxy traffic is blocked",
            )
            .into();
        }

        if req.method() == Method::CONNECT {
            let (mut parts, body) = req.into_parts();
            let raw_authority = parts.uri.authority().map(|a| a.to_string());
            let Some(auth_str) = raw_authority else {
                let reason = "CONNECT request missing authority";
                self.record_audit(
                    "proxy",
                    "proxy_connect",
                    None,
                    None,
                    AuditDecision::Deny,
                    reason,
                );
                return Self::json_error_response(
                    StatusCode::FORBIDDEN,
                    "sealmux_ssrf_blocked",
                    None,
                    reason,
                )
                .into();
            };

            let normalized_host = match normalize_host(&auth_str) {
                Ok(h) => h,
                Err(err) => {
                    let reason = err.to_string();
                    self.record_audit(
                        "proxy",
                        "proxy_connect",
                        None,
                        Some(auth_str),
                        AuditDecision::Deny,
                        &reason,
                    );
                    return Self::json_error_response(
                        StatusCode::FORBIDDEN,
                        "sealmux_ssrf_blocked",
                        None,
                        &reason,
                    )
                    .into();
                }
            };

            if let Some(reason) =
                ssrf_block_reason(&normalized_host, self.state.policy.allow_loopback_for_tests)
            {
                self.record_audit(
                    "proxy",
                    "proxy_connect",
                    None,
                    Some(normalized_host),
                    AuditDecision::Deny,
                    reason,
                );
                return Self::json_error_response(
                    StatusCode::FORBIDDEN,
                    "sealmux_ssrf_blocked",
                    None,
                    reason,
                )
                .into();
            }

            if let Some(reason) = self.blocked_dns_answer(&normalized_host).await {
                return self.deny_ssrf("proxy_connect", normalized_host, &reason);
            }

            if let Some(tok) = extract_token_from_headers(&parts.headers) {
                if let Err((status, reason)) = self.authenticate(Some(&tok)) {
                    self.record_audit(
                        "proxy",
                        "proxy_connect",
                        None,
                        Some(auth_str),
                        AuditDecision::Deny,
                        &reason,
                    );
                    return Self::json_error_response(
                        status,
                        "sealmux_proxy_auth_failed",
                        None,
                        &reason,
                    )
                    .into();
                }
                self.connect_token = Some(tok);
            }
            self.connect_authority = Some(auth_str);
            strip_proxy_auth_headers(&mut parts.headers);
            return Request::from_parts(parts, body).into();
        }

        let req = match decode_request(req) {
            Ok(decoded) => decoded,
            Err(e) => {
                return Self::json_error_response(
                    StatusCode::BAD_REQUEST,
                    "sealmux_decode_error",
                    None,
                    &format!("failed to decode request body: {e}"),
                )
                .into();
            }
        };

        let (mut parts, body) = req.into_parts();

        // Strict CONNECT authority vs. Host header & URI authority binding
        if let Some(ref connect_auth) = self.connect_authority {
            let connect_host = match normalize_host(connect_auth) {
                Ok(h) => h,
                Err(err) => {
                    let reason = format!("invalid CONNECT authority '{connect_auth}': {err}");
                    self.record_audit(
                        "proxy",
                        "proxy_inject",
                        None,
                        Some(connect_auth.clone()),
                        AuditDecision::Deny,
                        &reason,
                    );
                    return Self::json_error_response(
                        StatusCode::FORBIDDEN,
                        "sealmux_host_authority_mismatch",
                        None,
                        &reason,
                    )
                    .into();
                }
            };

            let host_headers: Vec<&HeaderValue> = parts.headers.get_all(HOST).iter().collect();
            if host_headers.len() > 1 {
                let reason = "multiple Host headers inside CONNECT tunnel are prohibited";
                self.record_audit(
                    "proxy",
                    "proxy_inject",
                    None,
                    Some(connect_host),
                    AuditDecision::Deny,
                    reason,
                );
                return Self::json_error_response(
                    StatusCode::FORBIDDEN,
                    "sealmux_host_authority_mismatch",
                    None,
                    reason,
                )
                .into();
            }

            if let Some(host_val) = host_headers.first() {
                let Ok(host_str) = host_val.to_str() else {
                    let reason = "non-UTF-8 Host header inside CONNECT tunnel";
                    self.record_audit(
                        "proxy",
                        "proxy_inject",
                        None,
                        Some(connect_host),
                        AuditDecision::Deny,
                        reason,
                    );
                    return Self::json_error_response(
                        StatusCode::FORBIDDEN,
                        "sealmux_host_authority_mismatch",
                        None,
                        reason,
                    )
                    .into();
                };
                match normalize_host(host_str) {
                    Ok(hdr_host) if hdr_host == connect_host => {}
                    Ok(hdr_host) => {
                        let reason = format!(
                            "Host header '{hdr_host}' does not match CONNECT authority '{connect_host}'"
                        );
                        self.record_audit(
                            "proxy",
                            "proxy_inject",
                            None,
                            Some(connect_host),
                            AuditDecision::Deny,
                            &reason,
                        );
                        return Self::json_error_response(
                            StatusCode::FORBIDDEN,
                            "sealmux_host_authority_mismatch",
                            None,
                            &reason,
                        )
                        .into();
                    }
                    Err(err) => {
                        let reason = format!("invalid Host header inside CONNECT tunnel: {err}");
                        self.record_audit(
                            "proxy",
                            "proxy_inject",
                            None,
                            Some(connect_host),
                            AuditDecision::Deny,
                            &reason,
                        );
                        return Self::json_error_response(
                            StatusCode::FORBIDDEN,
                            "sealmux_host_authority_mismatch",
                            None,
                            &reason,
                        )
                        .into();
                    }
                }
            }

            if let Some(uri_auth) = parts.uri.authority() {
                match normalize_host(uri_auth.as_str()) {
                    Ok(uri_host) if uri_host == connect_host => {}
                    Ok(uri_host) => {
                        let reason = format!(
                            "URI authority '{uri_host}' does not match CONNECT authority '{connect_host}'"
                        );
                        self.record_audit(
                            "proxy",
                            "proxy_inject",
                            None,
                            Some(connect_host),
                            AuditDecision::Deny,
                            &reason,
                        );
                        return Self::json_error_response(
                            StatusCode::FORBIDDEN,
                            "sealmux_host_authority_mismatch",
                            None,
                            &reason,
                        )
                        .into();
                    }
                    Err(err) => {
                        let reason = format!("invalid URI authority inside CONNECT tunnel: {err}");
                        self.record_audit(
                            "proxy",
                            "proxy_inject",
                            None,
                            Some(connect_host),
                            AuditDecision::Deny,
                            &reason,
                        );
                        return Self::json_error_response(
                            StatusCode::FORBIDDEN,
                            "sealmux_host_authority_mismatch",
                            None,
                            &reason,
                        )
                        .into();
                    }
                }
            }
        }
        let req_token = extract_token_from_headers(&parts.headers);
        strip_proxy_auth_headers(&mut parts.headers);

        let collected = match collect_body_limited(body, MAX_BODY_BYTES).await {
            Ok(b) => b,
            Err(BodyCollectError::TooLarge(limit)) => {
                let reason = format!(
                    "request body exceeded maximum allowed proxy buffer size ({limit} bytes)"
                );
                self.record_audit(
                    "proxy",
                    "proxy_request_too_large",
                    None,
                    self.connect_authority.clone(),
                    AuditDecision::Deny,
                    &reason,
                );
                return Self::json_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "sealmux_request_too_large",
                    None,
                    &reason,
                )
                .into();
            }
            Err(BodyCollectError::Read(e)) => {
                return Self::json_error_response(
                    StatusCode::BAD_REQUEST,
                    "sealmux_body_read_error",
                    None,
                    &format!("failed to read request body: {e}"),
                )
                .into();
            }
        };

        let full_url = build_effective_url(&parts, self.connect_authority.as_deref());
        // The upstream connector only checks DNS names, and hudsucker dials WebSockets without it.
        let host = match parts.uri.host().map(normalize_host) {
            Some(Ok(host)) => host,
            _ => {
                return Self::json_error_response(
                    StatusCode::BAD_REQUEST,
                    "sealmux_invalid_target",
                    None,
                    "proxy request has no valid target host",
                )
                .into();
            }
        };
        if let Some(reason) = ssrf_block_reason(&host, self.state.policy.allow_loopback_for_tests) {
            return self.deny_ssrf("proxy_passthrough", host, reason);
        }
        if parts.headers.contains_key(UPGRADE)
            && let Some(reason) = self.blocked_dns_answer(&host).await
        {
            return self.deny_ssrf("proxy_websocket", host, &reason);
        }

        let mut located_refs = extract_url_placeholder_locations(&full_url);

        let header_entries: Vec<(HeaderName, String)> = parts
            .headers
            .iter()
            .filter_map(|(name, val)| val.to_str().ok().map(|s| (name.clone(), s.to_string())))
            .collect();
        for (name, val) in &header_entries {
            for r in extract_placeholders(val) {
                located_refs.push((
                    PlaceholderLocation::Header {
                        name: name.as_str().to_string(),
                    },
                    r,
                ));
            }
        }

        let utf8_body = std::str::from_utf8(&collected).ok();
        if let Some(body_str) = utf8_body {
            for r in extract_placeholders(body_str) {
                located_refs.push((PlaceholderLocation::Body, r));
            }
        }

        if located_refs.is_empty() {
            // If an explicit token was supplied, still validate it; if auth is strictly required
            // and no default token is bound, reject unauthenticated traffic cleanly.
            if (req_token.is_some() || self.state.require_agent_auth)
                && let Err((status, reason)) = self.authenticate(req_token.as_deref())
            {
                self.record_audit(
                    "proxy",
                    "proxy_passthrough",
                    None,
                    extract_host_for_audit(&full_url),
                    AuditDecision::Deny,
                    &reason,
                );
                return Self::json_error_response(
                    status,
                    "sealmux_proxy_auth_failed",
                    None,
                    &reason,
                )
                .into();
            }

            let empty_allowed = HashSet::new();
            let url_dlp = self
                .state
                .dlp
                .scan_outbound(full_url.as_bytes(), &empty_allowed);
            let body_dlp = self.state.dlp.scan_outbound(&collected, &empty_allowed);
            let mut hdr_leak_handle: Option<String> = None;
            let mut hdr_leak_name: Option<String> = None;
            for (hname, hval) in &parts.headers {
                let name_dlp = self
                    .state
                    .dlp
                    .scan_outbound(hname.as_str().as_bytes(), &empty_allowed);
                let val_dlp = self
                    .state
                    .dlp
                    .scan_outbound(hval.as_bytes(), &empty_allowed);
                if name_dlp.was_scrubbed() || val_dlp.was_scrubbed() {
                    hdr_leak_handle = name_dlp
                        .handles
                        .keys()
                        .chain(val_dlp.handles.keys())
                        .next()
                        .cloned();
                    hdr_leak_name = Some(hname.as_str().to_string());
                    break;
                }
            }
            if url_dlp.was_scrubbed() || body_dlp.was_scrubbed() || hdr_leak_name.is_some() {
                let leak_handle = url_dlp
                    .handles
                    .keys()
                    .chain(body_dlp.handles.keys())
                    .next()
                    .cloned()
                    .or(hdr_leak_handle);
                let reason = if let Some(hdr) = hdr_leak_name {
                    format!("outbound DLP blocked raw/encoded secret material in header '{hdr}'")
                } else {
                    "outbound DLP blocked raw/encoded secret material in URL or body".to_string()
                };
                self.record_audit(
                    "proxy",
                    "proxy_passthrough",
                    leak_handle.clone(),
                    extract_host_for_audit(&full_url),
                    AuditDecision::Deny,
                    &reason,
                );
                return Self::json_error_response(
                    StatusCode::FORBIDDEN,
                    "sealmux_outbound_dlp_blocked",
                    leak_handle.as_deref(),
                    &reason,
                )
                .into();
            }

            let rebuilt = Request::from_parts(parts, Body::from(Full::new(collected)));
            return rebuilt.into();
        }

        let agent = match self.authenticate(req_token.as_deref()) {
            Ok(a) => a,
            Err((status, reason)) => {
                let first_handle = located_refs.first().map(|(_, r)| r.handle.as_str());
                self.record_audit(
                    "unknown",
                    "proxy_inject",
                    first_handle.map(str::to_string),
                    extract_host_for_audit(&full_url),
                    AuditDecision::Deny,
                    &reason,
                );
                return Self::json_error_response(
                    status,
                    "sealmux_policy_denied",
                    first_handle,
                    &reason,
                )
                .into();
            }
        };

        // Pre-validate EVERY referenced handle BEFORE substituting a single byte.
        let mut unique_handles = BTreeSet::new();
        for (_, r) in &located_refs {
            unique_handles.insert(r.handle.clone());
        }

        let mut target_host_for_audit = extract_host_for_audit(&full_url);
        let mut resolved_creds = std::collections::HashMap::new();

        for handle in &unique_handles {
            if let Err(err) = agent.allows_handle(handle) {
                let reason = err.to_string();
                self.record_audit(
                    &agent.record.agent_name,
                    "proxy_inject",
                    Some(handle.clone()),
                    target_host_for_audit.clone(),
                    AuditDecision::Deny,
                    &reason,
                );
                return Self::json_error_response(
                    StatusCode::FORBIDDEN,
                    "sealmux_policy_denied",
                    Some(handle),
                    &reason,
                )
                .into();
            }

            let cred = match self.state.vault.get_credential_by_handle(handle) {
                Ok(Some(c)) => c,
                Ok(None) => {
                    let reason = format!("credential handle '{handle}' not found");
                    self.record_audit(
                        &agent.record.agent_name,
                        "proxy_inject",
                        Some(handle.clone()),
                        target_host_for_audit.clone(),
                        AuditDecision::Deny,
                        &reason,
                    );
                    return Self::json_error_response(
                        StatusCode::FORBIDDEN,
                        "sealmux_policy_denied",
                        Some(handle),
                        &reason,
                    )
                    .into();
                }
                Err(e) => {
                    let reason = format!("vault read failure: {e}");
                    return Self::json_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "sealmux_vault_error",
                        Some(handle),
                        &reason,
                    )
                    .into();
                }
            };

            match self.state.policy.evaluate_url(
                handle,
                &full_url,
                parts.method.as_str(),
                &cred.meta.allowed_domains,
                &cred.meta.injection_policy,
            ) {
                Ok(validated) => {
                    target_host_for_audit = Some(validated.normalized_host);
                }
                Err(err) => {
                    let reason = err.to_string();
                    self.record_audit(
                        &agent.record.agent_name,
                        "proxy_inject",
                        Some(handle.clone()),
                        target_host_for_audit.clone(),
                        AuditDecision::Deny,
                        &reason,
                    );
                    return Self::json_error_response(
                        StatusCode::FORBIDDEN,
                        "sealmux_policy_denied",
                        Some(handle),
                        &reason,
                    )
                    .into();
                }
            }

            resolved_creds.insert(handle.clone(), cred);
        }

        let mut allowed_url_handles = HashSet::new();
        let mut allowed_body_handles = HashSet::new();
        let mut allowed_header_handles: HashMap<String, HashSet<String>> = HashMap::new();
        for (loc, pref) in &located_refs {
            if let Some(cred) = resolved_creds.get(&pref.handle) {
                let provider_spec = cred
                    .meta
                    .provider_id
                    .as_deref()
                    .and_then(|pid| ProviderRegistry::builtin().get(pid));
                if let Err(err) = validate_placeholder_location(
                    &pref.handle,
                    loc,
                    provider_spec,
                    &cred.meta.injection_policy,
                ) {
                    let reason = err.to_string();
                    self.record_audit(
                        &agent.record.agent_name,
                        "proxy_inject",
                        Some(pref.handle.clone()),
                        target_host_for_audit.clone(),
                        AuditDecision::Deny,
                        &reason,
                    );
                    return Self::json_error_response(
                        StatusCode::FORBIDDEN,
                        "sealmux_injection_location_denied",
                        Some(&pref.handle),
                        &reason,
                    )
                    .into();
                }
                match loc {
                    PlaceholderLocation::Query { .. } => {
                        allowed_url_handles.insert(pref.handle.clone());
                    }
                    PlaceholderLocation::Body => {
                        allowed_body_handles.insert(pref.handle.clone());
                    }
                    PlaceholderLocation::Header { name } => {
                        allowed_header_handles
                            .entry(name.to_ascii_lowercase())
                            .or_default()
                            .insert(pref.handle.clone());
                    }
                    PlaceholderLocation::UrlPath => {}
                }
            }
        }

        let resolve_fn =
            |handle: &str, field: Option<&str>| -> sealmux_policy::Result<SecretString> {
                let cred = resolved_creds
                    .get(handle)
                    .ok_or_else(|| PolicyError::Credential(format!("missing handle '{handle}'")))?;
                cred.payload().resolve_field(field).ok_or_else(|| {
                    PolicyError::Credential(format!(
                        "handle '{handle}' has no field '{}'",
                        field.unwrap_or("default")
                    ))
                })
            };

        // Substitute URI placeholders if present
        let raw_uri_str = parts.uri.to_string();
        if !extract_placeholders(&raw_uri_str).is_empty() {
            match substitute_placeholders(&raw_uri_str, resolve_fn) {
                Ok(replaced_uri) => match replaced_uri.parse::<http::Uri>() {
                    Ok(uri) => parts.uri = uri,
                    Err(e) => {
                        return Self::json_error_response(
                            StatusCode::BAD_REQUEST,
                            "sealmux_invalid_substituted_uri",
                            None,
                            &format!("substituted URI is invalid: {e}"),
                        )
                        .into();
                    }
                },
                Err(e) => {
                    return Self::json_error_response(
                        StatusCode::FORBIDDEN,
                        "sealmux_policy_denied",
                        None,
                        &e.to_string(),
                    )
                    .into();
                }
            }
        }

        // Rebuild request headers losslessly with `append` so multi-value headers are preserved
        let old_req_headers = std::mem::take(&mut parts.headers);
        let mut new_req_headers = http::HeaderMap::with_capacity(old_req_headers.len());
        let mut current_req_hdr: Option<HeaderName> = None;
        for (opt_name, raw_val) in old_req_headers {
            if let Some(name) = opt_name {
                current_req_hdr = Some(name);
            }
            let Some(ref name) = current_req_hdr else {
                continue;
            };
            if let Ok(val_str) = raw_val.to_str()
                && !extract_placeholders(val_str).is_empty()
            {
                match substitute_placeholders(val_str, resolve_fn) {
                    Ok(replaced) => {
                        if let Ok(hv) = HeaderValue::from_str(replaced.as_str()) {
                            new_req_headers.append(name.clone(), hv);
                        } else {
                            return Self::json_error_response(
                                StatusCode::BAD_REQUEST,
                                "sealmux_invalid_header_value",
                                None,
                                "substituted secret produced invalid HTTP header characters",
                            )
                            .into();
                        }
                    }
                    Err(e) => {
                        return Self::json_error_response(
                            StatusCode::FORBIDDEN,
                            "sealmux_policy_denied",
                            None,
                            &e.to_string(),
                        )
                        .into();
                    }
                }
            } else {
                new_req_headers.append(name.clone(), raw_val);
            }
        }
        parts.headers = new_req_headers;

        // Substitute UTF-8 body
        let out_bytes: Bytes = if let Some(body_str) = utf8_body {
            if !extract_placeholders(body_str).is_empty() {
                match substitute_placeholders(body_str, resolve_fn) {
                    Ok(replaced_body) => Bytes::copy_from_slice(replaced_body.as_bytes()),
                    Err(e) => {
                        return Self::json_error_response(
                            StatusCode::FORBIDDEN,
                            "sealmux_policy_denied",
                            None,
                            &e.to_string(),
                        )
                        .into();
                    }
                }
            } else {
                collected
            }
        } else {
            collected
        };

        let final_url_after_sub = build_effective_url(&parts, self.connect_authority.as_deref());
        let empty_allowed = HashSet::new();
        let url_out_dlp = self
            .state
            .dlp
            .scan_outbound(final_url_after_sub.as_bytes(), &allowed_url_handles);
        let body_out_dlp = self
            .state
            .dlp
            .scan_outbound(&out_bytes, &allowed_body_handles);
        let mut hdr_leak_handle: Option<String> = None;
        let mut hdr_leak_name: Option<String> = None;
        for (hname, hval) in &parts.headers {
            let name_dlp = self
                .state
                .dlp
                .scan_outbound(hname.as_str().as_bytes(), &empty_allowed);
            let allowed_for_hdr = allowed_header_handles
                .get(hname.as_str())
                .unwrap_or(&empty_allowed);
            let val_dlp = self
                .state
                .dlp
                .scan_outbound(hval.as_bytes(), allowed_for_hdr);
            if name_dlp.was_scrubbed() || val_dlp.was_scrubbed() {
                hdr_leak_handle = name_dlp
                    .handles
                    .keys()
                    .chain(val_dlp.handles.keys())
                    .next()
                    .cloned();
                hdr_leak_name = Some(hname.as_str().to_string());
                break;
            }
        }
        if url_out_dlp.was_scrubbed() || body_out_dlp.was_scrubbed() || hdr_leak_name.is_some() {
            let leak_handle = url_out_dlp
                .handles
                .keys()
                .chain(body_out_dlp.handles.keys())
                .next()
                .cloned()
                .or(hdr_leak_handle);
            let reason = if let Some(hdr) = hdr_leak_name {
                format!("outbound DLP blocked secret material in request header '{hdr}'")
            } else {
                "outbound DLP blocked secret material in URL or request body".to_string()
            };
            self.record_audit(
                &agent.record.agent_name,
                "proxy_inject",
                leak_handle.clone(),
                target_host_for_audit,
                AuditDecision::Deny,
                &reason,
            );
            return Self::json_error_response(
                StatusCode::FORBIDDEN,
                "sealmux_outbound_dlp_blocked",
                leak_handle.as_deref(),
                &reason,
            )
            .into();
        }

        // A bodyless GET stays without a length: some servers reject `Content-Length: 0` on it.
        let declared_body = parts.headers.remove(TRANSFER_ENCODING).is_some()
            || parts.headers.contains_key(CONTENT_LENGTH);
        if (declared_body || !out_bytes.is_empty())
            && let Ok(len_val) = HeaderValue::from_str(&out_bytes.len().to_string())
        {
            parts.headers.insert(CONTENT_LENGTH, len_val);
        }

        for handle in &unique_handles {
            self.record_audit(
                &agent.record.agent_name,
                "proxy_inject",
                Some(handle.clone()),
                target_host_for_audit.clone(),
                AuditDecision::Allow,
                "policy_passed",
            );
        }

        Request::from_parts(parts, Body::from(Full::new(out_bytes))).into()
    }

    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        let res = match decode_response(res) {
            Ok(decoded) => decoded,
            Err(_) => return res_decode_fallback(),
        };

        let (mut parts, body) = res.into_parts();

        let mut total_report = ScrubReport::default();

        // Scrub response headers losslessly (preserving multi-value headers and scanning raw bytes)
        let old_headers = std::mem::take(&mut parts.headers);
        let mut new_headers = http::HeaderMap::with_capacity(old_headers.len());
        let mut current_name: Option<HeaderName> = None;
        for (opt_name, val) in old_headers {
            if let Some(name) = opt_name {
                current_name = Some(name);
            }
            let Some(ref name) = current_name else {
                continue;
            };
            let (scrubbed_bytes, rep) = self.state.dlp.scrub_bytes(val.as_bytes());
            if rep.was_scrubbed() {
                total_report.merge(rep);
                let hv = HeaderValue::from_bytes(&scrubbed_bytes)
                    .unwrap_or_else(|_| HeaderValue::from_static("[SEALMUX_REDACTED]"));
                new_headers.append(name.clone(), hv);
            } else {
                new_headers.append(name.clone(), val);
            }
        }
        parts.headers = new_headers;

        // Small bodies of known length keep their Content-Length. Everything else (token
        // streams, large downloads) is scrubbed on the fly instead of being held back.
        let buffered = body.is_end_stream()
            || body
                .size_hint()
                .exact()
                .is_some_and(|len| len <= MAX_BODY_BYTES as u64);
        if !buffered {
            if total_report.was_scrubbed() {
                self.record_scrub(&total_report);
            }
            parts.headers.remove(CONTENT_LENGTH);
            let state = StreamState {
                body,
                scrubber: self.state.dlp.stream_scrubber(),
                report: ScrubReport::default(),
                handler: self.clone(),
                done: false,
            };
            let stream = stream::unfold(state, StreamState::next);
            return Response::from_parts(parts, Body::from_stream(stream));
        }

        let collected = match collect_body_limited(body, MAX_BODY_BYTES).await {
            Ok(b) => b,
            Err(err) => {
                let reason = format!("upstream response body could not be read: {err:?}");
                self.record_audit(
                    "proxy",
                    "proxy_response_incomplete",
                    None,
                    self.connect_authority.clone(),
                    AuditDecision::Error,
                    &reason,
                );
                return Self::json_error_response(
                    StatusCode::BAD_GATEWAY,
                    "sealmux_upstream_read_error",
                    None,
                    &reason,
                );
            }
        };

        // Scrub response body bytes
        let (scrubbed_body, body_rep) = self.state.dlp.scrub_bytes(&collected);
        let final_bytes = if body_rep.was_scrubbed() {
            total_report.merge(body_rep);
            parts.headers.remove(TRANSFER_ENCODING);
            if let Ok(len_val) = HeaderValue::from_str(&scrubbed_body.len().to_string()) {
                parts.headers.insert(CONTENT_LENGTH, len_val);
            }
            Bytes::from(scrubbed_body)
        } else {
            collected
        };

        if total_report.was_scrubbed() {
            self.record_scrub(&total_report);
        }

        Response::from_parts(parts, Body::from(Full::new(final_bytes)))
    }

    async fn handle_error(&mut self, _ctx: &HttpContext, err: legacy::Error) -> Response<Body> {
        let mut reason = err.to_string();
        let mut source = std::error::Error::source(&err);
        while let Some(cause) = source {
            reason = format!("{reason}: {cause}");
            source = cause.source();
        }
        let (reason, _) = self.state.dlp.scrub_text(&reason);
        Self::json_error_response(
            StatusCode::BAD_GATEWAY,
            "sealmux_upstream_unreachable",
            None,
            &reason,
        )
    }
}

/// Upstream body that is DLP-scrubbed while it is forwarded.
struct StreamState {
    body: Body,
    scrubber: DlpStream,
    report: ScrubReport,
    handler: SealMuxProxyHandler,
    done: bool,
}

impl StreamState {
    async fn next(mut self) -> Option<(std::result::Result<Bytes, std::io::Error>, StreamState)> {
        while !self.done {
            if self.handler.state.kill_switch.is_active() {
                self.done = true;
                return Some((
                    Err(std::io::Error::other("SEALMUX_KILL_SWITCH_ACTIVE")),
                    self,
                ));
            }
            let (bytes, report) = match self.body.frame().await {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(chunk) => self.scrubber.push(&chunk),
                    Err(_trailers) => continue,
                },
                Some(Err(err)) => {
                    // Abort the client's transfer too: a cut-off body must not look complete.
                    self.done = true;
                    return Some((Err(std::io::Error::other(err.to_string())), self));
                }
                None => {
                    self.done = true;
                    self.scrubber.finish()
                }
            };
            self.report.merge(report);
            if !bytes.is_empty() {
                return Some((Ok(Bytes::from(bytes)), self));
            }
        }
        None
    }
}

impl Drop for StreamState {
    /// One audit entry per stream, also when the client disconnects early.
    fn drop(&mut self) {
        if self.report.was_scrubbed() {
            self.handler.record_scrub(&self.report);
        }
    }
}

impl WebSocketHandler for SealMuxProxyHandler {
    // shortcut: each message is scanned on its own; a secret split over two messages is not seen.
    async fn handle_message(
        &mut self,
        ctx: &WebSocketContext,
        message: Message,
    ) -> Option<Message> {
        if self.state.kill_switch.is_active() {
            return Some(Message::Close(None));
        }
        let payload: &[u8] = match &message {
            Message::Text(text) => text.as_bytes(),
            Message::Binary(bytes) => bytes,
            _ => return Some(message),
        };
        match ctx {
            WebSocketContext::ClientToServer { dst, .. } => {
                let report = self.state.dlp.scan_outbound(payload, &HashSet::new());
                if !report.was_scrubbed() {
                    return Some(message);
                }
                self.record_audit(
                    "proxy",
                    "proxy_websocket",
                    report.handles.keys().next().cloned(),
                    dst.host().map(str::to_string),
                    AuditDecision::Deny,
                    "outbound DLP blocked secret material in a WebSocket message",
                );
                Some(Message::Close(None))
            }
            WebSocketContext::ServerToClient { .. } => {
                let (scrubbed, report) = self.state.dlp.scrub_bytes(payload);
                if !report.was_scrubbed() {
                    return Some(message);
                }
                self.record_scrub(&report);
                Some(match message {
                    Message::Text(_) => {
                        Message::text(String::from_utf8_lossy(&scrubbed).into_owned())
                    }
                    _ => Message::binary(scrubbed),
                })
            }
        }
    }
}

fn res_decode_fallback() -> Response<Body> {
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .body(Body::from("upstream response decode failed"))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn strip_proxy_auth_headers(headers: &mut http::HeaderMap) {
    headers.remove(PROXY_AUTHORIZATION);
    headers.remove(HeaderName::from_static(AGENT_TOKEN_HEADER));
}

fn extract_token_from_headers(headers: &http::HeaderMap) -> Option<String> {
    if let Some(val) = headers.get(AGENT_TOKEN_HEADER)
        && let Ok(s) = val.to_str()
    {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    if let Some(val) = headers.get(PROXY_AUTHORIZATION)
        && let Ok(s) = val.to_str()
    {
        if let Some(bearer) = s
            .strip_prefix("Bearer ")
            .or_else(|| s.strip_prefix("bearer "))
        {
            let t = bearer.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
        if let Some(b64) = s
            .strip_prefix("Basic ")
            .or_else(|| s.strip_prefix("basic "))
            && let Ok(decoded) = B64.decode(b64.trim().as_bytes())
            && let Ok(pair) = String::from_utf8(decoded)
        {
            if let Some((user, pass)) = pair.split_once(':') {
                if pass.starts_with("smx_") {
                    return Some(pass.to_string());
                }
                if user.starts_with("smx_") {
                    return Some(user.to_string());
                }
                if !pass.is_empty() {
                    return Some(pass.to_string());
                }
                if !user.is_empty() {
                    return Some(user.to_string());
                }
            } else if !pair.is_empty() {
                return Some(pair);
            }
        }
    }
    None
}

fn build_effective_url(parts: &http::request::Parts, connect_authority: Option<&str>) -> String {
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    if let Some(auth) = connect_authority {
        // hudsucker also serves cleartext HTTP inside a CONNECT tunnel.
        let scheme = parts.uri.scheme_str().unwrap_or("https");
        return format!("{scheme}://{auth}{path_and_query}");
    }
    if parts.uri.scheme().is_some() && parts.uri.authority().is_some() {
        return parts.uri.to_string();
    }
    let host = parts
        .headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");
    format!("http://{host}{path_and_query}")
}

fn extract_host_for_audit(url_str: &str) -> Option<String> {
    url::Url::parse(url_str)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
}
