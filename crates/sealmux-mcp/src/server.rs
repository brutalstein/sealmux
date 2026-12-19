use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, GetPromptRequestParams, GetPromptResponse, GetPromptResult,
    Implementation, ListPromptsResult, ListResourcesResult, PaginatedRequestParams, Prompt,
    PromptArgument, PromptMessage, ReadResourceRequestParams, ReadResourceResponse,
    ReadResourceResult, Resource, ResourceContents, Role, ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use sealmux_connectors::{ConnectorRegistry, DiscoveryContext};
use sealmux_core::{
    AUTO_NAME_TAG, AuditDecision, CredentialKind, CredentialPayload, NewAuditEvent, NewCredential,
    NewCredentialRequest, SessionStatus, VaultRepository, error_catalog, explain_error,
    validate_handle_name,
};
use sealmux_lifecycle::{
    BrowserActionParams, BrowserSidecarCoordinator, MailEngine, OAuthRefresher, SshCommand,
    SshEngine,
};
use sealmux_policy::{
    AuthenticatedAgent, DlpEngine, DlpScrubber, DomainPolicy, KillSwitch, MAX_PROPOSAL_BYTES,
    PlaceholderLocation, PolicyError, ProviderRegistry, ShellKind, extract_placeholders,
    extract_url_placeholder_locations, propose_handle, render_mcp_server_instructions,
    resolve_howto, ssrf_block_reason, stage_proposal, substitute_placeholders,
    validate_domain_pattern, validate_placeholder_location, validate_proposal,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const AGENT_GUIDE_URI: &str = "sealmux://docs/agent-guide";
const PROVIDERS_RESOURCE_URI: &str = "sealmux://registry/providers";
const COMMANDS_RESOURCE_URI: &str = "sealmux://schema/commands";
const ERRORS_RESOURCE_URI: &str = "sealmux://catalog/errors";
const AGENT_GUIDE_MD: &str = include_str!("../../../docs/AGENT_GUIDE.md");
const GENERATED_CLI_SCHEMA_JSON: &str = include_str!("generated_cli_schema.json");
const MAX_CREDENTIAL_REQUESTS_PER_WINDOW: usize = 10;
const CREDENTIAL_REQUEST_WINDOW_SECS: i64 = 900;

/// Provider value of a request to widen where an existing entry may be used.
pub const ACCESS_REQUEST_PROVIDER: &str = "sealmux-access";
/// Provider value of a request for a new SSH server entry.
pub const SSH_REQUEST_PROVIDER: &str = "ssh";
/// Provider value of a request for a new personal record.
pub const RECORD_REQUEST_PROVIDER: &str = "record";
/// Marks a requested scope that names an `ssh_server` handle.
pub const SERVER_SCOPE_PREFIX: &str = "server:";
const DEFAULT_SSH_TIMEOUT_SECS: u64 = 60;
const MAX_DESCRIPTION_CHARS: usize = 200;

/// Maximum HTTP response payload size buffered by MCP outbound HTTP tools (16 MiB).
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default response body size handed to the model (32 KiB, roughly 8k tokens).
const DEFAULT_MODEL_BODY_BYTES: usize = 32 * 1024;

/// Response headers that only browsers and CDNs act on; they cost the model tokens.
const NOISE_HEADERS: &[&str] = &[
    "accept-ch",
    "alt-svc",
    "cf-cache-status",
    "cf-ray",
    "connection",
    "content-security-policy",
    "content-security-policy-report-only",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "expect-ct",
    "keep-alive",
    "nel",
    "permissions-policy",
    "referrer-policy",
    "report-to",
    "reporting-endpoints",
    "server-timing",
    "strict-transport-security",
    "transfer-encoding",
    "vary",
    "via",
    "x-content-type-options",
    "x-dns-prefetch-control",
    "x-download-options",
    "x-frame-options",
    "x-permitted-cross-domain-policies",
    "x-xss-protection",
];

/// Select `pointer` from a scrubbed JSON body and cut the result to `max_bytes`.
fn shape_body(body: String, pointer: Option<&str>, max_bytes: usize) -> Value {
    let mut out = json!({});
    let mut text = body;
    if let Some(pointer) = pointer {
        let selected = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v.pointer(pointer).map(Value::to_string));
        out["json_pointer_matched"] = json!(selected.is_some());
        if let Some(selected) = selected {
            text = selected;
        }
    }
    if text.len() > max_bytes {
        let mut end = max_bytes;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        out["body_truncated"] = json!(true);
        out["body_total_bytes"] = json!(text.len());
        out["hint"] = json!(
            "Narrow the request (pagination, field filters, json_pointer) or raise max_body_bytes."
        );
        text.truncate(end);
    }
    out["body"] = json!(text);
    out
}

/// Bound a browser result for the model. A screenshot comes back separately, to be sent as an
/// image: base64 inside JSON would reach the model as several hundred thousand text tokens.
fn shape_browser_outcome(mut outcome: Value) -> (Value, Option<String>) {
    let output = &mut outcome["output"];
    if let Some(Value::String(png)) = output.get_mut("png_base64").map(Value::take) {
        *output = json!({ "screenshot": "attached image" });
        return (outcome, Some(png));
    }
    let text = output
        .get("text")
        .and_then(Value::as_str)
        .map_or_else(|| output.to_string(), str::to_string);
    if text.len() > DEFAULT_MODEL_BODY_BYTES {
        *output = shape_body(text, None, DEFAULT_MODEL_BODY_BYTES);
        output["hint"] = json!("Pass a narrower selector to read the rest.");
    }
    (outcome, None)
}

fn provider_index_row(p: &sealmux_policy::ProviderSpec) -> Value {
    json!({
        "id": p.id,
        "display_name": p.display_name,
        "category": p.category,
        "kind": p.kind.as_str(),
        "allowed_domains": p.allowed_domains,
        "support": p.support,
    })
}

/// Say why an upstream request failed. reqwest's own text is only "error sending request".
fn describe_send_error(e: &reqwest::Error) -> String {
    let reason = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "could not connect (DNS, network or TLS)"
    } else {
        "connection failed"
    };
    format!("upstream request failed: {reason}")
}

/// Read a `reqwest::Response` body in chunks up to `max_bytes` to prevent unbounded OOM buffering.
pub async fn read_bounded_reqwest_text(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<String, String> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(format!(
            "upstream response body ({len} bytes) exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed reading upstream response body: {}", e.without_url()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "upstream response body exceeded maximum allowed size ({max_bytes} bytes)"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

use crate::error::McpServerError;

/// Shared services backing [`SealMuxMcpServer`].
pub struct McpAppContext {
    /// Local active recipes and the separate inactive proposal queue.
    pub providers_dir: PathBuf,
    /// Encrypted vault backend.
    pub vault: Arc<dyn VaultRepository>,
    /// Multi-encoding DLP response scrubber.
    pub dlp: DlpEngine,
    /// Global kill-switch.
    pub kill_switch: KillSwitch,
    /// Domain-Lock + SSRF policy evaluator.
    pub policy: DomainPolicy,
    /// OAuth 2.0/2.1 proactive token refresher.
    pub oauth: Arc<OAuthRefresher>,
    /// Zero-exposure IMAP/SMTP + OTP mail engine.
    pub mail: Arc<MailEngine>,
    /// Isolated Playwright browser sidecar coordinator.
    pub browser: Arc<BrowserSidecarCoordinator>,
    /// Direct HTTP client (`no_proxy` + `rustls`) used for `smx_http_request` / `smx_oauth_request`.
    pub http: reqwest::Client,
}

impl McpAppContext {
    /// Build a default `reqwest::Client` configured with `no_proxy()`, `webpki-roots`, and optional DER root CAs.
    /// DNS answers pass the SSRF guard inside the client's resolver (anti-DNS-rebinding).
    pub fn build_direct_http_client(
        extra_root_ders: Vec<Vec<u8>>,
        allow_loopback_for_tests: bool,
    ) -> crate::error::Result<reqwest::Client> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut store = rustls::RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in extra_root_ders {
            store
                .add(rustls::pki_types::CertificateDer::from(der))
                .map_err(|e| {
                    McpServerError::Transport(format!("invalid extra root CA cert: {e}"))
                })?;
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| McpServerError::Transport(format!("rustls protocol config error: {e}")))?
            .with_root_certificates(store)
            .with_no_client_auth();

        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .dns_resolver(sealmux_policy::SsrfSafeResolver {
                allow_loopback_for_tests,
            })
            .use_preconfigured_tls(tls_cfg)
            .build()?;
        Ok(client)
    }
}

/// Zero-exposure SealMux MCP Server exposing capability-scoped tools and resources.
#[derive(Clone)]
pub struct SealMuxMcpServer {
    ctx: Arc<McpAppContext>,
    stdio_agent: Option<AuthenticatedAgent>,
    tool_router: ToolRouter<Self>,
}

/// Parameters for `smx_list_handles`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ListHandlesParams {
    /// Optional credential kind filter (`api_key`, `oauth2`, `mail_account`, `web_session`, etc.).
    pub kind: Option<String>,
    /// Optional tag filter.
    pub tag: Option<String>,
}

/// Parameters for `smx_http_request`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct HttpRequestParams {
    /// HTTP method: `GET`, `POST`, `PUT`, `PATCH`, or `DELETE`.
    pub method: String,
    /// Full target URL (`http://` or `https://`).
    pub url: String,
    /// Optional request headers (may contain `{{smx:<handle>}}` placeholders).
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Optional UTF-8 request body (may contain `{{smx:<handle>}}` placeholders).
    pub body: Option<String>,
    /// Optional request timeout in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Maximum response body bytes to return (default 32768).
    pub max_body_bytes: Option<usize>,
    /// Return only this part of a JSON response, as an RFC 6901 pointer (e.g. `/data/0/id`).
    pub json_pointer: Option<String>,
}

/// Parameters for `smx_oauth_request`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct OAuthRequestParams {
    /// Vault handle of an `oauth2` credential.
    pub handle: String,
    /// HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`).
    pub method: String,
    /// Full target URL.
    pub url: String,
    /// Optional extra headers (`Authorization: Bearer ...` is injected automatically).
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Optional UTF-8 request body.
    pub body: Option<String>,
    /// Maximum response body bytes to return (default 32768).
    pub max_body_bytes: Option<usize>,
    /// Return only this part of a JSON response, as an RFC 6901 pointer (e.g. `/data/0/id`).
    pub json_pointer: Option<String>,
}

/// Parameters for `smx_mail_list`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct MailListParams {
    /// Mail account handle.
    pub handle: String,
    /// Mailbox folder (defaults to `INBOX`).
    pub folder: Option<String>,
    /// Optional substring query.
    pub query: Option<String>,
    /// Maximum messages to list.
    pub limit: Option<usize>,
}

/// Parameters for `smx_mail_read`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct MailReadParams {
    /// Mail account handle.
    pub handle: String,
    /// Message UID.
    pub uid: String,
    /// Mailbox folder (defaults to `INBOX`).
    pub folder: Option<String>,
}

/// Parameters for `smx_mail_send`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct MailSendParams {
    /// Mail account handle.
    pub handle: String,
    /// Recipient email addresses.
    pub to: Vec<String>,
    /// Email subject.
    pub subject: String,
    /// Email plaintext body.
    pub body: String,
}

/// Parameters for `smx_mail_extract_otp`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct MailExtractOtpParams {
    /// Mail account handle.
    pub handle: String,
    /// Optional sender substring filter.
    pub sender_contains: Option<String>,
    /// Optional subject substring filter.
    pub subject_contains: Option<String>,
    /// Maximum message age in seconds.
    pub max_age_secs: Option<i64>,
}

/// Parameters for `smx_browser_action`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct BrowserToolParams {
    /// Web session credential handle.
    pub handle: String,
    /// Action: `navigate`, `extract_text`, `click`, `fill`, `eval_selector`, or `screenshot`.
    pub action: String,
    /// Target URL (validated against `allowed_domains`).
    pub url: Option<String>,
    /// Optional CSS selector.
    pub selector: Option<String>,
    /// Optional fill value.
    pub value: Option<String>,
    /// Automatically execute non-LLM recipe self-healing if logged out (defaults to `true`).
    pub auto_heal: Option<bool>,
}

/// Parameters for `smx_session_health`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SessionHealthParams {
    /// Optional credential handle filter.
    pub handle: Option<String>,
}

/// Parameters for `smx_list_providers`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ListProvidersParams {
    /// Service name or keyword (e.g. `stripe`, `vector database`).
    #[serde(default)]
    pub query: Option<String>,
    /// Exact category (e.g. `ai`); call without filters to see the categories.
    #[serde(default)]
    pub category: Option<String>,
}

/// Parameters for `smx_suggest_setup`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SuggestSetupParams {
    /// Plain-text description of what service or API you need (e.g. `"open GitHub PRs"` or Turkish).
    pub need: String,
    /// Optional target shell (`powershell`, `bash`, `zsh`, `fish`).
    #[serde(default)]
    pub shell: Option<String>,
}

/// Parameters for `smx_get_provider`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetProviderParams {
    /// Provider ID, alias, or search phrase (e.g. `stripe`, `gemini`, `jira`).
    pub id_or_query: String,
}

/// One non-secret provider recipe researched from official documentation.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderProposalParams {
    /// One YAML recipe containing provider identity, exact hosts or templates, explicit header
    /// rules, and verification status and sources. Never include keys, tokens, or passwords.
    pub yaml: String,
}

/// Parameters for `smx_get_command_reference`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetCommandReferenceParams {
    /// Optional CLI subcommand name/path (e.g. `"add"`, `"login"`, `"providers show"`). Omit for the command index.
    #[serde(default)]
    pub command: Option<String>,
}

/// Parameters for `smx_explain_error`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExplainErrorParams {
    /// Error code (`SMX-E0006`) or error message text to explain.
    pub code_or_message: String,
}

/// Parameters for `smx_diagnose`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct DiagnoseParams {}

/// Parameters for `smx_ssh_exec`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SshExecParams {
    /// Handle of an `ssh_server` entry.
    pub handle: String,
    /// Shell command line. Never put a placeholder or a secret here.
    pub command: String,
    /// Text for the command's standard input (max 1 MiB). Write a file with `cat > /path`.
    #[serde(default)]
    pub stdin: Option<String>,
    /// Environment variable name to one placeholder, e.g. `{"PGPASSWORD": "{{smx:my_db.password}}"}`.
    #[serde(default)]
    pub secret_env: BTreeMap<String, String>,
    /// Run as root. Defaults to true when the entry allows `sudo`.
    #[serde(default)]
    pub as_root: Option<bool>,
    /// Seconds to wait (default 60, max 600).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Parameters for `smx_organize`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct OrganizeParams {
    /// Current handle of an entry tagged `auto_named`.
    pub handle: String,
    /// Better, unused handle (lowercase letters, digits, `_`).
    #[serde(default)]
    pub new_handle: Option<String>,
    /// Short non-secret description, at most 200 characters.
    #[serde(default)]
    pub description: Option<String>,
}

/// Parameters for `smx_request_access`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RequestAccessParams {
    /// Handle of an existing entry.
    pub handle: String,
    /// Why the access is needed. The user reads this.
    pub purpose: String,
    /// Exact hosts where a personal record (`kv_bundle`) should be usable.
    #[serde(default)]
    pub domains: Vec<String>,
    /// `ssh_server` handles whose commands should be able to use the entry through `secret_env`.
    #[serde(default)]
    pub servers: Vec<String>,
}

/// Parameters for `smx_request_credential`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RequestCredentialParams {
    /// Target provider identifier (`github`, `openai`, `google`, or custom domain label). Use `ssh`
    /// for a server login and `record` for personal data or any secret without a provider.
    pub provider: String,
    /// Human-readable explanation of why this credential is needed.
    pub purpose: String,
    /// Optional preferred credential handle (`github_personal`, etc.).
    pub handle: Option<String>,
    /// Optional explicit domain allowlist (defaults to provider's built-in allowed domains).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Optional OAuth scopes to request from the user. For `record`: `server:<ssh handle>` entries
    /// name the servers where it should be usable.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Parameters for `smx_request_status`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RequestStatusParams {
    /// Request ID returned by `smx_request_credential` (`req_...`).
    pub request_id: String,
}

fn unknown_handle_error_json(handle: &str, purpose_hint: Option<&str>) -> Value {
    let reg = ProviderRegistry::builtin();
    let matches = reg.suggest_by_text(handle);
    let guessed = matches.first().copied();
    let guessed_provider = guessed
        .map(|p| p.id.clone())
        .unwrap_or_else(|| "custom".to_string());
    let recommended_domains = guessed
        .map(|p| p.allowed_domains.clone())
        .unwrap_or_else(|| vec!["api.example.com".to_string()]);
    let domains_csv = recommended_domains.join(",");
    let purpose = purpose_hint
        .map(str::to_string)
        .unwrap_or_else(|| format!("Needed to use handle '{handle}'"));

    json!({
        "error": "sealmux_handle_not_found",
        "handle": handle,
        "reason": format!("credential handle '{handle}' not found"),
        "suggested_fix": {
            "guessed_provider": guessed_provider,
            "recommended_domains": recommended_domains,
            "next_tool_call": {
                "tool": "smx_request_credential",
                "arguments": {
                    "provider": guessed_provider,
                    "handle": handle,
                    "domains": recommended_domains,
                    "purpose": purpose,
                }
            },
            "cli_command": format!("sealmux add {handle} --domains {domains_csv}"),
            "hint": "Call smx_request_credential so the local user can securely store this key via `sealmux approve <request_id>` or Control Center without pasting secrets in chat."
        }
    })
}

#[derive(Debug, Serialize)]
struct HandleSummaryOut {
    handle: String,
    kind: String,
    allowed_domains: Vec<String>,
    session_status: Option<String>,
    expires_at: Option<String>,
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fields: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    allowed_servers: Vec<String>,
}

#[tool_router]
impl SealMuxMcpServer {
    /// Construct a server instance (`stdio_agent` is provided only for `stdio` sessions; HTTP
    /// requests extract their verified [`AuthenticatedAgent`] from HTTP request extensions).
    pub fn new(ctx: Arc<McpAppContext>, stdio_agent: Option<AuthenticatedAgent>) -> Self {
        Self {
            ctx,
            stdio_agent,
            tool_router: Self::tool_router(),
        }
    }

    fn resolve_agent(
        &self,
        req_ctx: &RequestContext<RoleServer>,
    ) -> std::result::Result<AuthenticatedAgent, ErrorData> {
        if let Some(parts) = req_ctx.extensions.get::<http::request::Parts>()
            && let Some(agent) = parts.extensions.get::<AuthenticatedAgent>()
        {
            return Ok(agent.clone());
        }
        if let Some(agent) = &self.stdio_agent {
            return Ok(agent.clone());
        }
        Err(ErrorData::invalid_request(
            "missing authenticated SealMux agent identity",
            None,
        ))
    }

    fn authorize_tool(
        &self,
        req_ctx: &RequestContext<RoleServer>,
        tool_name: &str,
        handle: Option<&str>,
    ) -> std::result::Result<AuthenticatedAgent, ErrorData> {
        // Without a current kill-switch and secret list no tool may run.
        sealmux_policy::sync_external_vault_changes(
            self.ctx.vault.as_ref(),
            &self.ctx.kill_switch,
            &self.ctx.dlp,
        )
        .map_err(|e| {
            ErrorData::internal_error(format!("vault state could not be verified: {e}"), None)
        })?;

        if self.ctx.kill_switch.is_active() {
            self.audit(
                "mcp",
                tool_name,
                handle.map(str::to_string),
                None,
                AuditDecision::Deny,
                "SEALMUX_KILL_SWITCH_ACTIVE",
            );
            return Err(ErrorData::invalid_request(
                "SEALMUX_KILL_SWITCH_ACTIVE: emergency kill-switch is engaged",
                Some(json!({ "code": "SEALMUX_KILL_SWITCH_ACTIVE" })),
            ));
        }

        let agent = self.resolve_agent(req_ctx)?;
        if let Err(err) = agent.allows_tool(tool_name) {
            self.audit(
                &agent.record.agent_name,
                tool_name,
                handle.map(str::to_string),
                None,
                AuditDecision::Deny,
                err.to_string(),
            );
            return Err(ErrorData::invalid_request(err.to_string(), None));
        }

        if let Some(h) = handle
            && let Err(err) = agent.allows_handle(h)
        {
            self.audit(
                &agent.record.agent_name,
                tool_name,
                Some(h.to_string()),
                None,
                AuditDecision::Deny,
                err.to_string(),
            );
            return Err(ErrorData::invalid_request(err.to_string(), None));
        }

        Ok(agent)
    }

    fn audit(
        &self,
        agent_name: &str,
        action: &str,
        handle: Option<String>,
        target_host: Option<String>,
        decision: AuditDecision,
        reason: impl Into<String>,
    ) {
        let _ = self.ctx.vault.append_audit(NewAuditEvent {
            agent_name: agent_name.to_string(),
            action: action.to_string(),
            handle,
            target_host,
            decision,
            reason: reason.into(),
        });
    }

    fn scrub_error_text(&self, raw: &str) -> String {
        self.ctx.dlp.scrub_text(raw).0
    }

    fn scrubbed_tool_error_text(&self, raw: &str) -> CallToolResult {
        CallToolResult::error(vec![ContentBlock::text(self.scrub_error_text(raw))])
    }

    fn scrubbed_tool_error(&self, val: Value) -> CallToolResult {
        let serialized = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string());
        CallToolResult::error(vec![ContentBlock::text(self.scrub_error_text(&serialized))])
    }

    fn scrubbed_internal_error(&self, raw: &str) -> ErrorData {
        ErrorData::internal_error(self.scrub_error_text(raw), None)
    }

    fn scrubbed_invalid_params(&self, raw: &str) -> ErrorData {
        ErrorData::invalid_params(self.scrub_error_text(raw), None)
    }

    fn scrubbed_json_result(&self, val: serde_json::Value) -> CallToolResult {
        scrub_json(&self.ctx.dlp, &val)
    }

    /// Scrub, shape, and audit an upstream response for the model.
    #[allow(clippy::too_many_arguments)]
    async fn finish_http_response(
        &self,
        resp: reqwest::Response,
        agent: &AuthenticatedAgent,
        tool: &str,
        handle: Option<String>,
        target_host: String,
        json_pointer: Option<&str>,
        max_body_bytes: Option<usize>,
    ) -> CallToolResult {
        let status = resp.status().as_u16();
        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        let mut report = sealmux_policy::ScrubReport::default();
        for (name, value) in resp.headers() {
            if NOISE_HEADERS.contains(&name.as_str()) {
                continue;
            }
            let value = if name == reqwest::header::SET_COOKIE {
                // Session cookies are credentials too.
                "[SEALMUX_REDACTED:set-cookie]".to_string()
            } else {
                let (scrubbed, rep) = self.ctx.dlp.scrub_bytes(value.as_bytes());
                report.merge(rep);
                String::from_utf8_lossy(&scrubbed).into_owned()
            };
            headers
                .entry(name.to_string())
                .and_modify(|all| {
                    all.push_str(", ");
                    all.push_str(&value);
                })
                .or_insert(value);
        }

        let body = match read_bounded_reqwest_text(resp, MAX_BODY_BYTES).await {
            Ok(text) => text,
            Err(reason) => {
                self.audit(
                    &agent.record.agent_name,
                    tool,
                    handle,
                    Some(target_host),
                    AuditDecision::Error,
                    &reason,
                );
                return self.scrubbed_tool_error(json!({
                    "error": "sealmux_response_too_large",
                    "reason": reason,
                }));
            }
        };
        let (body, body_report) = self.ctx.dlp.scrub_text(&body);
        report.merge(body_report);

        self.audit(
            &agent.record.agent_name,
            tool,
            handle,
            Some(target_host),
            if report.was_scrubbed() {
                AuditDecision::Scrubbed
            } else {
                AuditDecision::Allow
            },
            format!("status={status} scrubbed={}", report.total_redactions),
        );

        let max_bytes = max_body_bytes
            .unwrap_or(DEFAULT_MODEL_BODY_BYTES)
            .min(MAX_BODY_BYTES);
        let mut out = shape_body(body, json_pointer, max_bytes);
        out["status"] = json!(status);
        out["headers"] = json!(headers);
        out["scrubbed_count"] = json!(report.total_redactions);
        CallToolResult::structured(out)
    }

    /// List accessible credential handles and non-secret metadata (zero secret values).
    #[tool(
        description = "List credential handles, kinds, allowed domains, record field names, allowed servers and session statuses without exposing any secret values"
    )]
    pub async fn smx_list_handles(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<ListHandlesParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_list_handles", None)?;
        let creds = self
            .ctx
            .vault
            .list_credentials()
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        let sessions = self
            .ctx
            .vault
            .list_sessions()
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        let sess_map: HashMap<String, (SessionStatus, Option<String>)> = sessions
            .into_iter()
            .map(|(_, _, s)| (s.credential_id, (s.status, s.expires_at)))
            .collect();

        let servers: HashMap<String, String> = creds
            .iter()
            .filter(|c| {
                c.kind == CredentialKind::SshServer && agent.allows_handle(&c.handle).is_ok()
            })
            .map(|c| (c.id.clone(), c.handle.clone()))
            .collect();

        let mut items = Vec::new();
        for c in creds {
            if agent.allows_handle(&c.handle).is_err() {
                continue;
            }
            if let Some(ref k) = params.kind
                && !c.kind.as_str().eq_ignore_ascii_case(k.trim())
            {
                continue;
            }
            if let Some(ref t) = params.tag
                && !c.tags.iter().any(|tag| tag == t)
            {
                continue;
            }
            let (session_status, expires_at) = match sess_map.get(&c.id) {
                Some((st, exp)) => (Some(st.as_str().to_string()), exp.clone()),
                None => (None, None),
            };
            let fields = if c.kind == CredentialKind::KvBundle {
                let stored = self
                    .ctx
                    .vault
                    .get_credential_by_id(&c.id)
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                match stored.as_ref().map(|s| s.payload()) {
                    Some(CredentialPayload::KvBundle { fields }) => {
                        fields.keys().cloned().collect()
                    }
                    _ => Vec::new(),
                }
            } else {
                Vec::new()
            };
            items.push(HandleSummaryOut {
                // Provider entries keep an account name or email here, which agents do not need.
                description: c.account_label.filter(|_| {
                    matches!(c.kind, CredentialKind::KvBundle | CredentialKind::SshServer)
                }),
                fields,
                allowed_servers: c
                    .injection_policy
                    .allowed_servers
                    .iter()
                    .filter_map(|id| servers.get(id).cloned())
                    .collect(),
                handle: c.handle,
                kind: c.kind.as_str().to_string(),
                allowed_domains: c.allowed_domains,
                session_status,
                expires_at,
                tags: c.tags,
            });
        }

        self.audit(
            &agent.record.agent_name,
            "smx_list_handles",
            None,
            None,
            AuditDecision::Allow,
            format!("returned {} handle(s)", items.len()),
        );
        Ok(self.scrubbed_json_result(json!({ "handles": items })))
    }

    /// Execute an outbound HTTP request with Domain-Locked placeholder injection and response DLP scrubbing.
    #[tool(
        description = "Execute an HTTP request resolving {{smx:<handle>}} placeholders strictly after Domain-Lock + SSRF checks and DLP-scrubbing responses"
    )]
    pub async fn smx_http_request(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<HttpRequestParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_http_request", None)?;

        let method =
            reqwest::Method::from_bytes(params.method.trim().to_ascii_uppercase().as_bytes())
                .map_err(|_| ErrorData::invalid_params("unsupported HTTP method", None))?;

        let mut located_refs = extract_url_placeholder_locations(&params.url);
        for (k, v) in &params.headers {
            for r in extract_placeholders(v) {
                located_refs.push((PlaceholderLocation::Header { name: k.clone() }, r));
            }
        }
        if let Some(ref body) = params.body {
            for r in extract_placeholders(body) {
                located_refs.push((PlaceholderLocation::Body, r));
            }
        }

        let mut unique_handles = BTreeSet::new();
        for (_, r) in &located_refs {
            unique_handles.insert(r.handle.clone());
        }

        let parsed_url = url::Url::parse(&params.url)
            .map_err(|e| ErrorData::invalid_params(format!("invalid URL: {e}"), None))?;
        let host = parsed_url
            .host_str()
            .and_then(|h| sealmux_policy::normalize_host(h).ok())
            .ok_or_else(|| ErrorData::invalid_params("URL has no valid host", None))?;
        let target_host = Some(host.clone());

        // Enforce SSRF guard even for credential-less requests
        if let Some(reason) = ssrf_block_reason(&host, self.ctx.policy.allow_loopback_for_tests) {
            self.audit(
                &agent.record.agent_name,
                "smx_http_request",
                unique_handles.iter().next().cloned(),
                target_host,
                AuditDecision::Deny,
                reason,
            );
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                json!({ "error": "sealmux_policy_denied", "reason": reason }).to_string(),
            )]));
        }

        let mut resolved = HashMap::new();
        for handle in &unique_handles {
            if let Err(err) = agent.allows_handle(handle) {
                self.audit(
                    &agent.record.agent_name,
                    "smx_http_request",
                    Some(handle.clone()),
                    target_host.clone(),
                    AuditDecision::Deny,
                    err.to_string(),
                );
                return Ok(CallToolResult::error(vec![ContentBlock::text(
                    json!({ "error": "sealmux_policy_denied", "handle": handle, "reason": err.to_string() })
                        .to_string(),
                )]));
            }

            let cred = match self.ctx.vault.get_credential_by_handle(handle) {
                Ok(Some(c)) => c,
                Ok(None) => {
                    let reason = format!("credential handle '{handle}' not found");
                    self.audit(
                        &agent.record.agent_name,
                        "smx_http_request",
                        Some(handle.clone()),
                        target_host.clone(),
                        AuditDecision::Deny,
                        &reason,
                    );
                    return Ok(CallToolResult::error(vec![ContentBlock::text(
                        unknown_handle_error_json(handle, None).to_string(),
                    )]));
                }
                Err(e) => return Err(ErrorData::internal_error(e.to_string(), None)),
            };

            if let Err(err) = self.ctx.policy.evaluate_url(
                handle,
                &params.url,
                method.as_str(),
                &cred.meta.allowed_domains,
                &cred.meta.injection_policy,
            ) {
                let reason = err.to_string();
                self.audit(
                    &agent.record.agent_name,
                    "smx_http_request",
                    Some(handle.clone()),
                    target_host.clone(),
                    AuditDecision::Deny,
                    &reason,
                );
                return Ok(CallToolResult::error(vec![ContentBlock::text(
                    json!({ "error": "sealmux_policy_denied", "handle": handle, "reason": reason })
                        .to_string(),
                )]));
            }

            resolved.insert(handle.clone(), cred);
        }

        let mut allowed_url_handles = HashSet::new();
        let mut allowed_body_handles = HashSet::new();
        let mut allowed_header_handles: HashMap<String, HashSet<String>> = HashMap::new();
        for (loc, pref) in &located_refs {
            if let Some(cred) = resolved.get(&pref.handle) {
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
                    self.audit(
                        &agent.record.agent_name,
                        "smx_http_request",
                        Some(pref.handle.clone()),
                        target_host.clone(),
                        AuditDecision::Deny,
                        &reason,
                    );
                    return Ok(self.scrubbed_tool_error(json!({
                        "error": "sealmux_policy_denied",
                        "handle": pref.handle,
                        "reason": reason,
                    })));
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
                let cred = resolved
                    .get(handle)
                    .ok_or_else(|| PolicyError::Credential(format!("missing handle '{handle}'")))?;
                cred.payload().resolve_field(field).ok_or_else(|| {
                    PolicyError::Credential(format!(
                        "handle '{handle}' has no field '{}'",
                        field.unwrap_or("default")
                    ))
                })
            };

        let final_url = substitute_placeholders(&params.url, resolve_fn)
            .map_err(|e| self.scrubbed_invalid_params(&e.to_string()))?;

        let final_parsed = url::Url::parse(final_url.as_str())
            .map_err(|e| self.scrubbed_invalid_params(&format!("invalid substituted URL: {e}")))?;
        let final_host = final_parsed
            .host_str()
            .and_then(|h| sealmux_policy::normalize_host(h).ok());
        if final_host != target_host {
            let reason = "URL host changed after placeholder substitution".to_string();
            self.audit(
                &agent.record.agent_name,
                "smx_http_request",
                unique_handles.iter().next().cloned(),
                final_host,
                AuditDecision::Deny,
                &reason,
            );
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                json!({ "error": "sealmux_policy_denied", "reason": reason }).to_string(),
            )]));
        }

        if !self.ctx.policy.allow_loopback_for_tests {
            let port = final_parsed.port_or_known_default().unwrap_or(443);
            if let Err(err) = sealmux_policy::validate_resolved_ips(&host, port, false).await {
                let reason = err.to_string();
                self.audit(
                    &agent.record.agent_name,
                    "smx_http_request",
                    unique_handles.iter().next().cloned(),
                    target_host,
                    AuditDecision::Deny,
                    &reason,
                );
                return Ok(CallToolResult::error(vec![ContentBlock::text(
                    json!({ "error": "sealmux_policy_denied", "reason": reason }).to_string(),
                )]));
            }
        }

        let url_out_dlp = self
            .ctx
            .dlp
            .scan_outbound(final_url.as_bytes(), &allowed_url_handles);
        if url_out_dlp.was_scrubbed() {
            let reason = format!(
                "outbound DLP blocked secret material in URL for handle(s) {:?}",
                url_out_dlp.handles.keys().collect::<Vec<_>>()
            );
            self.audit(
                &agent.record.agent_name,
                "smx_http_request",
                url_out_dlp.handles.keys().next().cloned(),
                target_host,
                AuditDecision::Deny,
                &reason,
            );
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                json!({ "error": "sealmux_outbound_dlp_blocked", "reason": reason }).to_string(),
            )]));
        }

        let mut req_builder = self.ctx.http.request(method, final_url.as_str());
        if let Some(ms) = params.timeout_ms {
            req_builder = req_builder.timeout(Duration::from_millis(ms.clamp(100, 120_000)));
        }

        let empty_allowed = HashSet::new();
        for (k, v) in &params.headers {
            let name_dlp = self.ctx.dlp.scan_outbound(k.as_bytes(), &empty_allowed);
            if name_dlp.was_scrubbed() {
                let reason = format!(
                    "outbound DLP blocked secret material in header name for handle(s) {:?}",
                    name_dlp.handles.keys().collect::<Vec<_>>()
                );
                self.audit(
                    &agent.record.agent_name,
                    "smx_http_request",
                    name_dlp.handles.keys().next().cloned(),
                    target_host,
                    AuditDecision::Deny,
                    &reason,
                );
                return Ok(self.scrubbed_tool_error(json!({
                    "error": "sealmux_outbound_dlp_blocked",
                    "reason": reason,
                })));
            }
            let substituted = substitute_placeholders(v, resolve_fn)
                .map_err(|e| self.scrubbed_invalid_params(&e.to_string()))?;
            let allowed_for_hdr = allowed_header_handles
                .get(&k.to_ascii_lowercase())
                .unwrap_or(&empty_allowed);
            let hdr_dlp = self
                .ctx
                .dlp
                .scan_outbound(substituted.as_bytes(), allowed_for_hdr);
            if hdr_dlp.was_scrubbed() {
                let reason = format!(
                    "outbound DLP blocked secret material in header '{}' for handle(s) {:?}",
                    k,
                    hdr_dlp.handles.keys().collect::<Vec<_>>()
                );
                self.audit(
                    &agent.record.agent_name,
                    "smx_http_request",
                    hdr_dlp.handles.keys().next().cloned(),
                    target_host,
                    AuditDecision::Deny,
                    &reason,
                );
                return Ok(self.scrubbed_tool_error(json!({
                    "error": "sealmux_outbound_dlp_blocked",
                    "reason": reason,
                })));
            }
            req_builder = req_builder.header(k.as_str(), substituted.as_str());
        }

        if let Some(ref b) = params.body {
            let substituted = substitute_placeholders(b, resolve_fn)
                .map_err(|e| self.scrubbed_invalid_params(&e.to_string()))?;
            let body_out_dlp = self
                .ctx
                .dlp
                .scan_outbound(substituted.as_bytes(), &allowed_body_handles);
            if body_out_dlp.was_scrubbed() {
                let reason = format!(
                    "outbound DLP blocked secret material in request body for handle(s) {:?}",
                    body_out_dlp.handles.keys().collect::<Vec<_>>()
                );
                self.audit(
                    &agent.record.agent_name,
                    "smx_http_request",
                    body_out_dlp.handles.keys().next().cloned(),
                    target_host,
                    AuditDecision::Deny,
                    &reason,
                );
                return Ok(self.scrubbed_tool_error(json!({
                    "error": "sealmux_outbound_dlp_blocked",
                    "reason": reason,
                })));
            }
            req_builder = req_builder.body(substituted.to_string());
        }

        let resp = req_builder
            .send()
            .await
            .map_err(|e| self.scrubbed_internal_error(&describe_send_error(&e)))?;

        let handles = (!unique_handles.is_empty())
            .then(|| unique_handles.into_iter().collect::<Vec<_>>().join(","));
        Ok(self
            .finish_http_response(
                resp,
                &agent,
                "smx_http_request",
                handles,
                host,
                params.json_pointer.as_deref(),
                params.max_body_bytes,
            )
            .await)
    }

    /// Execute an OAuth-authenticated HTTP request using a managed `oauth2` handle.
    #[tool(
        description = "Execute an HTTP request authenticated with a managed OAuth 2.0/2.1 handle (automatically refreshing via single-flight lock when near expiry)"
    )]
    pub async fn smx_oauth_request(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<OAuthRequestParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_oauth_request", Some(&params.handle))?;

        let Some(cred) = self
            .ctx
            .vault
            .get_credential_by_handle(&params.handle)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?
        else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                unknown_handle_error_json(&params.handle, Some("OAuth HTTP API request"))
                    .to_string(),
            )]));
        };

        let target = match self.ctx.policy.evaluate_url(
            &params.handle,
            &params.url,
            &params.method,
            &cred.meta.allowed_domains,
            &cred.meta.injection_policy,
        ) {
            Ok(v) => v,
            Err(err) => {
                self.audit(
                    &agent.record.agent_name,
                    "smx_oauth_request",
                    Some(params.handle.clone()),
                    url::Url::parse(&params.url)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_string)),
                    AuditDecision::Deny,
                    err.to_string(),
                );
                return Ok(CallToolResult::error(vec![ContentBlock::text(
                    json!({ "error": "sealmux_policy_denied", "handle": params.handle, "reason": err.to_string() })
                        .to_string(),
                )]));
            }
        };

        if !self.ctx.policy.allow_loopback_for_tests {
            let port = url::Url::parse(&params.url)
                .ok()
                .and_then(|u| u.port_or_known_default())
                .unwrap_or(443);
            if let Err(err) =
                sealmux_policy::validate_resolved_ips(&target.normalized_host, port, false).await
            {
                let reason = err.to_string();
                self.audit(
                    &agent.record.agent_name,
                    "smx_oauth_request",
                    Some(params.handle.clone()),
                    Some(target.normalized_host),
                    AuditDecision::Deny,
                    &reason,
                );
                return Ok(CallToolResult::error(vec![ContentBlock::text(
                    json!({ "error": "sealmux_policy_denied", "handle": params.handle, "reason": reason })
                        .to_string(),
                )]));
            }
        }

        let empty_allowed = HashSet::new();
        let mut has_placeholder = !extract_placeholders(&params.url).is_empty();
        if !has_placeholder {
            for (k, v) in &params.headers {
                if !extract_placeholders(k).is_empty() || !extract_placeholders(v).is_empty() {
                    has_placeholder = true;
                    break;
                }
            }
        }
        if !has_placeholder
            && let Some(ref b) = params.body
            && !extract_placeholders(b).is_empty()
        {
            has_placeholder = true;
        }
        if has_placeholder {
            let reason = "placeholder tokens are not permitted inside smx_oauth_request URL, headers, or body".to_string();
            self.audit(
                &agent.record.agent_name,
                "smx_oauth_request",
                Some(params.handle.clone()),
                Some(target.normalized_host),
                AuditDecision::Deny,
                &reason,
            );
            return Ok(self.scrubbed_tool_error(json!({
                "error": "sealmux_outbound_dlp_blocked",
                "handle": params.handle,
                "reason": reason,
            })));
        }

        let url_dlp = self
            .ctx
            .dlp
            .scan_outbound(params.url.as_bytes(), &empty_allowed);
        if url_dlp.was_scrubbed() {
            let reason = format!(
                "outbound DLP blocked secret material in OAuth request URL for handle(s) {:?}",
                url_dlp.handles.keys().collect::<Vec<_>>()
            );
            self.audit(
                &agent.record.agent_name,
                "smx_oauth_request",
                url_dlp.handles.keys().next().cloned(),
                Some(target.normalized_host),
                AuditDecision::Deny,
                &reason,
            );
            return Ok(self.scrubbed_tool_error(json!({
                "error": "sealmux_outbound_dlp_blocked",
                "handle": params.handle,
                "reason": reason,
            })));
        }

        for (k, v) in &params.headers {
            let k_dlp = self.ctx.dlp.scan_outbound(k.as_bytes(), &empty_allowed);
            let v_dlp = self.ctx.dlp.scan_outbound(v.as_bytes(), &empty_allowed);
            if k_dlp.was_scrubbed() || v_dlp.was_scrubbed() {
                let leak_handle = k_dlp
                    .handles
                    .keys()
                    .chain(v_dlp.handles.keys())
                    .next()
                    .cloned();
                let reason =
                    format!("outbound DLP blocked secret material in OAuth request header '{k}'");
                self.audit(
                    &agent.record.agent_name,
                    "smx_oauth_request",
                    leak_handle,
                    Some(target.normalized_host),
                    AuditDecision::Deny,
                    &reason,
                );
                return Ok(self.scrubbed_tool_error(json!({
                    "error": "sealmux_outbound_dlp_blocked",
                    "handle": params.handle,
                    "reason": reason,
                })));
            }
        }

        if let Some(ref b) = params.body {
            let body_dlp = self.ctx.dlp.scan_outbound(b.as_bytes(), &empty_allowed);
            if body_dlp.was_scrubbed() {
                let reason = format!(
                    "outbound DLP blocked secret material in OAuth request body for handle(s) {:?}",
                    body_dlp.handles.keys().collect::<Vec<_>>()
                );
                self.audit(
                    &agent.record.agent_name,
                    "smx_oauth_request",
                    body_dlp.handles.keys().next().cloned(),
                    Some(target.normalized_host),
                    AuditDecision::Deny,
                    &reason,
                );
                return Ok(self.scrubbed_tool_error(json!({
                    "error": "sealmux_outbound_dlp_blocked",
                    "handle": params.handle,
                    "reason": reason,
                })));
            }
        }

        let access_token = match self
            .ctx
            .oauth
            .ensure_fresh_access_token(&params.handle, false)
            .await
        {
            Ok(t) => t,
            Err(e) => {
                return Ok(self.scrubbed_tool_error(json!({
                    "error": "oauth_refresh_failed",
                    "handle": params.handle,
                    "reason": e.to_string(),
                })));
            }
        };

        let method =
            reqwest::Method::from_bytes(params.method.trim().to_ascii_uppercase().as_bytes())
                .map_err(|_| ErrorData::invalid_params("unsupported HTTP method", None))?;
        let mut builder = self
            .ctx
            .http
            .request(method, &params.url)
            .header("Authorization", format!("Bearer {}", access_token.as_str()));

        for (k, v) in &params.headers {
            if !k.eq_ignore_ascii_case("authorization") {
                builder = builder.header(k.as_str(), v.as_str());
            }
        }
        if let Some(ref b) = params.body {
            builder = builder.body(b.clone());
        }

        let resp = builder
            .send()
            .await
            .map_err(|e| self.scrubbed_internal_error(&describe_send_error(&e)))?;

        Ok(self
            .finish_http_response(
                resp,
                &agent,
                "smx_oauth_request",
                Some(params.handle),
                target.normalized_host,
                params.json_pointer.as_deref(),
                params.max_body_bytes,
            )
            .await)
    }

    /// List email message summaries for a managed `mail_account` handle (DLP-scrubbed).
    #[tool(
        description = "List recent emails for a mail_account handle without exposing IMAP/SMTP credentials or OAuth tokens"
    )]
    pub async fn smx_mail_list(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<MailListParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_mail_list", Some(&params.handle))?;
        match self
            .ctx
            .mail
            .list_messages(
                &agent.record.agent_name,
                &params.handle,
                params.folder.as_deref(),
                params.query.as_deref(),
                params.limit,
            )
            .await
        {
            Ok(messages) => Ok(self.scrubbed_json_result(json!({ "messages": messages }))),
            Err(e) => Ok(self.scrubbed_tool_error_text(&e.to_string())),
        }
    }

    /// Read a specific email by UID for a managed `mail_account` handle (DLP-scrubbed).
    #[tool(
        description = "Read an email message by UID for a mail_account handle without exposing credentials"
    )]
    pub async fn smx_mail_read(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<MailReadParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_mail_read", Some(&params.handle))?;
        match self
            .ctx
            .mail
            .read_message(
                &agent.record.agent_name,
                &params.handle,
                &params.uid,
                params.folder.as_deref(),
            )
            .await
        {
            Ok(mut msg) => {
                // The text part already carries the content; markup only costs tokens.
                if !msg.text_body.trim().is_empty() {
                    msg.html_body = None;
                }
                let text = shape_body(
                    std::mem::take(&mut msg.text_body),
                    None,
                    DEFAULT_MODEL_BODY_BYTES,
                );
                let mut out = serde_json::to_value(msg).unwrap_or_default();
                out["text_body"] = text["body"].clone();
                if text["body_truncated"] == true {
                    out["text_truncated"] = json!(true);
                    out["text_total_bytes"] = text["body_total_bytes"].clone();
                }
                Ok(self.scrubbed_json_result(out))
            }
            Err(e) => Ok(self.scrubbed_tool_error_text(&e.to_string())),
        }
    }

    /// Send an email via a managed `mail_account` handle (strictly gated by `approval_tier`).
    #[tool(
        description = "Send an email through a managed mail_account handle (subject to credential approval_tier policy)"
    )]
    pub async fn smx_mail_send(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<MailSendParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_mail_send", Some(&params.handle))?;
        match self
            .ctx
            .mail
            .send_message(
                &agent.record.agent_name,
                &params.handle,
                &params.to,
                &params.subject,
                &params.body,
            )
            .await
        {
            Ok(()) => Ok(CallToolResult::structured(json!({ "sent": true }))),
            Err(e) => Ok(self.scrubbed_tool_error_text(&e.to_string())),
        }
    }

    /// Extract a recent verification OTP code or magic link without exposing credentials or unrelated mail.
    #[tool(
        description = "Extract a 4-8 digit OTP code or verification link from recent emails matching optional sender/subject filters"
    )]
    pub async fn smx_mail_extract_otp(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<MailExtractOtpParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_mail_extract_otp", Some(&params.handle))?;
        match self
            .ctx
            .mail
            .extract_verification_code(
                &agent.record.agent_name,
                &params.handle,
                params.sender_contains.as_deref(),
                params.subject_contains.as_deref(),
                params.max_age_secs,
            )
            .await
        {
            Ok(res) => Ok(self.scrubbed_json_result(serde_json::to_value(res).unwrap_or_default())),
            Err(e) => Ok(self.scrubbed_tool_error_text(&e.to_string())),
        }
    }

    /// Execute an authenticated browser action inside the isolated Playwright sidecar.
    #[tool(
        description = "Run a browser action (navigate, extract_text, click, fill, eval_selector, screenshot) using a persistent encrypted web session with zero-LLM auto-healing"
    )]
    pub async fn smx_browser_action(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<BrowserToolParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_browser_action", Some(&params.handle))?;
        let action_params = BrowserActionParams {
            action_type: params.action,
            url: params.url,
            selector: params.selector,
            value: params.value,
        };
        match self
            .ctx
            .browser
            .exec_action(
                &agent.record.agent_name,
                &params.handle,
                action_params,
                params.auto_heal.unwrap_or(true),
            )
            .await
        {
            Ok(outcome) => {
                let (shaped, screenshot) =
                    shape_browser_outcome(serde_json::to_value(outcome).unwrap_or_default());
                let mut result = self.scrubbed_json_result(shaped);
                if let Some(png) = screenshot {
                    result.content.push(ContentBlock::image(png, "image/png"));
                }
                Ok(result)
            }
            Err(e) => Ok(self.scrubbed_tool_error_text(&e.to_string())),
        }
    }

    /// Report session health, expiry timestamps, refresh times, and human-action requirements.
    #[tool(
        description = "Inspect session health, expiry countdowns, last refresh/heartbeat timestamps, and needs_human state"
    )]
    pub async fn smx_session_health(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<SessionHealthParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent =
            self.authorize_tool(&req_ctx, "smx_session_health", params.handle.as_deref())?;

        let sessions = self
            .ctx
            .vault
            .list_sessions()
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;

        let mut out = Vec::new();
        for (handle, kind, sess) in sessions {
            if agent.allows_handle(&handle).is_err() {
                continue;
            }
            if let Some(ref filter) = params.handle
                && filter != &handle
            {
                continue;
            }
            out.push(json!({
                "handle": handle,
                "kind": kind.as_str(),
                "status": sess.status.as_str(),
                "expires_at": sess.expires_at,
                "last_refreshed_at": sess.last_refreshed_at,
                "last_heartbeat_at": sess.last_heartbeat_at,
                "heartbeat_interval_secs": sess.heartbeat_interval_secs,
                "recipe_name": sess.recipe_name,
                "needs_human": sess.status == SessionStatus::NeedsHuman,
                "last_error": sess.last_error,
            }));
        }

        self.audit(
            &agent.record.agent_name,
            "smx_session_health",
            params.handle,
            None,
            AuditDecision::Allow,
            format!("returned {} session(s)", out.len()),
        );
        Ok(self.scrubbed_json_result(json!({ "sessions": out })))
    }

    fn provider_registry(&self) -> Cow<'static, ProviderRegistry> {
        if self.ctx.providers_dir.is_dir() {
            Cow::Owned(ProviderRegistry::load(Some(&self.ctx.providers_dir)))
        } else {
            Cow::Borrowed(ProviderRegistry::builtin())
        }
    }

    /// List bundled and active local provider metadata.
    #[tool(
        description = "Find supported providers. With query or category: matches with domains. Without filters: ids and categories only. Use smx_get_provider for full details of one"
    )]
    pub async fn smx_list_providers(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<ListProvidersParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_list_providers", None)?;
        let reg = self.provider_registry();
        let query = params.query.as_deref().map(str::trim).unwrap_or_default();
        let category = params
            .category
            .as_deref()
            .map(str::trim)
            .unwrap_or_default();

        let matches: Vec<_> = if query.is_empty() {
            reg.list().collect()
        } else {
            reg.search(query)
        };
        // Search results are ranked; the tail is noise.
        let limit = if query.is_empty() { usize::MAX } else { 20 };
        let providers: Vec<Value> = matches
            .into_iter()
            .filter(|p| category.is_empty() || p.category.eq_ignore_ascii_case(category))
            .take(limit)
            .map(|p| {
                if query.is_empty() && category.is_empty() {
                    json!({ "id": p.id, "category": p.category })
                } else {
                    provider_index_row(p)
                }
            })
            .collect();

        self.audit(
            &agent.record.agent_name,
            "smx_list_providers",
            None,
            None,
            AuditDecision::Allow,
            format!("listed {} provider(s)", providers.len()),
        );
        Ok(self.scrubbed_json_result(json!({ "providers": providers })))
    }

    /// Suggest matching provider setup, recommended handle, domains, and user CLI command from a need description.
    #[tool(
        description = "Suggest matching SealMux provider setup, domains, handle name, scopes, and exact CLI command for a plain-text need"
    )]
    pub async fn smx_suggest_setup(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<SuggestSetupParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_suggest_setup", None)?;
        let shell = match params.shell.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                ShellKind::parse(raw).map_err(|e| ErrorData::invalid_params(e, None))?
            }
            _ => ShellKind::detect_default(),
        };
        let reg = self.provider_registry();
        let existing_handles: Vec<String> = self
            .ctx
            .vault
            .list_credentials()
            .unwrap_or_default()
            .into_iter()
            .map(|c| c.handle)
            .collect();
        let existing_refs: Vec<&str> = existing_handles.iter().map(String::as_str).collect();

        let howto = resolve_howto(&reg, &params.need, shell, &existing_refs);
        let suggestions: Vec<Value> = if matches!(
            howto.kind,
            "security_refusal" | "secret_exposure_recovery" | "unsupported_provider"
        ) {
            Vec::new()
        } else {
            reg.suggest_by_text(&params.need)
                .into_iter()
                .filter(|p| p.support != sealmux_policy::SupportLevel::Unsupported)
                .take(5)
                .map(|p| {
                    let rec_handle = propose_handle(&p.base_handle(), &existing_refs);
                    let cli_command = if p.kind == sealmux_core::CredentialKind::Oauth2 {
                        format!("sealmux login {} --handle {}", p.id, rec_handle)
                    } else {
                        format!("sealmux add {} --handle {}", p.id, rec_handle)
                    };
                    json!({
                        "provider_id": p.id,
                        "display_name": p.display_name,
                        "kind": p.kind.as_str(),
                        "recommended_handle": rec_handle,
                        "allowed_domains": p.allowed_domains,
                        "domain_templates": p.domain_templates,
                        "create_key_url": p.effective_create_key_url(),
                        "docs_url": p.docs_url,
                        "scope_presets": p.scope_presets,
                        "support": p.support,
                        "verification": p.verification,
                        "cli_command": cli_command,
                    })
                })
                .collect()
        };

        let mut payload = serde_json::to_value(&howto)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("suggestions".to_string(), json!(suggestions));
            obj.insert(
                "next_step".to_string(),
                json!("Never ask the user to paste secrets into chat; direct them to hidden-input `sealmux add` / `sealmux rotate` / `sealmux ui`, or call smx_request_credential."),
            );
        }

        self.audit(
            &agent.record.agent_name,
            "smx_suggest_setup",
            None,
            None,
            AuditDecision::Allow,
            format!("resolved howto kind={}", howto.kind),
        );
        Ok(self.scrubbed_json_result(payload))
    }

    /// Inspect full non-secret metadata for a specific provider by ID, alias, or search phrase.
    #[tool(
        description = "Look up full non-secret provider metadata (aliases, category, key URL, narrow domains, domain templates, inject rules, scope presets)"
    )]
    pub async fn smx_get_provider(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<GetProviderParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_get_provider", None)?;
        let reg = self.provider_registry();
        let exact = reg.resolve_id_or_alias(&params.id_or_query);
        let spec = exact.or_else(|| reg.search(&params.id_or_query).into_iter().next());

        let result = if let Some(p) = spec {
            json!({
                "found": true,
                "exact_match": exact.is_some(),
                "provider": p,
            })
        } else {
            json!({
                "found": false,
                "query": params.id_or_query,
                "hint": "Research the official API hostname and authentication and submit a non-secret recipe to smx_validate_provider_proposal.",
            })
        };

        self.audit(
            &agent.record.agent_name,
            "smx_get_provider",
            None,
            None,
            AuditDecision::Allow,
            "looked up provider metadata",
        );
        Ok(self.scrubbed_json_result(result))
    }

    #[tool(
        description = "Validate one non-secret YAML provider proposal offline. Returns findings and approval requirements without saving the proposal."
    )]
    pub async fn smx_validate_provider_proposal(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<ProviderProposalParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_validate_provider_proposal", None)?;
        self.check_proposal_input(&params.yaml)?;
        let (report, _) = validate_proposal(&params.yaml, &self.provider_registry());
        self.audit(
            &agent.record.agent_name,
            "smx_validate_provider_proposal",
            None,
            None,
            AuditDecision::Allow,
            "validated provider proposal offline",
        );
        Ok(self.scrubbed_json_result(json!(report)))
    }

    #[tool(
        description = "Validate and stage one non-secret YAML provider proposal. Only a human can activate it using sealmux providers approve in their terminal."
    )]
    pub async fn smx_stage_provider_proposal(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<ProviderProposalParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_stage_provider_proposal", None)?;
        self.check_proposal_input(&params.yaml)?;
        let dir = self.ctx.providers_dir.clone();
        let dlp = self.ctx.dlp.clone();
        let yaml = params.yaml;
        let (report, path) = tokio::task::spawn_blocking(move || {
            let reg = ProviderRegistry::load(Some(&dir));
            stage_proposal(&dir, &yaml, &reg, &dlp)
        })
        .await
        .map_err(|_| ErrorData::internal_error("provider proposal task failed", None))?
        .map_err(|err| {
            let message = match err.kind() {
                std::io::ErrorKind::AlreadyExists => "this provider already has a pending proposal",
                std::io::ErrorKind::PermissionDenied => {
                    "the proposal could not be saved or contains a stored secret"
                }
                std::io::ErrorKind::InvalidInput => {
                    "the proposal could not be staged in canonical form"
                }
                _ => "the proposal queue is full or unavailable",
            };
            ErrorData::invalid_request(message, None)
        })?;
        let staged = path.is_some();
        self.audit(
            &agent.record.agent_name,
            "smx_stage_provider_proposal",
            None,
            None,
            if staged {
                AuditDecision::Allow
            } else {
                AuditDecision::Deny
            },
            if staged {
                "queued for human review"
            } else {
                "proposal validation failed"
            },
        );
        Ok(self.scrubbed_json_result(json!({ "staged": staged, "report": report })))
    }

    fn check_proposal_input(&self, yaml: &str) -> std::result::Result<(), ErrorData> {
        if yaml.len() > MAX_PROPOSAL_BYTES {
            return Err(ErrorData::invalid_params(
                "provider proposal exceeds 64 KiB",
                None,
            ));
        }
        if self.ctx.dlp.scrub_text(yaml).1.was_scrubbed() {
            return Err(ErrorData::invalid_params(
                "provider proposals must contain only non-secret metadata",
                None,
            ));
        }
        Ok(())
    }

    /// Return generated clap CLI command, flag, type, and example metadata (full or filtered).
    #[tool(
        description = "Read the SealMux CLI reference: flags and examples of one `command`, or the command index when omitted"
    )]
    pub async fn smx_get_command_reference(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<GetCommandReferenceParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_get_command_reference", None)?;
        let schema: Value = serde_json::from_str(GENERATED_CLI_SCHEMA_JSON)
            .map_err(|e| ErrorData::internal_error(format!("invalid CLI schema: {e}"), None))?;

        let result = match params
            .command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => {
                let commands: Vec<Value> = schema["commands"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|c| json!({ "command": c["full_command"], "about": c["about"] }))
                    .collect();
                json!({
                    "schema_version": schema["schema_version"],
                    "commands": commands,
                    "hint": "Pass `command` for the flags and examples of one command.",
                })
            }
            Some(filter) => {
                let norm = filter
                    .strip_prefix("sealmux ")
                    .unwrap_or(filter)
                    .to_ascii_lowercase();
                if let Some(found) = find_cli_command_in_schema(&schema, &norm) {
                    json!({
                        "found": true,
                        "schema_version": schema["schema_version"],
                        "command": found,
                    })
                } else {
                    let available: Vec<&str> = schema["commands"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|c| c["name"].as_str())
                        .collect();
                    json!({
                        "found": false,
                        "query": filter,
                        "available_commands": available,
                    })
                }
            }
        };

        self.audit(
            &agent.record.agent_name,
            "smx_get_command_reference",
            None,
            None,
            AuditDecision::Allow,
            "returned generated CLI command schema".to_string(),
        );
        Ok(self.scrubbed_json_result(result))
    }

    /// Look up plain explanation, likely causes, and fix command for an `SMX-E####` code or error message.
    #[tool(
        description = "Explain any SealMux error code (e.g. SMX-E0006) or error message with causes and exact fix command"
    )]
    pub async fn smx_explain_error(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<ExplainErrorParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_explain_error", None)?;
        let entry = explain_error(&params.code_or_message);
        self.audit(
            &agent.record.agent_name,
            "smx_explain_error",
            None,
            None,
            AuditDecision::Allow,
            format!("explained {}", entry.code),
        );
        Ok(self.scrubbed_json_result(json!(entry)))
    }

    /// Return redacted diagnostics on vault, daemon, kill-switch, handles, agents, and audit integrity.
    #[tool(
        description = "Return redacted SealMux health diagnostics (vault integrity, kill-switch, credential handle health, connected agents, audit chain) without secrets"
    )]
    pub async fn smx_diagnose(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(_params): Parameters<DiagnoseParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_diagnose", None)?;
        let creds: Vec<_> = self
            .ctx
            .vault
            .list_credentials()
            .map_err(|e| self.scrubbed_internal_error(&e.to_string()))?
            .into_iter()
            .filter(|c| agent.allows_handle(&c.handle).is_ok())
            .collect();
        let sessions: HashMap<String, sealmux_core::SessionRecord> = self
            .ctx
            .vault
            .list_sessions()
            .unwrap_or_default()
            .into_iter()
            .filter(|(handle, _, _)| agent.allows_handle(handle).is_ok())
            .map(|(_, _, s)| (s.credential_id.clone(), s))
            .collect();

        let handles_health: Vec<Value> = creds
            .iter()
            .map(|c| {
                let sess = sessions.get(&c.id);
                json!({
                    "handle": c.handle,
                    "kind": c.kind.as_str(),
                    "allowed_domains": c.allowed_domains,
                    "provider_id": c.provider_id,
                    "account_label": c.account_label,
                    "session_status": sess.map(|s| s.status.as_str()),
                    "expires_at": sess.and_then(|s| s.expires_at.clone()),
                })
            })
            .collect();

        let discovery_ctx = DiscoveryContext::from_os(
            None,
            "http://127.0.0.1:47821/mcp",
            "http://127.0.0.1:47822",
            self.ctx
                .vault
                .vault_dir()
                .join("ca")
                .join("sealmux-root-ca.pem"),
        );
        let agent_statuses =
            ConnectorRegistry::new().discover_all(&discovery_ctx, Some(self.ctx.vault.as_ref()));
        let agents_detected = agent_statuses.iter().filter(|a| a.detected).count();
        let agents_connected = agent_statuses.iter().filter(|a| a.connected).count();

        let vault_integrity_ok = self.ctx.vault.check_integrity().unwrap_or(false);
        let audit_chain_valid = self
            .ctx
            .vault
            .verify_audit_chain()
            .map(|r| r.valid)
            .unwrap_or(false);
        let (sidecar_available, _) = self.ctx.browser.availability_status();

        let diag = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "vault_integrity": if vault_integrity_ok { "ok" } else { "failed" },
            "vault_integrity_ok": vault_integrity_ok,
            "storage_cipher_mode": self.ctx.vault.storage_cipher_mode(),
            "kill_switch_active": self.ctx.kill_switch.is_active(),
            "credentials_count": creds.len(),
            "handles": handles_health,
            "agents": {
                "total": agent_statuses.len(),
                "detected": agents_detected,
                "connected": agents_connected,
            },
            "sidecar_available": sidecar_available,
            "audit_chain_valid": audit_chain_valid,
        });

        self.audit(
            &agent.record.agent_name,
            "smx_diagnose",
            None,
            None,
            AuditDecision::Allow,
            "returned redacted health diagnostics".to_string(),
        );
        Ok(self.scrubbed_json_result(diag))
    }

    /// Error result once an agent has asked the user too often.
    fn request_rate_limit(
        &self,
        agent: &AuthenticatedAgent,
        handle: Option<&str>,
        domain: Option<&str>,
    ) -> std::result::Result<Option<CallToolResult>, ErrorData> {
        let since_dt = time::OffsetDateTime::now_utc()
            - time::Duration::seconds(CREDENTIAL_REQUEST_WINDOW_SECS);
        let since_str = since_dt
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let recent_count = self
            .ctx
            .vault
            .count_recent_credential_requests(&agent.record.agent_name, &since_str)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        if recent_count >= MAX_CREDENTIAL_REQUESTS_PER_WINDOW {
            self.audit(
                &agent.record.agent_name,
                "credential_request",
                handle.map(str::to_string),
                domain.map(str::to_string),
                AuditDecision::Deny,
                "credential_request_rate_limited",
            );
            return Ok(Some(CallToolResult::error(vec![ContentBlock::text(
                json!({
                    "error": "sealmux_rate_limited",
                    "reason": format!(
                        "agent '{}' exceeded {} pending/recent credential requests per 15 minutes",
                        agent.record.agent_name, MAX_CREDENTIAL_REQUESTS_PER_WINDOW
                    )
                })
                .to_string(),
            )])));
        }
        Ok(None)
    }

    /// Every entry must be an `ssh_server` handle this agent may use.
    fn check_servers(
        &self,
        agent: &AuthenticatedAgent,
        servers: &[String],
    ) -> std::result::Result<(), ErrorData> {
        for server in servers {
            agent
                .allows_handle(server)
                .map_err(|e| ErrorData::invalid_request(e.to_string(), None))?;
            let found = self
                .ctx
                .vault
                .get_credential_by_handle(server)
                .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
            if found.is_none_or(|c| c.meta.kind != CredentialKind::SshServer) {
                return Err(ErrorData::invalid_params(
                    format!("'{server}' is not a stored ssh_server entry"),
                    None,
                ));
            }
        }
        Ok(())
    }

    /// Run a command on an SSH server whose login stays in the vault.
    #[tool(
        description = "Run a shell command on a stored SSH server (as root when the entry allows sudo). Returns exit_code, masked stdout and stderr, truncated, timed_out. Read a file with `cat`, write one with `cat > /path` and stdin. Pass stored secrets only through secret_env"
    )]
    pub async fn smx_ssh_exec(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<SshExecParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_ssh_exec", Some(&params.handle))?;
        for used in params
            .secret_env
            .values()
            .flat_map(|v| extract_placeholders(v))
        {
            // Same scope check and audit entry as for a handle passed directly.
            self.authorize_tool(&req_ctx, "smx_ssh_exec", Some(&used.handle))?;
        }
        let stdin = params.stdin.unwrap_or_default().into_bytes();
        if stdin.len() > sealmux_lifecycle::ssh::MAX_STDIN_BYTES {
            return Err(ErrorData::invalid_params(
                "stdin is larger than 1 MiB; ask the user to run `sealmux ssh put`",
                None,
            ));
        }
        let result = SshEngine::new(self.ctx.vault.clone(), self.ctx.dlp.clone())
            .exec(
                &agent.record.agent_name,
                &params.handle,
                SshCommand {
                    command: params.command,
                    stdin,
                    secret_env: params.secret_env,
                    as_root: params.as_root,
                    timeout: Duration::from_secs(
                        params
                            .timeout_secs
                            .unwrap_or(DEFAULT_SSH_TIMEOUT_SECS)
                            .max(1),
                    ),
                    max_output_bytes: DEFAULT_MODEL_BODY_BYTES,
                },
            )
            .await;
        match result {
            // Both streams are masked already.
            Ok(out) => Ok(CallToolResult::structured(json!(out))),
            Err(e) => Ok(self.scrubbed_tool_error(json!({
                "error": "sealmux_ssh_failed",
                "handle": params.handle,
                "reason": e.to_string(),
            }))),
        }
    }

    /// Give an automatically named entry a better handle and a description.
    #[tool(
        description = "Rename an entry tagged `auto_named` and/or describe it, so the user does not have to. Never put personal data in the name or description. Entries the user named are refused"
    )]
    pub async fn smx_organize(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<OrganizeParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_organize", Some(&params.handle))?;
        let description = params.description.map(|d| {
            let clean: String = d
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(MAX_DESCRIPTION_CHARS)
                .collect();
            clean.trim().to_string()
        });
        let new_handle = params.new_handle.filter(|h| *h != params.handle);
        if let Some(new) = &new_handle {
            self.authorize_tool(&req_ctx, "smx_organize", Some(new))?;
        }

        let internal = |e: sealmux_core::CoreError| ErrorData::internal_error(e.to_string(), None);
        let Some(cred) = self
            .ctx
            .vault
            .get_credential_by_handle(&params.handle)
            .map_err(internal)?
        else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                unknown_handle_error_json(&params.handle, None).to_string(),
            )]));
        };
        if !cred.meta.tags.iter().any(|t| t == AUTO_NAME_TAG) {
            return Ok(self.scrubbed_tool_error(json!({
                "error": "sealmux_policy_denied",
                "handle": params.handle,
                "reason": "the user chose this name; only entries tagged `auto_named` can be changed",
            })));
        }

        if let Some(new) = &new_handle
            && let Err(e) = self.ctx.vault.rename_credential(&params.handle, new)
        {
            return Ok(self.scrubbed_tool_error(json!({
                "error": "sealmux_rename_refused",
                "handle": params.handle,
                "reason": e.to_string(),
            })));
        }
        let handle = new_handle.clone().unwrap_or_else(|| params.handle.clone());
        let mut tags = cred.meta.tags.clone();
        if new_handle.is_some() {
            tags.retain(|t| t != AUTO_NAME_TAG);
        }
        let meta = self
            .ctx
            .vault
            .upsert_credential(NewCredential {
                handle,
                allowed_domains: cred.meta.allowed_domains.clone(),
                injection_policy: cred.meta.injection_policy.clone(),
                tags,
                provider_id: cred.meta.provider_id.clone(),
                account_label: description,
                payload: cred.payload().clone(),
            })
            .map_err(internal)?;
        // Masked output names the handle.
        self.ctx
            .dlp
            .rebuild_from_vault(self.ctx.vault.as_ref())
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        self.audit(
            &agent.record.agent_name,
            "smx_organize",
            Some(meta.handle.clone()),
            None,
            AuditDecision::Allow,
            format!("was '{}'", params.handle),
        );
        Ok(self.scrubbed_json_result(json!({
            "handle": meta.handle,
            "description": meta.account_label,
        })))
    }

    /// Ask the user to let an existing entry be used on more hosts or servers.
    #[tool(
        description = "Ask the user to allow an existing entry on a server (`servers`) or, for a personal record, on a website or API host (`domains`). Returns request_id; poll smx_request_status"
    )]
    pub async fn smx_request_access(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<RequestAccessParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_request_access", Some(&params.handle))?;
        if params.purpose.trim().is_empty()
            || (params.domains.is_empty() && params.servers.is_empty())
        {
            return Err(ErrorData::invalid_params(
                "purpose and at least one of domains or servers are required",
                None,
            ));
        }
        let Some(cred) = self
            .ctx
            .vault
            .get_credential_by_handle(&params.handle)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?
        else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                unknown_handle_error_json(&params.handle, Some(&params.purpose)).to_string(),
            )]));
        };
        if cred.meta.kind == CredentialKind::SshServer {
            return Err(ErrorData::invalid_params(
                "an ssh_server login is only ever used by smx_ssh_exec",
                None,
            ));
        }
        if !params.domains.is_empty() && cred.meta.kind != CredentialKind::KvBundle {
            return Err(ErrorData::invalid_params(
                "only personal records can get new domains; a provider key keeps the domains it was stored with",
                None,
            ));
        }
        self.check_servers(&agent, &params.servers)?;
        let domains = params
            .domains
            .iter()
            .map(|d| validate_domain_pattern(d))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
        if let Some(limited) = self.request_rate_limit(
            &agent,
            Some(&params.handle),
            domains.first().map(String::as_str),
        )? {
            return Ok(limited);
        }

        let rec = self
            .ctx
            .vault
            .create_credential_request(NewCredentialRequest {
                agent_name: agent.record.agent_name.clone(),
                provider: ACCESS_REQUEST_PROVIDER.to_string(),
                purpose: params.purpose.trim().to_string(),
                requested_handle: Some(params.handle.clone()),
                requested_domains: domains,
                requested_scopes: params
                    .servers
                    .iter()
                    .map(|s| format!("{SERVER_SCOPE_PREFIX}{s}"))
                    .collect(),
                ttl_secs: CREDENTIAL_REQUEST_WINDOW_SECS,
            })
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        self.audit(
            &agent.record.agent_name,
            "access_request",
            Some(params.handle),
            rec.requested_domains.first().cloned(),
            AuditDecision::Allow,
            format!("created request {}", rec.id),
        );
        Ok(self.scrubbed_json_result(json!({
            "request_id": rec.id,
            "status": rec.status.as_str(),
            "expires_at": rec.expires_at,
            "instructions": format!(
                "Ask the user to run `sealmux approve {}` in their own terminal or to open Control Center (`sealmux ui`, tab: Requests).",
                rec.id
            ),
        })))
    }

    /// Create a pending credential request asking the local human user to supply/approve a credential.
    #[tool(
        description = "Request a missing credential by provider, purpose, optional handle, domains, and scopes; returns request_id and user approval instructions (agent never sees the secret)"
    )]
    pub async fn smx_request_credential(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<RequestCredentialParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent =
            self.authorize_tool(&req_ctx, "smx_request_credential", params.handle.as_deref())?;

        if params.provider.trim().is_empty() || params.purpose.trim().is_empty() {
            return Err(ErrorData::invalid_params(
                "provider and purpose must be non-empty",
                None,
            ));
        }

        if let Some(ref h) = params.handle
            && let Err(err) = validate_handle_name(h)
        {
            return Err(ErrorData::invalid_params(err.to_string(), None));
        }

        let reg = self.provider_registry();
        let spec_opt = reg.get(&params.provider);

        let mut normalized_domains = Vec::new();
        for d in &params.domains {
            if !d.trim().is_empty() {
                let valid = validate_domain_pattern(d)
                    .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
                normalized_domains.push(valid);
            }
        }
        if normalized_domains.is_empty()
            && let Some(spec) = spec_opt
        {
            normalized_domains = spec.allowed_domains.clone();
        }

        if params
            .provider
            .trim()
            .eq_ignore_ascii_case(RECORD_REQUEST_PROVIDER)
        {
            let servers: Vec<String> = params
                .scopes
                .iter()
                .map(|s| {
                    s.strip_prefix(SERVER_SCOPE_PREFIX)
                        .map(str::to_string)
                        .ok_or_else(|| {
                            ErrorData::invalid_params(
                                "scopes of a `record` request must look like `server:<ssh handle>`",
                                None,
                            )
                        })
                })
                .collect::<std::result::Result<_, _>>()?;
            self.check_servers(&agent, &servers)?;
        }

        if let Some(limited) = self.request_rate_limit(
            &agent,
            params.handle.as_deref(),
            normalized_domains.first().map(String::as_str),
        )? {
            return Ok(limited);
        }

        let rec = self
            .ctx
            .vault
            .create_credential_request(NewCredentialRequest {
                agent_name: agent.record.agent_name.clone(),
                provider: spec_opt
                    .map(|p| p.id.clone())
                    .unwrap_or_else(|| params.provider.trim().to_ascii_lowercase()),
                purpose: params.purpose.trim().to_string(),
                requested_handle: params.handle.clone(),
                requested_domains: normalized_domains.clone(),
                requested_scopes: params.scopes,
                ttl_secs: CREDENTIAL_REQUEST_WINDOW_SECS,
            })
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;

        self.audit(
            &agent.record.agent_name,
            "credential_request",
            rec.requested_handle.clone(),
            normalized_domains.first().cloned(),
            AuditDecision::Allow,
            format!("created request {} for provider {}", rec.id, rec.provider),
        );

        let instructions = format!(
            "Ask the user to approve request `{}` by running `sealmux approve {}` in their terminal or opening Control Center (`sealmux ui`, tab: Requests). Do NOT ask the user to paste secrets into chat.",
            rec.id, rec.id
        );

        Ok(self.scrubbed_json_result(json!({
            "request_id": rec.id,
            "status": rec.status.as_str(),
            "expires_at": rec.expires_at,
            "provider": rec.provider,
            "requested_handle": rec.requested_handle,
            "requested_domains": rec.requested_domains,
            "instructions": instructions,
        })))
    }

    /// Poll the non-secret status of an earlier `smx_request_credential` call.
    #[tool(
        description = "Check status of a pending credential request; returns pending | fulfilled { handle } | declined | expired"
    )]
    pub async fn smx_request_status(
        &self,
        req_ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<RequestStatusParams>,
    ) -> std::result::Result<CallToolResult, ErrorData> {
        let agent = self.authorize_tool(&req_ctx, "smx_request_status", None)?;
        let Some(rec) = self
            .ctx
            .vault
            .get_credential_request(&params.request_id)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?
        else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                json!({
                    "error": "sealmux_request_not_found",
                    "request_id": params.request_id,
                })
                .to_string(),
            )]));
        };

        if rec.agent_name != agent.record.agent_name {
            self.audit(
                &agent.record.agent_name,
                "credential_request_poll",
                None,
                None,
                AuditDecision::Deny,
                "cross_agent_request_poll_denied",
            );
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                json!({
                    "error": "sealmux_policy_denied",
                    "reason": "cannot inspect another agent's credential request",
                })
                .to_string(),
            )]));
        }

        Ok(self.scrubbed_json_result(json!({
            "request_id": rec.id,
            "status": rec.status.as_str(),
            "handle": rec.fulfilled_handle,
            "expires_at": rec.expires_at,
        })))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for SealMuxMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_prompts()
                .build(),
        )
        .with_server_info(Implementation::new("sealmux", env!("CARGO_PKG_VERSION")))
        .with_instructions(render_mcp_server_instructions())
    }

    fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListPromptsResult, ErrorData>> + Send + '_ {
        let prompts = vec![
            Prompt::new(
                "sealmux-add-api",
                Some("Walk a user through adding an API key with hidden input and narrow domains"),
                Some(vec![
                    PromptArgument::new("provider")
                        .with_description("Provider name or goal (e.g. stripe, openai, supabase)")
                        .with_required(false),
                    PromptArgument::new("shell")
                        .with_description("Target shell: powershell, bash, zsh, or fish")
                        .with_required(false),
                ]),
            ),
            Prompt::new(
                "sealmux-oauth-login",
                Some("Guide OAuth login with scope presets, Device Flow / PKCE, and client ID storage"),
                Some(vec![
                    PromptArgument::new("provider")
                        .with_description("OAuth provider (google, github, microsoft)")
                        .with_required(false),
                    PromptArgument::new("scopes")
                        .with_description("Desired scope presets (e.g. gmail-read,calendar)")
                        .with_required(false),
                ]),
            ),
            Prompt::new(
                "sealmux-connect-agent",
                Some("Connect an AI coding assistant cleanly with scoped tokens and skills"),
                Some(vec![
                    PromptArgument::new("agent")
                        .with_description("Assistant target (claude-code, cursor, codex, windsurf, opencode, vscode)")
                        .with_required(false),
                ]),
            ),
            Prompt::new(
                "sealmux-troubleshoot",
                Some("Diagnose vault, daemon, Domain-Lock, WSL2, or SMX-E#### error codes"),
                Some(vec![
                    PromptArgument::new("symptom")
                        .with_description("Error code (SMX-E0006) or observed problem")
                        .with_required(false),
                ]),
            ),
            Prompt::new(
                "sealmux-migrate-env",
                Some("Safely migrate plaintext .env / Bitwarden / CSV secrets into SealMux"),
                Some(vec![
                    PromptArgument::new("source")
                        .with_description("Source format (dotenv, bitwarden, csv, json)")
                        .with_required(false),
                ]),
            ),
            Prompt::new(
                "sealmux-security-check",
                Some("Audit SealMux handles, kill-switch, domain locks, and rotated/exposed keys"),
                None,
            ),
        ];

        let res = ListPromptsResult {
            prompts,
            ..Default::default()
        };
        std::future::ready(Ok(res))
    }

    fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<GetPromptResponse, ErrorData>> + Send + '_ {
        let arg = |key: &str| -> String {
            request
                .arguments
                .as_ref()
                .and_then(|m| m.get(key))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string()
        };

        let text = match request.name.as_str() {
            "sealmux-add-api" => {
                let prov = arg("provider");
                let sh = arg("shell");
                format!(
                    "Call `smx_suggest_setup` for provider='{}' (shell='{}') to get the narrow official domains, official create_key_url, deduplicated handle, hidden-input CLI command (`sealmux add`), verification command (`sealmux test <handle>`), and usage example. Never ask the user to paste the key into chat.",
                    if prov.is_empty() { "any provider" } else { &prov },
                    if sh.is_empty() { "auto" } else { &sh }
                )
            }
            "sealmux-oauth-login" => {
                let prov = arg("provider");
                let scopes = arg("scopes");
                format!(
                    "Use `smx_get_provider` and `smx_suggest_setup` for OAuth login (provider='{}', scopes='{}'). Direct the user to run `sealmux login <provider>` (Device Flow or PKCE + guided encrypted client ID setup) and verify with `sealmux test <handle>`.",
                    if prov.is_empty() { "google|github|microsoft" } else { &prov },
                    scopes
                )
            }
            "sealmux-connect-agent" => {
                let agent = arg("agent");
                format!(
                    "Guide connecting `{}` using `sealmux connect {} --with-skill`, inspect status via `smx_diagnose`, and note byte-for-byte rollback via `sealmux disconnect --restore`.",
                    if agent.is_empty() { "all detected agents" } else { &agent },
                    if agent.is_empty() { "--all" } else { "--agent <target>" }
                )
            }
            "sealmux-troubleshoot" => {
                let sym = arg("symptom");
                format!(
                    "Call `smx_diagnose` and `smx_explain_error` (for '{}'). Never propose disabling Domain-Lock, SSRF guards, DLP, or adding `*` wildcards.",
                    if sym.is_empty() { "general diagnostics" } else { &sym }
                )
            }
            "sealmux-migrate-env" => {
                let src = arg("source");
                format!(
                    "Call `smx_get_command_reference` for `import`, advise running `sealmux import <file> --format {} --dry-run` first to preview inferred domains, then applying the import and running `sealmux status`.",
                    if src.is_empty() { "dotenv" } else { &src }
                )
            }
            "sealmux-security-check" => {
                "Call `smx_diagnose` and verify audit chain integrity, narrow allowed_domains on every handle, kill-switch status, and that no plaintext secret appears in repo configs or chat.".to_string()
            }
            other => {
                return std::future::ready(Err(ErrorData::invalid_params(
                    format!("unknown SealMux prompt `{other}`"),
                    None,
                )));
            }
        };

        let result = GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)]);
        std::future::ready(Ok(result.into()))
    }

    fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListResourcesResult, ErrorData>> + Send + '_ {
        let res = ListResourcesResult {
            resources: vec![
                Resource::new(AGENT_GUIDE_URI, "SealMux Agent Guide")
                    .with_description(
                        "Zero-exposure workflow: list handles, suggest setup, request credentials, wait, then use {{smx:<handle>}}",
                    )
                    .with_mime_type("text/markdown"),
                Resource::new(PROVIDERS_RESOURCE_URI, "SealMux Provider Registry")
                    .with_description(
                        "Provider index (IDs, names, categories, narrow domains); call smx_get_provider for the full recipe of one provider",
                    )
                    .with_mime_type("application/json"),
                Resource::new(COMMANDS_RESOURCE_URI, "SealMux CLI Command Schema")
                    .with_description(
                        "Complete machine-readable CLI schema generated directly from clap definitions",
                    )
                    .with_mime_type("application/json"),
                Resource::new(ERRORS_RESOURCE_URI, "SealMux Error Catalog")
                    .with_description(
                        "Stable SMX-E#### error codes, plain explanations, causes, and offline fix commands",
                    )
                    .with_mime_type("application/json"),
            ],
            ..Default::default()
        };
        std::future::ready(Ok(res))
    }

    fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ReadResourceResponse, ErrorData>> + Send + '_
    {
        match request.uri.as_str() {
            AGENT_GUIDE_URI => {
                let content = ResourceContents::text(AGENT_GUIDE_MD, AGENT_GUIDE_URI)
                    .with_mime_type("text/markdown");
                std::future::ready(Ok(ReadResourceResult::new(vec![content]).into()))
            }
            PROVIDERS_RESOURCE_URI => {
                let reg = self.provider_registry();
                let providers: Vec<_> = reg.list().map(provider_index_row).collect();
                let payload = json!({ "schema_version": "1", "providers": providers }).to_string();
                let content = ResourceContents::text(payload, PROVIDERS_RESOURCE_URI)
                    .with_mime_type("application/json");
                std::future::ready(Ok(ReadResourceResult::new(vec![content]).into()))
            }
            COMMANDS_RESOURCE_URI => {
                let content =
                    ResourceContents::text(GENERATED_CLI_SCHEMA_JSON, COMMANDS_RESOURCE_URI)
                        .with_mime_type("application/json");
                std::future::ready(Ok(ReadResourceResult::new(vec![content]).into()))
            }
            ERRORS_RESOURCE_URI => {
                let payload =
                    json!({ "schema_version": "1", "errors": error_catalog() }).to_string();
                let content = ResourceContents::text(payload, ERRORS_RESOURCE_URI)
                    .with_mime_type("application/json");
                std::future::ready(Ok(ReadResourceResult::new(vec![content]).into()))
            }
            _ => std::future::ready(Err(ErrorData::resource_not_found(
                format!("unknown SealMux MCP resource URI '{}'", request.uri),
                None,
            ))),
        }
    }
}

fn scrub_json(dlp: &DlpEngine, val: &Value) -> CallToolResult {
    let (scrubbed, _) = dlp.scrub_text(&val.to_string());
    match serde_json::from_str(&scrubbed) {
        Ok(parsed) => CallToolResult::structured(parsed),
        // A redaction can break the JSON syntax (a numeric secret): keep the scrubbed text.
        Err(_) => CallToolResult::success(vec![ContentBlock::text(scrubbed)]),
    }
}

fn find_cli_command_in_schema<'a>(schema: &'a Value, query: &str) -> Option<&'a Value> {
    fn search_slice<'b>(cmds: &'b [Value], query: &str) -> Option<&'b Value> {
        for c in cmds {
            let full = c["full_command"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase();
            let short = full.strip_prefix("sealmux ").unwrap_or(&full);
            let name = c["name"].as_str().unwrap_or("").to_ascii_lowercase();
            if short == query || full == query || name == query {
                return Some(c);
            }
            if let Some(subs) = c["subcommands"].as_array()
                && let Some(found) = search_slice(subs, query)
            {
                return Some(found);
            }
        }
        None
    }

    let cmds = schema["commands"].as_array()?;
    search_slice(cmds, query)
}

/// Serve the MCP protocol over stdio (`stdin`/`stdout`), keeping `stdout` strictly JSON-RPC pure.
pub async fn run_stdio_server(
    ctx: Arc<McpAppContext>,
    agent: AuthenticatedAgent,
) -> crate::error::Result<()> {
    let server = SealMuxMcpServer::new(ctx, Some(agent));
    let running = rmcp::serve_server(server, rmcp::transport::stdio())
        .await
        .map_err(|e| McpServerError::Transport(format!("stdio server init failed: {e}")))?;
    running
        .waiting()
        .await
        .map_err(|e| McpServerError::Transport(format!("stdio server exited with error: {e}")))?;
    Ok(())
}

/// Serve the MCP protocol over an arbitrary `AsyncRead + AsyncWrite` pair (for clean in-process tests).
pub async fn serve_mcp_io<T>(
    ctx: Arc<McpAppContext>,
    agent: AuthenticatedAgent,
    io: T,
) -> crate::error::Result<()>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let server = SealMuxMcpServer::new(ctx, Some(agent));
    let running = rmcp::serve_server(server, io)
        .await
        .map_err(|e| McpServerError::Transport(format!("io server init failed: {e}")))?;
    running
        .waiting()
        .await
        .map_err(|e| McpServerError::Transport(format!("io server exited with error: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_that_breaks_json_never_falls_back_to_the_raw_value() {
        let dlp = DlpEngine::new();
        dlp.rebuild(&[("pin".to_string(), SecretString::from("90817263540918"))]);
        let result = scrub_json(&dlp, &json!({ "account": 90_817_263_540_918_u64 }));
        let dump = serde_json::to_string(&result).unwrap();
        assert!(!dump.contains("90817263540918"), "{dump}");
        assert!(dump.contains("SEALMUX_REDACTED:pin"));
    }

    #[test]
    fn browser_results_never_flood_the_model() {
        let png = "A".repeat(2_000_000);
        let (shaped, image) =
            shape_browser_outcome(json!({ "output": { "png_base64": png }, "status": 200 }));
        assert_eq!(image.map(|i| i.len()), Some(2_000_000));
        assert!(shaped.to_string().len() < 200);
        assert_eq!(shaped["status"], 200);

        let (shaped, image) =
            shape_browser_outcome(json!({ "output": { "text": "x".repeat(100_000) } }));
        assert!(image.is_none());
        assert_eq!(shaped["output"]["body_truncated"], true);
        assert!(shaped.to_string().len() < DEFAULT_MODEL_BODY_BYTES + 512);

        let small = json!({ "output": { "clicked": true } });
        assert_eq!(shape_browser_outcome(small.clone()).0, small);
    }
}
