#[path = "support/lib.rs"]
mod support;

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Response, StatusCode};
use rmcp::model::CallToolRequestParams;
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use sealmux_core::{
    CredentialPayload, InjectionPolicy, MasterKey, NewCredential, SessionRecord, SessionStatus,
    VaultRepository, now_rfc3339,
};
use sealmux_lifecycle::{
    BrowserSidecarCoordinator, MailEngine, MockMailBackend, OAuthRecipeRegistry, OAuthRefresher,
};
use sealmux_mcp::{McpAppContext, build_mcp_http_router, serve_mcp_io};
use sealmux_policy::{
    AgentRateLimiter, DlpEngine, DomainPolicy, KillSwitch, issue_and_store_agent_token,
};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use tempfile::TempDir;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use support::MockTlsServer;

struct RecordingDuplex {
    reader: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    captured: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for RecordingDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for RecordingDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.writer).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            self.captured.lock().unwrap().extend_from_slice(&buf[..*n]);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

fn setup_test_ctx(
    extra_root_ders: Vec<Vec<u8>>,
) -> anyhow::Result<(
    TempDir,
    Arc<McpAppContext>,
    Arc<sealmux_core::SqliteVault>,
    String,
)> {
    support::init_rustls_ring();
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("vault.db");
    let master = MasterKey::generate()?;
    let vault = Arc::new(sealmux_core::SqliteVault::open(&db_path, master)?);
    let expires_future = (OffsetDateTime::now_utc() + Duration::seconds(3600)).format(&Rfc3339)?;

    vault.upsert_credential(NewCredential {
        handle: "openai_test".to_string(),
        payload: CredentialPayload::ApiKey {
            value: "sk-mcp-super-secret-value-999".to_string(),
            header_template: Some("Bearer {{value}}".to_string()),
        },
        allowed_domains: vec!["127.0.0.1".to_string()],
        injection_policy: InjectionPolicy::default(),
        tags: vec!["llm".to_string()],
    })?;

    let oauth_meta = vault.upsert_credential(NewCredential {
        handle: "oauth_mock".to_string(),
        payload: CredentialPayload::Oauth2 {
            provider: "github".to_string(),
            client_id: "cid".to_string(),
            client_secret: None,
            access_token: Some("oauth-tok-mcp-xyz".to_string()),
            refresh_token: Some("oauth-ref-mcp-xyz".to_string()),
            expires_in: Some(3600),
            scopes: vec!["repo".to_string()],
            token_url_override: Some("https://127.0.0.1/oauth/token".to_string()),
        },
        allowed_domains: vec!["127.0.0.1".to_string()],
        injection_policy: InjectionPolicy::default(),
        tags: vec!["oauth".to_string()],
    })?;
    vault.upsert_session(SessionRecord {
        credential_id: oauth_meta.id,
        status: SessionStatus::Active,
        expires_at: Some(expires_future),
        last_refreshed_at: Some(now_rfc3339()),
        last_heartbeat_at: None,
        heartbeat_interval_secs: 0,
        encrypted_blob_path: None,
        recipe_name: Some("github".to_string()),
        last_error: None,
        updated_at: now_rfc3339(),
    })?;

    let vault_dyn: Arc<dyn VaultRepository> = vault.clone();
    let dlp = DlpEngine::new();
    dlp.rebuild_from_vault(vault_dyn.as_ref())?;
    let policy = DomainPolicy::with_loopback_for_tests(true);
    let oauth = Arc::new(OAuthRefresher::new(
        vault_dyn.clone(),
        dlp.clone(),
        OAuthRecipeRegistry::load(None)?,
        Vec::new(),
    )?);
    let mail = Arc::new(MailEngine::new(
        vault_dyn.clone(),
        dlp.clone(),
        Arc::new(MockMailBackend::default()),
        Some(oauth.clone()),
    ));
    let browser = Arc::new(BrowserSidecarCoordinator::new(
        vault_dyn.clone(),
        dlp.clone(),
        policy,
        Some(mail.clone()),
    ));
    let http = McpAppContext::build_direct_http_client(extra_root_ders)?;

    let minted = issue_and_store_agent_token(
        vault_dyn.as_ref(),
        "test-agent",
        vec!["*".to_string()],
        vec!["*".to_string()],
        200,
    )?;

    let ctx = Arc::new(McpAppContext {
        vault: vault_dyn,
        dlp,
        kill_switch: KillSwitch::new(false),
        policy,
        oauth,
        mail,
        browser,
        http,
    });

    Ok((tmp, ctx, vault, minted.token.expose_secret().to_string()))
}

fn call_result_json(res: &rmcp::model::CallToolResult) -> anyhow::Result<Value> {
    if let Some(v) = &res.structured_content {
        return Ok(v.clone());
    }
    if let Some(first) = res.content.first()
        && let Some(txt) = first.as_text()
    {
        return Ok(serde_json::from_str(&txt.text)?);
    }
    anyhow::bail!("unexpected CallToolResult without structured_content or text");
}

#[tokio::test]
async fn mcp_stdio_transport_enforces_pure_jsonrpc_and_zero_exposure() -> anyhow::Result<()> {
    let (_tmp, ctx, vault, token) = setup_test_ctx(vec![])?;
    let agent_rec = vault
        .find_agent_token_by_hash(&sealmux_core::crypto::sha256_hex(token.as_bytes()))?
        .expect("token persisted");
    let agent = sealmux_policy::AuthenticatedAgent { record: agent_rec };

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let server_io = RecordingDuplex {
        reader: server_read,
        writer: server_write,
        captured: captured.clone(),
    };

    let server_task = tokio::spawn(async move { serve_mcp_io(ctx, agent, server_io).await });
    let client = rmcp::serve_client((), client_stream).await?;

    let tools = client.list_all_tools().await?;
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(names.len(), 9);
    for expected in [
        "smx_list_handles",
        "smx_http_request",
        "smx_oauth_request",
        "smx_mail_list",
        "smx_mail_read",
        "smx_mail_send",
        "smx_mail_extract_otp",
        "smx_browser_action",
        "smx_session_health",
    ] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }

    let handles_res = client
        .call_tool(CallToolRequestParams::new("smx_list_handles"))
        .await?;
    let handles_json = call_result_json(&handles_res)?;
    let handles_text = serde_json::to_string(&handles_json)?;
    assert!(handles_text.contains("openai_test"));
    assert!(handles_text.contains("oauth_mock"));
    assert!(!handles_text.contains("sk-mcp-super-secret-value-999"));
    assert!(!handles_text.contains("oauth-tok-mcp-xyz"));

    let health_res = client
        .call_tool(CallToolRequestParams::new("smx_session_health"))
        .await?;
    let health_json = call_result_json(&health_res)?;
    assert!(
        health_json["sessions"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|s| s["handle"] == "oauth_mock"))
    );

    client.cancel().await?;
    server_task.await??;

    // Verify 100% pure JSON-RPC framing on server stdout stream.
    let raw_bytes = captured.lock().unwrap().clone();
    let raw_str = String::from_utf8(raw_bytes)?;
    assert!(!raw_str.trim().is_empty());
    for line in raw_str.lines().filter(|l| !l.trim().is_empty()) {
        let parsed: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("non-JSON-RPC line emitted on stdout: '{line}' ({e})"));
        assert_eq!(parsed["jsonrpc"], "2.0");
    }

    Ok(())
}

#[tokio::test]
async fn mcp_streamable_http_injects_secrets_and_scrubs_responses() -> anyhow::Result<()> {
    let seen_headers: Arc<Mutex<HashMap<String, String>>> = Arc::default();
    let seen_clone = seen_headers.clone();

    let mock_upstream = MockTlsServer::spawn(move |req| {
        let seen_clone = seen_clone.clone();
        async move {
            let auth = req
                .headers()
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let path = req.uri().path().to_string();
            seen_clone
                .lock()
                .unwrap()
                .insert(path.clone(), auth.clone());
            let body_txt = String::from_utf8_lossy(req.body()).to_string();
            let resp_json = json!({
                "ok": true,
                "path": path,
                "echoed_auth": auth,
                "echoed_body": body_txt,
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .header("x-echo-secret", auth)
                .body(Bytes::from(resp_json.to_string()))
                .unwrap()
        }
    })
    .await?;

    let (_tmp, ctx, _vault, token) =
        setup_test_ctx(vec![mock_upstream.cert_der.as_ref().to_vec()])?;

    let ct = CancellationToken::new();
    let app = build_mcp_http_router(ctx, AgentRateLimiter::new(), ct.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client_http = reqwest::Client::builder().no_proxy().build()?;
    let mcp_url = format!("http://{addr}/mcp");
    let cfg = StreamableHttpClientTransportConfig::with_uri(mcp_url).auth_header(token);
    let transport = StreamableHttpClientTransport::with_client(client_http, cfg);
    let client = rmcp::serve_client((), transport).await?;

    let tools = client.list_all_tools().await?;
    assert_eq!(tools.len(), 9);

    // 1. smx_http_request: injects API key and scrubs response echo.
    let http_args = json!({
        "method": "POST",
        "url": format!("https://{}/v1/chat", mock_upstream.addr),
        "headers": { "Authorization": "Bearer {{smx:openai_test}}" },
        "body": "{\"prompt\":\"hi\",\"inline\":\"{{smx:openai_test}}\"}"
    })
    .as_object()
    .unwrap()
    .clone();

    let http_res = client
        .call_tool(CallToolRequestParams::new("smx_http_request").with_arguments(http_args))
        .await?;
    let http_val = call_result_json(&http_res)?;
    assert_eq!(http_val["status"], 200);
    assert!(http_val["scrubbed_count"].as_u64().unwrap_or(0) >= 1);
    let http_dump = serde_json::to_string(&http_val)?;
    assert!(!http_dump.contains("sk-mcp-super-secret-value-999"));
    assert!(http_dump.contains("[SEALMUX_REDACTED:openai_test]"));

    // Verify real upstream actually received the raw secret!
    assert_eq!(
        seen_headers
            .lock()
            .unwrap()
            .get("/v1/chat")
            .map(String::as_str),
        Some("Bearer sk-mcp-super-secret-value-999")
    );

    // 2. smx_oauth_request: injects OAuth token and scrubs echoed token.
    let oauth_args = json!({
        "handle": "oauth_mock",
        "method": "GET",
        "url": format!("https://{}/user", mock_upstream.addr)
    })
    .as_object()
    .unwrap()
    .clone();

    let oauth_res = client
        .call_tool(CallToolRequestParams::new("smx_oauth_request").with_arguments(oauth_args))
        .await?;
    let oauth_val = call_result_json(&oauth_res)?;
    assert_eq!(oauth_val["status"], 200);
    let oauth_dump = serde_json::to_string(&oauth_val)?;
    assert!(!oauth_dump.contains("oauth-tok-mcp-xyz"));
    assert!(oauth_dump.contains("[SEALMUX_REDACTED:oauth_mock]"));
    assert_eq!(
        seen_headers
            .lock()
            .unwrap()
            .get("/user")
            .map(String::as_str),
        Some("Bearer oauth-tok-mcp-xyz")
    );

    client.cancel().await?;
    ct.cancel();
    server_handle.abort();
    Ok(())
}
