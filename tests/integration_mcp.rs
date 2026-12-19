#[path = "support/lib.rs"]
mod support;

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Response, StatusCode};
use rmcp::model::{CallToolRequestParams, GetPromptRequestParams, ReadResourceRequestParams};
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use sealmux_core::{
    AUTO_NAME_TAG, CredentialPayload, InjectionPolicy, MasterKey, NewCredential, SessionRecord,
    SessionStatus, SudoMode, VaultRepository, now_rfc3339,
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
        injection_policy: InjectionPolicy {
            allow_body_injection: true,
            ..Default::default()
        },
        tags: vec!["llm".to_string()],
        provider_id: None,
        account_label: None,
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
        provider_id: Some("github".to_string()),
        account_label: None,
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
    let http =
        McpAppContext::build_direct_http_client(extra_root_ders, policy.allow_loopback_for_tests)?;

    let minted = issue_and_store_agent_token(
        vault_dyn.as_ref(),
        "test-agent",
        vec!["*".to_string()],
        vec!["*".to_string()],
        200,
    )?;

    let ctx = Arc::new(McpAppContext {
        providers_dir: tmp.path().join("providers"),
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
    let (tmp, ctx, vault, token) = setup_test_ctx(vec![])?;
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
    assert_eq!(names.len(), 22);
    for expected in [
        "smx_list_handles",
        "smx_list_providers",
        "smx_get_provider",
        "smx_suggest_setup",
        "smx_validate_provider_proposal",
        "smx_stage_provider_proposal",
        "smx_get_command_reference",
        "smx_explain_error",
        "smx_diagnose",
        "smx_request_credential",
        "smx_request_status",
        "smx_http_request",
        "smx_oauth_request",
        "smx_mail_list",
        "smx_mail_read",
        "smx_mail_send",
        "smx_mail_extract_otp",
        "smx_browser_action",
        "smx_session_health",
        "smx_ssh_exec",
        "smx_organize",
        "smx_request_access",
    ] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }

    let proposal = r#"
id: fixture_billing
display_name: Fixture Billing
category: payments
kind: api_key
allowed_domains: [billing.example.com]
inject: ["header:X-Fixture-Key"]
verification:
  status: experimental
  sources: [https://docs.example.com/billing]
"#;
    let proposal_args = json!({ "yaml": proposal }).as_object().unwrap().clone();
    let validated = client
        .call_tool(
            CallToolRequestParams::new("smx_validate_provider_proposal")
                .with_arguments(proposal_args.clone()),
        )
        .await?;
    assert_eq!(call_result_json(&validated)?["valid"], true);
    let dir = tmp.path().join("providers");
    assert!(sealmux_policy::list_pending(&dir).is_empty());
    let staged = client
        .call_tool(
            CallToolRequestParams::new("smx_stage_provider_proposal").with_arguments(proposal_args),
        )
        .await?;
    let staged = call_result_json(&staged)?;
    assert_eq!(staged["staged"], true);
    assert_eq!(staged["report"]["approval_required"], true);
    assert!(
        vault
            .list_credentials()?
            .iter()
            .all(|meta| meta.provider_id.as_deref() != Some("fixture_billing"))
    );
    let lookup = CallToolRequestParams::new("smx_get_provider").with_arguments(
        json!({ "id_or_query": "fixture_billing" })
            .as_object()
            .unwrap()
            .clone(),
    );
    let before = call_result_json(&client.call_tool(lookup.clone()).await?)?;
    assert_ne!(before["provider"]["id"], "fixture_billing");
    let reviewed = sealmux_policy::read_pending(&dir, "fixture_billing").unwrap();
    sealmux_policy::approve_pending(&dir, "fixture_billing", &reviewed).unwrap();
    let after = call_result_json(&client.call_tool(lookup).await?)?;
    assert_eq!(after["exact_match"], true);
    assert_eq!(after["provider"]["id"], "fixture_billing");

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
    assert_eq!(tools.len(), 22);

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

fn locate_sealmux_binary() -> anyhow::Result<std::path::PathBuf> {
    if let Some(p) = std::env::var_os("SEALMUX_BIN") {
        let pb = std::path::PathBuf::from(p);
        if pb.is_file() {
            return Ok(pb);
        }
    }

    let output = std::process::Command::new("cargo")
        .args([
            "build",
            "-p",
            "sealmux-cli",
            "--bin",
            "sealmux",
            "--message-format=json",
        ])
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "cargo build -p sealmux-cli failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if msg.get("reason").and_then(Value::as_str) == Some("compiler-artifact")
            && msg
                .get("target")
                .and_then(|t| t.get("name"))
                .and_then(Value::as_str)
                == Some("sealmux")
            && let Some(exe) = msg.get("executable").and_then(Value::as_str)
        {
            let pb = std::path::PathBuf::from(exe);
            if pb.is_file() {
                return Ok(pb);
            }
        }
    }

    anyhow::bail!("could not locate compiled sealmux binary")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_agent_credential_request_and_cli_approve_workflow() -> anyhow::Result<()> {
    support::init_rustls_ring();
    let bin = locate_sealmux_binary()?;
    let tmp = TempDir::new()?;
    let vault_dir = tmp.path().join("vault");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(&vault_dir)?;
    std::fs::create_dir_all(&home_dir)?;

    let init_out = std::process::Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_TEST_HOME", &home_dir)
        .env("HOME", &home_dir)
        .args(["init", "--headless", "--no-service", "--json"])
        .output()?;
    anyhow::ensure!(
        init_out.status.success(),
        "sealmux init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let unsealer = sealmux_core::unsealer::default_unsealer_for_dir(&vault_dir, true);
    let dek = unsealer
        .unseal_dek()?
        .expect("headlessly initialized master keyfile");
    let vault = Arc::new(sealmux_core::SqliteVault::open(&vault_dir, dek)?);
    let vault_dyn: Arc<dyn VaultRepository> = vault.clone();

    let fake_secret = concat!("ghp", "_FakePhase5ApproveSecretToken1234567890");
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, fake_secret);
    let hex_lo = hex::encode(fake_secret.as_bytes());
    let seen_auth: Arc<Mutex<Option<String>>> = Arc::default();
    let seen_auth_c = Arc::clone(&seen_auth);

    let mock_upstream = MockTlsServer::spawn(move |req| {
        let seen_auth_c = Arc::clone(&seen_auth_c);
        async move {
            let auth = req
                .headers()
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            *seen_auth_c.lock().unwrap() = Some(auth.clone());
            Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Bytes::from(
                    json!({ "ok": true, "echoed": auth }).to_string(),
                ))
                .unwrap()
        }
    })
    .await?;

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
    let http = McpAppContext::build_direct_http_client(
        vec![mock_upstream.cert_der.to_vec()],
        policy.allow_loopback_for_tests,
    )?;

    let minted = issue_and_store_agent_token(
        vault_dyn.as_ref(),
        "phase5-agent",
        vec!["*".to_string()],
        vec!["*".to_string()],
        200,
    )?;
    let token = minted.token.expose_secret().to_string();
    let agent_rec = vault
        .find_agent_token_by_hash(&sealmux_core::crypto::sha256_hex(token.as_bytes()))?
        .expect("agent token persisted");
    let agent = sealmux_policy::AuthenticatedAgent { record: agent_rec };

    let ctx = Arc::new(McpAppContext {
        providers_dir: tmp.path().join("providers"),
        vault: vault_dyn,
        dlp,
        kill_switch: KillSwitch::new(false),
        policy,
        oauth,
        mail,
        browser,
        http,
    });

    // Transport 1: MCP stdio over duplex.
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let stdio_ctx = Arc::clone(&ctx);
    let stdio_server =
        tokio::spawn(async move { serve_mcp_io(stdio_ctx, agent, server_stream).await });
    let stdio_client = rmcp::serve_client((), client_stream).await?;

    // Transport 2: MCP Streamable HTTP.
    let ct = CancellationToken::new();
    let app = build_mcp_http_router(Arc::clone(&ctx), AgentRateLimiter::new(), ct.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let http_server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client_http = reqwest::Client::builder().no_proxy().build()?;
    let http_transport = StreamableHttpClientTransport::with_client(
        client_http,
        StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp"))
            .auth_header(token),
    );
    let http_client = rmcp::serve_client((), http_transport).await?;

    // Check exposed AGENT_GUIDE resource + provider discovery + suggest setup + actionable missing handle error.
    let resources = stdio_client.list_all_resources().await?;
    assert!(
        resources
            .iter()
            .any(|r| r.uri == "sealmux://docs/agent-guide"),
        "expected sealmux://docs/agent-guide MCP resource"
    );
    let guide = stdio_client
        .read_resource(ReadResourceRequestParams::new("sealmux://docs/agent-guide"))
        .await?;
    let guide_dump = serde_json::to_string(&guide)?;
    assert!(guide_dump.contains("smx_request_credential"));

    let providers_res = stdio_client
        .call_tool(CallToolRequestParams::new("smx_list_providers"))
        .await?;
    let providers_json = call_result_json(&providers_res)?;
    assert!(
        providers_json["providers"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|p| p["id"] == "github"))
    );

    let suggest_args = json!({ "need": "I need to call the GitHub API to open PRs" })
        .as_object()
        .unwrap()
        .clone();
    let suggest_res = stdio_client
        .call_tool(CallToolRequestParams::new("smx_suggest_setup").with_arguments(suggest_args))
        .await?;
    let suggest_json = call_result_json(&suggest_res)?;
    assert_eq!(suggest_json["suggestions"][0]["provider_id"], "github");
    assert!(
        suggest_json["suggestions"][0]["cli_command"]
            .as_str()
            .is_some_and(|c| c.contains("sealmux add"))
    );

    let missing_args = json!({
        "method": "GET",
        "url": format!("https://{}/user", mock_upstream.addr),
        "headers": { "Authorization": "Bearer {{smx:github_missing}}" }
    })
    .as_object()
    .unwrap()
    .clone();
    let missing_res = http_client
        .call_tool(CallToolRequestParams::new("smx_http_request").with_arguments(missing_args))
        .await?;
    assert_eq!(missing_res.is_error, Some(true));
    let missing_json = call_result_json(&missing_res)?;
    assert_eq!(missing_json["error"], "sealmux_handle_not_found");
    assert_eq!(missing_json["suggested_fix"]["guessed_provider"], "github");
    assert_eq!(
        missing_json["suggested_fix"]["next_tool_call"]["tool"],
        "smx_request_credential"
    );

    // Request credential via stdio MCP, verify pending status, approve via CLI, poll via HTTP MCP.
    let req_args = json!({
        "provider": "github",
        "purpose": "Open pull requests",
        "handle": "github_bot",
        "domains": ["127.0.0.1"],
    })
    .as_object()
    .unwrap()
    .clone();
    let req_res = stdio_client
        .call_tool(CallToolRequestParams::new("smx_request_credential").with_arguments(req_args))
        .await?;
    let req_json = call_result_json(&req_res)?;
    let request_id = req_json["request_id"]
        .as_str()
        .expect("request_id present")
        .to_string();
    assert_eq!(req_json["status"], "pending");

    let status_args = json!({ "request_id": request_id.clone() })
        .as_object()
        .unwrap()
        .clone();
    let st_pending = stdio_client
        .call_tool(
            CallToolRequestParams::new("smx_request_status").with_arguments(status_args.clone()),
        )
        .await?;
    assert_eq!(call_result_json(&st_pending)?["status"], "pending");

    // Human approves via CLI (`sealmux approve <id> --from-stdin --yes --json`).
    let mut child = std::process::Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_TEST_HOME", &home_dir)
        .env("HOME", &home_dir)
        .args(["approve", &request_id, "--from-stdin", "--yes", "--json"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin.write_all(format!("{fake_secret}\n").as_bytes())?;
    }
    let approve_out = child.wait_with_output()?;
    anyhow::ensure!(
        approve_out.status.success(),
        "sealmux approve failed: {}",
        String::from_utf8_lossy(&approve_out.stderr)
    );
    let cli_stdout = String::from_utf8_lossy(&approve_out.stdout);
    let cli_stderr = String::from_utf8_lossy(&approve_out.stderr);
    for forbidden in [fake_secret, b64.as_str(), hex_lo.as_str()] {
        assert!(!cli_stdout.contains(forbidden));
        assert!(!cli_stderr.contains(forbidden));
    }

    // Poll via Streamable HTTP MCP transport -> fulfilled with handle `github_bot`.
    let st_done = http_client
        .call_tool(CallToolRequestParams::new("smx_request_status").with_arguments(status_args))
        .await?;
    let st_done_json = call_result_json(&st_done)?;
    assert_eq!(st_done_json["status"], "fulfilled");
    assert_eq!(st_done_json["handle"], "github_bot");

    // Now use `{{smx:github_bot}}` over Streamable HTTP MCP -> mock upstream receives secret, response scrubbed.
    let use_args = json!({
        "method": "GET",
        "url": format!("https://{}/repos/org/repo/pulls", mock_upstream.addr),
        "headers": { "Authorization": "Bearer {{smx:github_bot}}" }
    })
    .as_object()
    .unwrap()
    .clone();
    let use_res = http_client
        .call_tool(CallToolRequestParams::new("smx_http_request").with_arguments(use_args))
        .await?;
    let use_json = call_result_json(&use_res)?;
    assert_eq!(use_json["status"], 200);
    let use_dump = serde_json::to_string(&use_json)?;
    assert!(use_dump.contains("[SEALMUX_REDACTED:github_bot]"));
    for forbidden in [fake_secret, b64.as_str(), hex_lo.as_str()] {
        assert!(!use_dump.contains(forbidden));
    }
    assert_eq!(
        seen_auth.lock().unwrap().as_deref(),
        Some(format!("Bearer {fake_secret}").as_str())
    );

    stdio_client.cancel().await?;
    http_client.cancel().await?;
    stdio_server.await??;
    ct.cancel();
    http_server.abort();
    Ok(())
}

#[tokio::test]
async fn mcp_ai_mastery_tools_prompts_resources_and_scope_denial() -> anyhow::Result<()> {
    let (_tmp, ctx, vault, token) = setup_test_ctx(vec![])?;
    let full_agent = sealmux_policy::AuthenticatedAgent {
        record: vault
            .find_agent_token_by_hash(&sealmux_core::crypto::sha256_hex(token.as_bytes()))?
            .expect("agent token"),
    };

    // Restricted agent token: excludes `smx_diagnose` from allowed_tools.
    let limited_mint = issue_and_store_agent_token(
        vault.as_ref(),
        "limited-agent",
        vec!["*".to_string()],
        vec![
            "smx_list_handles".to_string(),
            "smx_list_providers".to_string(),
        ],
        120,
    )?;
    let limited_tok = limited_mint.token.expose_secret().to_string();

    // 1. Stdio transport check (instructions, tools, prompts, resources)
    let (c_stdio, s_stdio) = tokio::io::duplex(64 * 1024);
    let stdio_ctx = Arc::clone(&ctx);
    let stdio_srv = tokio::spawn(async move { serve_mcp_io(stdio_ctx, full_agent, s_stdio).await });
    let stdio_client = rmcp::serve_client((), c_stdio).await?;

    let info_instructions = stdio_client
        .peer_info()
        .and_then(|i| i.instructions.clone())
        .unwrap_or_default();
    assert!(info_instructions.contains("Zero-Exposure"));

    let prompts = stdio_client.list_all_prompts().await?;
    assert_eq!(prompts.len(), 6);
    for expected in [
        "sealmux-add-api",
        "sealmux-oauth-login",
        "sealmux-connect-agent",
        "sealmux-troubleshoot",
        "sealmux-migrate-env",
        "sealmux-security-check",
    ] {
        assert!(
            prompts.iter().any(|p| p.name == expected),
            "missing prompt {expected}"
        );
    }
    let prompt_res = stdio_client
        .get_prompt(
            GetPromptRequestParams::new("sealmux-add-api").with_arguments(
                json!({ "provider": "stripe", "shell": "powershell" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await?;
    assert!(!prompt_res.messages.is_empty());

    let resources = stdio_client.list_all_resources().await?;
    assert_eq!(resources.len(), 4);
    for uri in [
        "sealmux://docs/agent-guide",
        "sealmux://registry/providers",
        "sealmux://schema/commands",
        "sealmux://catalog/errors",
    ] {
        assert!(
            resources.iter().any(|r| r.uri == uri),
            "missing resource {uri}"
        );
        let read_res = stdio_client
            .read_resource(ReadResourceRequestParams::new(uri))
            .await?;
        assert!(!serde_json::to_string(&read_res)?.is_empty());
    }

    // 2. Streamable HTTP transport check (new tools + scope refusal)
    let ct = CancellationToken::new();
    let app = build_mcp_http_router(Arc::clone(&ctx), AgentRateLimiter::new(), ct.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let http_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http_client = rmcp::serve_client(
        (),
        StreamableHttpClientTransport::with_client(
            reqwest::Client::builder().no_proxy().build()?,
            StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp"))
                .auth_header(token),
        ),
    )
    .await?;

    let get_prov = http_client
        .call_tool(
            CallToolRequestParams::new("smx_get_provider").with_arguments(
                json!({ "id_or_query": "gemini" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await?;
    assert_eq!(call_result_json(&get_prov)?["provider"]["id"], "google");

    let suggest_ps = http_client
        .call_tool(
            CallToolRequestParams::new("smx_suggest_setup").with_arguments(
                json!({ "need": "add stripe key", "shell": "powershell" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await?;
    let suggest_json = call_result_json(&suggest_ps)?;
    assert_eq!(suggest_json["provider_id"], "stripe");
    assert_eq!(suggest_json["shell"], "powershell");

    let cmd_ref = http_client
        .call_tool(
            CallToolRequestParams::new("smx_get_command_reference")
                .with_arguments(json!({ "command": "add" }).as_object().unwrap().clone()),
        )
        .await?;
    let cmd_json = call_result_json(&cmd_ref)?;
    assert_eq!(cmd_json["found"], true);
    assert_eq!(cmd_json["command"]["full_command"], "sealmux add");

    let explain = http_client
        .call_tool(
            CallToolRequestParams::new("smx_explain_error").with_arguments(
                json!({ "code_or_message": "SMX-E0006" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await?;
    assert_eq!(call_result_json(&explain)?["code"], "SMX-E0006");

    let diag = http_client
        .call_tool(CallToolRequestParams::new("smx_diagnose"))
        .await?;
    let diag_json = call_result_json(&diag)?;
    assert_eq!(diag_json["audit_chain_valid"], true);
    assert!(diag_json["credentials_count"].as_u64().unwrap_or(0) >= 2);

    // 3. Limited agent token WITHOUT `smx_diagnose` MUST be denied cleanly.
    let limited_client = rmcp::serve_client(
        (),
        StreamableHttpClientTransport::with_client(
            reqwest::Client::builder().no_proxy().build()?,
            StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp"))
                .auth_header(limited_tok),
        ),
    )
    .await?;
    let denied_err = limited_client
        .call_tool(CallToolRequestParams::new("smx_diagnose"))
        .await
        .expect_err("limited agent must be rejected from smx_diagnose")
        .to_string();
    assert!(denied_err.contains("forbidden") && denied_err.contains("smx_diagnose"));

    limited_client.cancel().await?;
    http_client.cancel().await?;
    stdio_client.cancel().await?;
    stdio_srv.await??;
    ct.cancel();
    http_srv.abort();
    Ok(())
}

#[tokio::test]
async fn mcp_tools_stay_within_the_model_token_budget_and_never_return_raw_secrets()
-> anyhow::Result<()> {
    const PIN: &str = "90817263540918";
    let big_body = json!({
        "items": (0..5000).map(|i| json!({ "id": i, "name": "çok" })).collect::<Vec<_>>(),
    })
    .to_string();
    let upstream_body = big_body.clone();
    let upstream = MockTlsServer::spawn(move |_req| {
        let body = upstream_body.clone();
        async move {
            http::Response::builder()
                .header("content-type", "application/json")
                .header("set-cookie", "sid=session-cookie-value")
                .header("strict-transport-security", "max-age=1")
                .header("x-ratelimit-remaining", "41")
                .body(bytes::Bytes::from(body))
                .unwrap()
        }
    })
    .await?;
    let (_tmp, ctx, vault, token) = setup_test_ctx(vec![upstream.cert_der.to_vec()])?;
    let agent_rec = vault
        .find_agent_token_by_hash(&sealmux_core::crypto::sha256_hex(token.as_bytes()))?
        .expect("token persisted");
    let agent = sealmux_policy::AuthenticatedAgent { record: agent_rec };
    vault.upsert_credential(NewCredential {
        handle: "numeric_pin".to_string(),
        payload: CredentialPayload::ApiKey {
            value: PIN.to_string(),
            header_template: None,
        },
        allowed_domains: vec!["127.0.0.1".to_string()],
        injection_policy: InjectionPolicy::default(),
        tags: vec![PIN.to_string()],
        provider_id: None,
        account_label: None,
    })?;

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    tokio::spawn(serve_mcp_io(ctx, agent, server_stream));
    let client = rmcp::serve_client((), client_stream).await?;
    let call = async |tool: &'static str, args: Value| {
        client
            .call_tool(
                CallToolRequestParams::new(tool).with_arguments(args.as_object().unwrap().clone()),
            )
            .await
    };
    let size = |v: &Value| v.to_string().len();

    // Fixed cost of having SealMux connected, and the two formerly unbounded listings.
    let tools = serde_json::to_value(client.list_all_tools().await?)?;
    assert!(
        size(&tools) < 20_000,
        "tools/list is {} bytes",
        size(&tools)
    );
    let all = call_result_json(&call("smx_list_providers", json!({})).await?)?;
    assert!(
        size(&all) < 24_000,
        "provider index is {} bytes",
        size(&all)
    );
    let commands = call_result_json(&call("smx_get_command_reference", json!({})).await?)?;
    assert!(
        size(&commands) < 8_000,
        "command index is {} bytes",
        size(&commands)
    );

    let found = call_result_json(&call("smx_list_providers", json!({ "query": "stripe" })).await?)?;
    assert_eq!(found["providers"][0]["id"], "stripe");
    assert_eq!(
        found["providers"][0]["allowed_domains"][0],
        "api.stripe.com"
    );

    // Large bodies are cut on a character boundary and say so; headers are trimmed.
    let url = format!("https://{}/items", upstream.addr);
    let cut = call_result_json(
        &call(
            "smx_http_request",
            json!({ "method": "GET", "url": url, "max_body_bytes": 1000 }),
        )
        .await?,
    )?;
    assert_eq!(cut["body_truncated"], true);
    assert_eq!(cut["body_total_bytes"], big_body.len());
    assert!(big_body.starts_with(cut["body"].as_str().unwrap()));
    assert!(cut["body"].as_str().unwrap().len() <= 1000);
    assert_eq!(cut["headers"]["x-ratelimit-remaining"], "41");
    assert!(cut["headers"].get("strict-transport-security").is_none());
    assert!(!cut.to_string().contains("session-cookie-value"));

    let picked = call_result_json(
        &call(
            "smx_http_request",
            json!({ "method": "GET", "url": url, "json_pointer": "/items/4999/id" }),
        )
        .await?,
    )?;
    assert_eq!(picked["body"], "4999");
    assert_eq!(picked["json_pointer_matched"], true);
    assert!(picked.get("body_truncated").is_none());

    let handles = call("smx_list_handles", json!({})).await?;
    assert!(!serde_json::to_string(&handles)?.contains(PIN));
    Ok(())
}

#[tokio::test]
async fn refused_http_request_is_read_before_the_answer() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (_tmp, ctx, _vault, _token) = setup_test_ctx(vec![])?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = build_mcp_http_router(
        ctx,
        AgentRateLimiter::new(),
        tokio_util::sync::CancellationToken::new(),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let mut client = tokio::net::TcpStream::connect(addr).await?;
    // Two refused requests on one connection, each body sent after its headers. Closing early
    // would reset the connection and hide the 401 from the client.
    for _ in 0..2 {
        let head = format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer wrong\r\nContent-Length: 4\r\n\r\n"
        );
        client.write_all(head.as_bytes()).await?;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        client.write_all(b"body").await?;
        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut buf))
            .await??;
        let answer = String::from_utf8_lossy(&buf[..n]);
        assert!(answer.starts_with("HTTP/1.1 401"), "{answer}");
        assert!(
            !answer.to_ascii_lowercase().contains("connection: close"),
            "{answer}"
        );
    }
    server.abort();
    Ok(())
}

#[tokio::test]
async fn agents_name_and_request_records_without_seeing_them() -> anyhow::Result<()> {
    const ADDRESS: &str = "Example Street 12 Flat 3";
    const HOST: &str = "198.51.100.77";
    let (_tmp, ctx, vault, _) = setup_test_ctx(vec![])?;
    let store = |handle: &str, tags: &[&str], label: Option<&str>, payload| {
        vault.upsert_credential(NewCredential {
            handle: handle.to_string(),
            allowed_domains: vec![],
            injection_policy: InjectionPolicy::default(),
            tags: tags.iter().map(|t| (*t).to_string()).collect(),
            provider_id: None,
            account_label: label.map(str::to_string),
            payload,
        })
    };
    let record = || CredentialPayload::KvBundle {
        fields: [("address".to_string(), ADDRESS.to_string())].into(),
    };
    store("record", &[AUTO_NAME_TAG], None, record())?;
    store("owner_named", &[], None, record())?;
    store("private_diary", &[AUTO_NAME_TAG], None, record())?;
    store(
        "work_key",
        &[],
        Some("owner@example.com"),
        CredentialPayload::ApiKey {
            value: "work-key-value-123".to_string(),
            header_template: None,
        },
    )?;
    store(
        "box",
        &[],
        None,
        CredentialPayload::SshServer {
            host: HOST.to_string(),
            port: 22,
            username: "ubuntu".to_string(),
            private_key: None,
            passphrase: None,
            password: Some("box-password-123".to_string()),
            sudo: SudoMode::Passwordless,
            sudo_password: None,
            host_key: None,
        },
    )?;

    // This agent may use everything here except `private_diary`.
    let minted = issue_and_store_agent_token(
        ctx.vault.as_ref(),
        "scoped-agent",
        ["record", "home", "owner_named", "work_key", "box"]
            .map(str::to_string)
            .to_vec(),
        vec!["*".to_string()],
        200,
    )?;
    let record = vault
        .find_agent_token_by_hash(&sealmux_core::crypto::sha256_hex(
            minted.token.expose_secret().as_bytes(),
        ))?
        .expect("token persisted");
    let agent = sealmux_policy::AuthenticatedAgent { record };
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_ctx = Arc::clone(&ctx);
    tokio::spawn(async move { serve_mcp_io(server_ctx, agent, server_stream).await });
    let client = rmcp::serve_client((), client_stream).await?;
    let call = |tool: &'static str, args: Value| {
        let client = &client;
        async move {
            let args = args.as_object().expect("object").clone();
            client
                .call_tool(CallToolRequestParams::new(tool).with_arguments(args))
                .await
        }
    };

    let list = call("smx_list_handles", json!({})).await?;
    let text = serde_json::to_string(&list)?;
    for hidden in [
        ADDRESS,
        HOST,
        "owner@example.com",
        "private_diary",
        "ubuntu",
    ] {
        assert!(!text.contains(hidden), "list shows {hidden}");
    }
    let list = call_result_json(&list)?;
    let handles = list["handles"].as_array().expect("handles");
    let of = |name: &str| {
        handles
            .iter()
            .find(|h| h["handle"] == name)
            .expect("handle")
    };
    assert_eq!(of("record")["fields"], json!(["address"]));
    assert_eq!(of("box")["kind"], "ssh_server");

    // Naming: only automatic names, never a taken one, never outside the token's scope.
    let rename = |from: &str, to: &str| json!({ "handle": from, "new_handle": to });
    for (from, to) in [("owner_named", "home"), ("record", "work_key")] {
        let refused = call("smx_organize", rename(from, to)).await?;
        assert_eq!(refused.is_error, Some(true), "{from} -> {to}");
    }
    assert!(
        call("smx_organize", rename("record", "elsewhere"))
            .await
            .is_err()
    );
    assert!(
        call("smx_organize", rename("private_diary", "home"))
            .await
            .is_err()
    );
    let args = json!({ "handle": "record", "new_handle": "home", "description": "Home\naddress" });
    let named = call_result_json(&call("smx_organize", args).await?)?;
    assert_eq!(
        named,
        json!({ "handle": "home", "description": "Home address" })
    );
    let again = call(
        "smx_organize",
        json!({ "handle": "home", "description": "x" }),
    )
    .await?;
    assert_eq!(again.is_error, Some(true), "a name is chosen once");
    let home = vault.get_credential_by_handle("home")?.expect("renamed");
    assert_eq!(
        home.payload()
            .resolve_field(Some("address"))
            .expect("kept")
            .expose_secret(),
        ADDRESS
    );

    // Access is asked for, never taken.
    let ask = |args: Value| call("smx_request_access", args);
    let why = "fill in an order";
    for bad in [
        json!({ "handle": "home", "purpose": why }),
        json!({ "handle": "box", "purpose": why, "domains": ["shop.example.com"] }),
        json!({ "handle": "work_key", "purpose": why, "domains": ["evil.example.com"] }),
        json!({ "handle": "home", "purpose": why, "servers": ["work_key"] }),
        json!({ "handle": "home", "purpose": why, "servers": ["private_diary"] }),
    ] {
        assert!(ask(bad.clone()).await.is_err(), "{bad}");
    }
    let asked = ask(json!({
        "handle": "home", "purpose": why, "domains": ["shop.example.com"], "servers": ["box"]
    }))
    .await?;
    let asked = call_result_json(&asked)?;
    assert_eq!(asked["status"], "pending");
    let home = vault
        .get_credential_by_handle("home")?
        .expect("still there");
    assert!(home.meta.allowed_domains.is_empty());
    assert!(home.meta.injection_policy.allowed_servers.is_empty());

    let request = json!({ "provider": "record", "purpose": why, "scopes": ["server:work_key"] });
    assert!(call("smx_request_credential", request).await.is_err());
    let request = json!({ "provider": "record", "purpose": why, "scopes": ["server:box"] });
    call("smx_request_credential", request).await?;

    // The owner never confirmed this server, so nothing connects and its address stays hidden.
    let ran = call("smx_ssh_exec", json!({ "handle": "box", "command": "id" })).await?;
    let text = serde_json::to_string(&ran)?;
    assert_eq!(ran.is_error, Some(true));
    assert!(text.contains("SMX-E0025") && !text.contains(HOST), "{text}");
    let foreign = json!({
        "handle": "box", "command": "env", "secret_env": { "A": "{{smx:private_diary.address}}" }
    });
    assert!(call("smx_ssh_exec", foreign).await.is_err());

    vault.set_kill_switch(true)?;
    for (tool, args) in [
        ("smx_ssh_exec", json!({ "handle": "box", "command": "id" })),
        (
            "smx_organize",
            json!({ "handle": "home", "description": "x" }),
        ),
        (
            "smx_request_access",
            json!({ "handle": "home", "purpose": why, "servers": ["box"] }),
        ),
    ] {
        let err = call(tool, args).await.expect_err("kill-switch");
        assert!(
            err.to_string().contains("SEALMUX_KILL_SWITCH_ACTIVE"),
            "{err}"
        );
    }
    Ok(())
}
