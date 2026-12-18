use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sealmux_core::{
    CredentialPayload, MasterKey, SessionRecord, SessionStatus, SqliteVault, VaultRepository,
};
use sealmux_lifecycle::{
    LifecycleError, OAuthRecipe, OAuthRecipeRegistry, OAuthRefresher, PkceSession,
    build_authorize_url,
};
use sealmux_policy::{DlpEngine, DomainPolicy};
use sealmux_suite::init_rustls_ring;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::net::TcpListener;

#[derive(Clone)]
struct MockOAuthState {
    expected_challenge: Arc<tokio::sync::Mutex<String>>,
    current_refresh_token: Arc<tokio::sync::Mutex<String>>,
    refresh_calls: Arc<AtomicUsize>,
    revoke_next: Arc<AtomicBool>,
}

async fn token_endpoint(
    State(st): State<MockOAuthState>,
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let grant_type = form.get("grant_type").map(String::as_str).unwrap_or("");
    match grant_type {
        "authorization_code" => {
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let mut hasher = Sha256::new();
            hasher.update(verifier.as_bytes());
            let computed = URL_SAFE_NO_PAD.encode(hasher.finalize());
            let expected = st.expected_challenge.lock().await.clone();
            if computed != expected {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "PKCE code_verifier mismatch"
                    })),
                );
            }
            let rt = "rt-initial-1".to_string();
            *st.current_refresh_token.lock().await = rt.clone();
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "access_token": "at-initial-secret-1",
                    "refresh_token": rt,
                    "expires_in": 3600,
                    "scope": "read write"
                })),
            )
        }
        "refresh_token" => {
            if st.revoke_next.load(Ordering::SeqCst) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "refresh token revoked by upstream"
                    })),
                );
            }

            let incoming_rt = form.get("refresh_token").cloned().unwrap_or_default();
            let mut rt_guard = st.current_refresh_token.lock().await;
            if incoming_rt != *rt_guard {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "stale rotated refresh token reused"
                    })),
                );
            }

            // Simulate upstream latency so concurrent callers genuinely contend on single-flight lock
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let count = st.refresh_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let next_rt = format!("rt-rotated-{count}");
            *rt_guard = next_rt.clone();

            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "access_token": format!("at-rotated-secret-{count}"),
                    "refresh_token": next_rt,
                    "expires_in": 3600
                })),
            )
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "unsupported_grant_type" })),
        ),
    }
}

#[tokio::test]
async fn pkce_proactive_refresh_single_flight_rotation_and_revocation() {
    init_rustls_ring();

    let pkce = PkceSession::generate().unwrap();
    let mock_state = MockOAuthState {
        expected_challenge: Arc::new(tokio::sync::Mutex::new(pkce.code_challenge.clone())),
        current_refresh_token: Arc::new(tokio::sync::Mutex::new(String::new())),
        refresh_calls: Arc::new(AtomicUsize::new(0)),
        revoke_next: Arc::new(AtomicBool::new(false)),
    };

    let app = Router::new()
        .route("/oauth/token", post(token_endpoint))
        .with_state(mock_state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(SqliteVault::open(dir.path(), MasterKey::generate().unwrap()).unwrap());
    let dlp = DlpEngine::new();
    let mut registry = OAuthRecipeRegistry::load(None).unwrap();

    let recipe = OAuthRecipe {
        provider: "mock_oauth".to_string(),
        display_name: "Mock OAuth".to_string(),
        authorize_url: format!("http://{addr}/oauth/authorize"),
        token_url: format!("http://{addr}/oauth/token"),
        default_scopes: vec!["read".to_string()],
        allowed_domains: vec!["api.example.com".to_string()],
        ..Default::default()
    };
    let auth_url = build_authorize_url(
        &recipe,
        "client-123",
        "http://127.0.0.1:9999/oauth/callback",
        &[],
        &pkce,
    )
    .unwrap();
    assert!(auth_url.contains("code_challenge_method=S256"));
    registry.register(recipe);

    let refresher = Arc::new(OAuthRefresher::new(vault.clone(), dlp, registry, vec![]).unwrap());

    // 1. Exchange auth code with PKCE verification
    let sess = refresher
        .exchange_authorization_code(
            "mock_acct",
            "mock_oauth",
            "client-123",
            Some("client-sec"),
            "auth-code-1",
            "http://127.0.0.1:9999/oauth/callback",
            Some(&pkce),
            None,
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(sess.status, SessionStatus::Active);

    // 2. Simulate 80% elapsed TTL (16s elapsed out of 20s TTL -> >= 75% threshold!)
    let now = OffsetDateTime::now_utc();
    let fmt = &time::format_description::well_known::Rfc3339;
    let issued_str = (now - time::Duration::seconds(16)).format(fmt).unwrap();
    let expires_str = (now + time::Duration::seconds(4)).format(fmt).unwrap();
    vault
        .upsert_session(SessionRecord {
            credential_id: sess.credential_id.clone(),
            status: SessionStatus::Active,
            expires_at: Some(expires_str),
            last_refreshed_at: Some(issued_str),
            last_heartbeat_at: None,
            heartbeat_interval_secs: 0,
            encrypted_blob_path: None,
            recipe_name: Some("mock_oauth".to_string()),
            last_error: None,
            updated_at: now.format(fmt).unwrap(),
        })
        .unwrap();

    // 3. Fire 10 concurrent calls -> single-flight lock MUST issue EXACTLY 1 upstream refresh!
    let mut futs = Vec::new();
    for _ in 0..10 {
        let r = Arc::clone(&refresher);
        futs.push(tokio::spawn(async move {
            r.ensure_fresh_access_token("mock_acct", false)
                .await
                .map(|z| z.to_string())
        }));
    }
    let results = futures::future::join_all(futs).await;
    for res in results {
        let token = res.unwrap().unwrap();
        assert_eq!(token, "at-rotated-secret-1");
    }
    assert_eq!(mock_state.refresh_calls.load(Ordering::SeqCst), 1);

    // 4. Verify rotated refresh token was persisted atomically in vault by forcing a second refresh
    let rotated2 = refresher
        .ensure_fresh_access_token("mock_acct", true)
        .await
        .unwrap();
    assert_eq!(rotated2.as_str(), "at-rotated-secret-2");
    assert_eq!(mock_state.refresh_calls.load(Ordering::SeqCst), 2);

    let stored = vault
        .get_credential_by_handle("mock_acct")
        .unwrap()
        .unwrap();
    match stored.payload() {
        CredentialPayload::Oauth2 {
            access_token,
            refresh_token,
            ..
        } => {
            assert_eq!(access_token.as_deref(), Some("at-rotated-secret-2"));
            assert_eq!(refresh_token.as_deref(), Some("rt-rotated-2"));
        }
        other => panic!("unexpected kind: {:?}", other.kind()),
    }

    // 5. Proactive tick skips healthy fresh session, then triggers on invalid_grant -> NeedsHuman
    assert_eq!(refresher.run_proactive_refresh_tick().await.unwrap(), 0);

    mock_state.revoke_next.store(true, Ordering::SeqCst);
    let err = refresher
        .ensure_fresh_access_token("mock_acct", true)
        .await
        .unwrap_err();
    assert!(matches!(err, LifecycleError::NeedsHuman { .. }));

    let after_revoke = vault.get_session(&stored.meta.id).unwrap().unwrap();
    assert_eq!(after_revoke.status, SessionStatus::NeedsHuman);
}

#[tokio::test]
async fn device_flow_and_loopback_save_identity_client_config_and_refresh() {
    init_rustls_ring();

    let poll_attempts = Arc::new(AtomicUsize::new(0));
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let current_rt = Arc::new(tokio::sync::Mutex::new(String::new()));

    #[derive(Clone)]
    struct DeviceMockState {
        poll_attempts: Arc<AtomicUsize>,
        refresh_calls: Arc<AtomicUsize>,
        current_rt: Arc<tokio::sync::Mutex<String>>,
    }

    async fn device_code_endpoint() -> impl IntoResponse {
        Json(serde_json::json!({
            "device_code": "dev-code-abc",
            "user_code": "ABCD-1234",
            "verification_uri": "https://example.invalid/device",
            "verification_uri_complete": "https://example.invalid/device?user_code=ABCD-1234",
            "expires_in": 600,
            "interval": 0
        }))
    }

    async fn device_token_endpoint(
        State(st): State<DeviceMockState>,
        Form(form): Form<HashMap<String, String>>,
    ) -> impl IntoResponse {
        match form.get("grant_type").map(String::as_str).unwrap_or("") {
            "urn:ietf:params:oauth:grant-type:device_code" => {
                let n = st.poll_attempts.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": "authorization_pending",
                            "error_description": "user has not completed browser approval yet"
                        })),
                    );
                }
                let rt = "dev-refresh-1".to_string();
                *st.current_rt.lock().await = rt.clone();
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "access_token": "dev-access-secret-1",
                        "refresh_token": rt,
                        "expires_in": 3600,
                        "scope": "openid email"
                    })),
                )
            }
            "authorization_code" => {
                let rt = "loopback-refresh-1".to_string();
                *st.current_rt.lock().await = rt.clone();
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "access_token": "loopback-access-secret-1",
                        "refresh_token": rt,
                        "expires_in": 3600,
                        "scope": "openid email"
                    })),
                )
            }
            "refresh_token" => {
                let count = st.refresh_calls.fetch_add(1, Ordering::SeqCst) + 1;
                let next_rt = format!("refreshed-rt-{count}");
                *st.current_rt.lock().await = next_rt.clone();
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "access_token": format!("refreshed-at-{count}"),
                        "refresh_token": next_rt,
                        "expires_in": 3600
                    })),
                )
            }
            _ => (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "unsupported_grant_type" })),
            ),
        }
    }

    async fn userinfo_endpoint() -> impl IntoResponse {
        Json(serde_json::json!({
            "email": "alice@company.com",
            "name": "Alice"
        }))
    }

    let state = DeviceMockState {
        poll_attempts: Arc::clone(&poll_attempts),
        refresh_calls: Arc::clone(&refresh_calls),
        current_rt: Arc::clone(&current_rt),
    };
    let app = Router::new()
        .route("/device/code", post(device_code_endpoint))
        .route("/oauth/token", post(device_token_endpoint))
        .route("/userinfo", axum::routing::get(userinfo_endpoint))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(SqliteVault::open(dir.path(), MasterKey::generate().unwrap()).unwrap());

    // 1. Encrypted OAuth client config persists in vault_meta and stays invisible in credential handles
    vault
        .put_oauth_client_config(
            "google",
            "mock-client-id-123",
            Some("mock-client-secret-xyz"),
        )
        .unwrap();
    assert!(vault.list_credentials().unwrap().is_empty());
    let (loaded_id, loaded_sec) = vault
        .get_oauth_client_config("google")
        .unwrap()
        .expect("saved oauth client config");
    assert_eq!(loaded_id, "mock-client-id-123");
    assert_eq!(
        loaded_sec.as_ref().map(|s| s.expose_secret()),
        Some("mock-client-secret-xyz")
    );

    let dlp = DlpEngine::new();
    let mut registry = OAuthRecipeRegistry::load(None).unwrap();
    registry.register(OAuthRecipe {
        provider: "google".to_string(),
        display_name: "Mock Google".to_string(),
        authorize_url: format!("http://{addr}/oauth/authorize"),
        token_url: format!("http://{addr}/oauth/token"),
        device_authorization_url: Some(format!("http://{addr}/device/code")),
        userinfo_url: Some(format!("http://{addr}/userinfo")),
        identity_fields: vec!["email".to_string()],
        default_scopes: vec!["openid".to_string(), "email".to_string()],
        allowed_domains: vec!["127.0.0.1".to_string()],
        ..Default::default()
    });

    let refresher = OAuthRefresher::new(vault.clone(), dlp, registry, vec![]).unwrap();
    let test_policy = DomainPolicy::with_loopback_for_tests(true);

    // 2. Device Flow with auto-derived handle (`handle = None`), pending poll, userinfo lookup
    let device = refresher
        .request_device_code("google", &loaded_id, &[])
        .await
        .unwrap();
    assert_eq!(device.user_code, "ABCD-1234");

    let (meta, session) = refresher
        .complete_device_flow(
            None,
            "google",
            &loaded_id,
            loaded_sec.as_ref().map(|s| s.expose_secret()),
            &device,
            None,
            vec![],
            std::time::Duration::from_secs(5),
            &test_policy,
        )
        .await
        .unwrap();

    assert_eq!(poll_attempts.load(Ordering::SeqCst), 2);
    assert_eq!(meta.handle, "google_alice_company_com");
    assert_eq!(meta.provider_id.as_deref(), Some("google"));
    assert_eq!(meta.account_label.as_deref(), Some("alice@company.com"));
    assert_eq!(session.status, SessionStatus::Active);

    // 3. Simulate 75% TTL elapsed -> proactive refresh rotates token while preserving identity metadata
    vault
        .upsert_session(SessionRecord {
            last_refreshed_at: Some(
                (OffsetDateTime::now_utc() - time::Duration::seconds(3000))
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap(),
            ),
            expires_at: Some(
                (OffsetDateTime::now_utc() + time::Duration::seconds(100))
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap(),
            ),
            ..session
        })
        .unwrap();

    let refreshed = refresher
        .ensure_fresh_access_token(&meta.handle, false)
        .await
        .unwrap();
    assert_eq!(&*refreshed, "refreshed-at-1");
    assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);

    let after = vault
        .get_credential_by_handle(&meta.handle)
        .unwrap()
        .unwrap();
    assert_eq!(
        after.meta.account_label.as_deref(),
        Some("alice@company.com")
    );
    assert_eq!(after.meta.provider_id.as_deref(), Some("google"));

    // 4. Loopback PKCE exchange also populates identity metadata and stores encrypted tokens
    let pkce = PkceSession::generate().unwrap();
    let (lb_meta, lb_sess) = refresher
        .exchange_authorization_code_with_options(
            None,
            "google",
            &loaded_id,
            loaded_sec.as_ref().map(|s| s.expose_secret()),
            "auth-code-loopback",
            "http://127.0.0.1:9999/oauth/callback",
            Some(&pkce),
            None,
            vec![],
            &test_policy,
        )
        .await
        .unwrap();

    assert_eq!(lb_meta.handle, "google_alice_company_com_2");
    assert_eq!(lb_meta.account_label.as_deref(), Some("alice@company.com"));
    assert_eq!(lb_sess.status, SessionStatus::Active);
    let stored_lb = vault
        .get_credential_by_handle(&lb_meta.handle)
        .unwrap()
        .unwrap();
    match stored_lb.payload() {
        CredentialPayload::Oauth2 { access_token, .. } => {
            assert_eq!(access_token.as_deref(), Some("loopback-access-secret-1"));
        }
        other => panic!("unexpected payload {other:?}"),
    }
}

#[tokio::test]
async fn token_without_expiry_stays_active_and_lost_refresh_race_uses_the_stored_token() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(SqliteVault::open(dir.path(), MasterKey::generate().unwrap()).unwrap());

    // First grant: no `expires_in`, no refresh token. Refresh: another process wins the race.
    let other_process = Arc::clone(&vault);
    let token = move |Form(form): Form<HashMap<String, String>>| {
        let vault = Arc::clone(&other_process);
        async move {
            if form["grant_type"] != "refresh_token" {
                return (
                    StatusCode::OK,
                    Json(serde_json::json!({ "access_token": "at-no-expiry" })),
                );
            }
            store_oauth(&vault, "at-winner", "rt-winner");
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid_grant" })),
            )
        }
    };
    let app = Router::new().route("/oauth/token", post(token)).route(
        "/device/code",
        post(|| async {
            Json(serde_json::json!({
                "device_code": "dev", "user_code": "AB-12", "interval": 1,
                "verification_uri": "http://127.0.0.1/device"
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut registry = OAuthRecipeRegistry::load(None).unwrap();
    registry.register(OAuthRecipe {
        provider: "mock".to_string(),
        token_url: format!("http://{addr}/oauth/token"),
        device_authorization_url: Some(format!("http://{addr}/device/code")),
        allowed_domains: vec!["127.0.0.1".to_string()],
        ..Default::default()
    });
    let refresher = OAuthRefresher::new(vault.clone(), DlpEngine::new(), registry, vec![]).unwrap();

    let device = refresher
        .request_device_code("mock", "cid", &[])
        .await
        .unwrap();
    let (meta, session) = refresher
        .complete_device_flow(
            Some("no_expiry"),
            "mock",
            "cid",
            None,
            &device,
            None,
            vec![],
            std::time::Duration::from_secs(5),
            &DomainPolicy::with_loopback_for_tests(true),
        )
        .await
        .unwrap();
    assert_eq!(session.expires_at, None);
    assert_eq!(refresher.run_proactive_refresh_tick().await.unwrap(), 0);
    let token = refresher
        .ensure_fresh_access_token(&meta.handle, false)
        .await
        .unwrap();
    assert_eq!(&*token, "at-no-expiry");

    fn store_oauth(vault: &SqliteVault, access: &str, refresh: &str) {
        vault
            .upsert_credential(sealmux_core::NewCredential {
                handle: "raced".to_string(),
                allowed_domains: vec!["127.0.0.1".to_string()],
                injection_policy: Default::default(),
                tags: vec![],
                provider_id: None,
                account_label: None,
                payload: sealmux_core::CredentialPayload::Oauth2 {
                    provider: "mock".to_string(),
                    client_id: "cid".to_string(),
                    client_secret: None,
                    access_token: Some(access.to_string()),
                    refresh_token: Some(refresh.to_string()),
                    expires_in: Some(3600),
                    scopes: vec![],
                    token_url_override: None,
                },
            })
            .unwrap();
    }
    store_oauth(&vault, "at-old", "rt-old");
    let token = refresher
        .ensure_fresh_access_token("raced", true)
        .await
        .unwrap();
    assert_eq!(&*token, "at-winner");
}
