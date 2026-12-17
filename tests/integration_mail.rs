use std::sync::Arc;

use sealmux_core::{
    ApprovalTier, CredentialPayload, InjectionPolicy, MasterKey, NewCredential, SqliteVault,
    VaultRepository,
};
use sealmux_lifecycle::{LifecycleError, MailEngine, MockMailBackend};
use sealmux_policy::DlpEngine;

#[tokio::test]
async fn mail_list_read_policy_send_and_html_otp_extraction() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(SqliteVault::open(dir.path(), MasterKey::generate().unwrap()).unwrap());
    let mail_password = "mail-app-password-secret-42";

    vault
        .upsert_credential(NewCredential {
            handle: "gmail_main".to_string(),
            allowed_domains: vec!["imap.example.com".to_string()],
            injection_policy: InjectionPolicy {
                approval_tier: ApprovalTier::Autonomous,
                ..Default::default()
            },
            tags: vec![],
            provider_id: None,
            account_label: None,
            payload: CredentialPayload::MailAccount {
                email: "alice@example.com".to_string(),
                username: None,
                password: Some(mail_password.to_string()),
                imap_host: "imap.example.com".to_string(),
                imap_port: 993,
                smtp_host: "smtp.example.com".to_string(),
                smtp_port: 465,
                oauth_handle: None,
            },
        })
        .unwrap();

    vault
        .upsert_credential(NewCredential {
            handle: "gmail_readonly".to_string(),
            allowed_domains: vec!["imap.example.com".to_string()],
            injection_policy: InjectionPolicy {
                approval_tier: ApprovalTier::Block,
                ..Default::default()
            },
            tags: vec![],
            provider_id: None,
            account_label: None,
            payload: CredentialPayload::MailAccount {
                email: "readonly@example.com".to_string(),
                username: None,
                password: Some("readonly-secret-99999".to_string()),
                imap_host: "imap.example.com".to_string(),
                imap_port: 993,
                smtp_host: "smtp.example.com".to_string(),
                smtp_port: 465,
                oauth_handle: None,
            },
        })
        .unwrap();

    let dlp = DlpEngine::new();
    dlp.rebuild_from_vault(vault.as_ref()).unwrap();

    let mock_backend = Arc::new(MockMailBackend::new());
    let otp_email = concat!(
        "From: \"Acme Security\" <no-reply@acme.example>\r\n",
        "To: alice@example.com\r\n",
        "Subject: Your Acme verification code\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "\r\n",
        "<html><body><p>Hello, your one-time verification code is <strong>482913</strong>.</p>",
        "<p>Or click <a href=\"https://acme.example/verify?token=tok_xyz789\">verify</a>.</p>",
        "<p>Debug echo: ",
        "mail-app-password-secret-42",
        "</p></body></html>\r\n"
    );
    mock_backend.push_rfc822(
        "gmail_main",
        "INBOX",
        "101",
        otp_email.as_bytes().to_vec(),
        None,
    );

    let engine = MailEngine::new(vault.clone(), dlp, mock_backend.clone(), None);

    // 1. list_messages and read_message scrub any leaked credential values
    let summaries = engine
        .list_messages("claude-code", "gmail_main", None, None, Some(10))
        .await
        .unwrap();
    assert_eq!(summaries.len(), 1);
    assert!(!summaries[0].snippet.contains(mail_password));

    let msg = engine
        .read_message("claude-code", "gmail_main", "101", None)
        .await
        .unwrap();
    assert!(!msg.text_body.contains(mail_password));
    assert!(msg.text_body.contains("[SEALMUX_REDACTED:gmail_main]"));

    // 2. extract_verification_code extracts 6-digit OTP and verification URL cleanly
    let otp = engine
        .extract_verification_code(
            "claude-code",
            "gmail_main",
            Some("no-reply@acme.example"),
            Some("verification code"),
            Some(600),
        )
        .await
        .unwrap();
    assert!(otp.found);
    assert_eq!(otp.code.as_deref(), Some("482913"));
    assert_eq!(
        otp.link.as_deref(),
        Some("https://acme.example/verify?token=tok_xyz789")
    );

    // 3. send_message respects ApprovalTier::Block vs ApprovalTier::Autonomous
    let blocked = engine
        .send_message(
            "claude-code",
            "gmail_readonly",
            &["bob@example.com".to_string()],
            "Hi",
            "Body",
        )
        .await
        .unwrap_err();
    assert!(matches!(blocked, LifecycleError::PolicyDenied(_)));
    assert!(mock_backend.sent_messages().is_empty());

    engine
        .send_message(
            "claude-code",
            "gmail_main",
            &["bob@example.com".to_string()],
            "Status",
            "All systems green.",
        )
        .await
        .unwrap();
    assert_eq!(mock_backend.sent_messages().len(), 1);
}
