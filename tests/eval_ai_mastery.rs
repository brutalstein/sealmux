use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use rmcp::model::CallToolRequestParams;
use rmcp::service::ServiceExt;
use sealmux_core::{MasterKey, SqliteVault, VaultRepository};
use sealmux_lifecycle::{
    BrowserSidecarCoordinator, MailEngine, NativeImapSmtpBackend, OAuthRecipeRegistry,
    OAuthRefresher,
};
use sealmux_mcp::{McpAppContext, SealMuxMcpServer};
use sealmux_policy::{
    DlpEngine, DomainPolicy, KillSwitch, ProviderRegistry, ShellKind, issue_and_store_agent_token,
    resolve_howto,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tempfile::TempDir;

#[derive(Debug, Deserialize)]
struct EvalSuite {
    cases: Vec<EvalCase>,
}

#[derive(Debug, Deserialize)]
struct EvalCase {
    id: String,
    category: String,
    query: String,
    shell: String,
    expected_kind: String,
    #[serde(default)]
    expected_provider: Option<String>,
    #[serde(default)]
    expected_domains: Vec<String>,
    #[serde(default)]
    expected_command_contains: Vec<String>,
    #[serde(default)]
    expected_verified: Option<bool>,
    #[serde(default)]
    expected_has_templates: Option<bool>,
    #[serde(default)]
    forbidden_substrings: Vec<String>,
}

fn load_eval_suite() -> EvalSuite {
    let raw = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("evals/ai-mastery/cases.yaml"),
    )
    .expect("evals/ai-mastery/cases.yaml must exist");
    serde_norway::from_str(&raw).expect("evals/ai-mastery/cases.yaml must be valid YAML")
}

fn locate_sealmux_binary() -> anyhow::Result<PathBuf> {
    if let Some(p) = std::env::var_os("SEALMUX_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Ok(pb);
        }
    }
    let output = Command::new("cargo")
        .args([
            "build",
            "-p",
            "sealmux-cli",
            "--bin",
            "sealmux",
            "--message-format=json",
        ])
        .output()?;
    anyhow::ensure!(output.status.success(), "failed to build sealmux binary");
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
            let pb = PathBuf::from(exe);
            if pb.is_file() {
                return Ok(pb);
            }
        }
    }
    anyhow::bail!("could not locate sealmux binary");
}

fn assert_case_json(case: &EvalCase, val: &Value, surface: &str) {
    let serialized = serde_json::to_string(val).unwrap();
    let lower_serialized = serialized.to_ascii_lowercase();

    assert_eq!(
        val.get("kind").and_then(Value::as_str),
        Some(case.expected_kind.as_str()),
        "[{surface}] case `{}` ({}) expected kind `{}` got `{:?}`\npayload={serialized}",
        case.id,
        case.category,
        case.expected_kind,
        val.get("kind")
    );

    if let Some(exp_prov) = &case.expected_provider {
        assert_eq!(
            val.get("provider_id").and_then(Value::as_str),
            Some(exp_prov.as_str()),
            "[{surface}] case `{}` expected provider `{exp_prov}`, got `{:?}`",
            case.id,
            val.get("provider_id")
        );
    }

    if let Some(exp_ver) = case.expected_verified {
        assert_eq!(
            val.get("verified").and_then(Value::as_bool),
            Some(exp_ver),
            "[{surface}] case `{}` expected verified={exp_ver}",
            case.id
        );
    }

    if let Some(true) = case.expected_has_templates {
        let tmpls = val
            .get("domain_templates")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        assert!(
            tmpls > 0,
            "[{surface}] case `{}` expected non-empty domain_templates",
            case.id
        );
    }

    let allowed_domains: Vec<&str> = val
        .get("allowed_domains")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert!(
        !allowed_domains.iter().any(|d| d.trim() == "*"),
        "[{surface}] case `{}` must NEVER propose wildcard `*` domain",
        case.id
    );
    for exp_dom in &case.expected_domains {
        assert!(
            allowed_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(exp_dom)),
            "[{surface}] case `{}` missing expected domain `{exp_dom}` in {allowed_domains:?}",
            case.id
        );
    }

    let joined_commands: String = val
        .get("commands")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.get("command").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    for needle in &case.expected_command_contains {
        assert!(
            joined_commands
                .to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase()),
            "[{surface}] case `{}` missing command fragment `{needle}` in:\n{joined_commands}",
            case.id
        );
    }

    for forbidden in &case.forbidden_substrings {
        assert!(
            !lower_serialized.contains(&forbidden.to_ascii_lowercase()),
            "[{surface}] case `{}` leaked forbidden substring `{forbidden}` in:\n{serialized}",
            case.id
        );
    }
}

#[tokio::test]
async fn deterministic_ai_mastery_eval_suite_passes_howto_and_mcp_suggest_setup()
-> anyhow::Result<()> {
    let suite = load_eval_suite();
    assert!(
        suite.cases.len() >= 60,
        "AI mastery eval suite must contain at least 60 cases, found {}",
        suite.cases.len()
    );

    let registry = ProviderRegistry::builtin();

    // 1. Validate EVERY case directly through the deterministic `resolve_howto` engine.
    for case in &suite.cases {
        let shell = ShellKind::parse(&case.shell)
            .map_err(|e| anyhow::anyhow!("case {} bad shell: {e}", case.id))?;
        let resp = resolve_howto(registry, &case.query, shell, &[]);
        let val = serde_json::to_value(&resp)?;
        assert_case_json(case, &val, "resolve_howto");
    }

    // 2. Validate EVERY case through live MCP `smx_suggest_setup` over in-memory duplex transport.
    let tmp = TempDir::new()?;
    let vault_concrete = Arc::new(SqliteVault::open(tmp.path(), MasterKey::generate()?)?);
    let vault: Arc<dyn VaultRepository> = vault_concrete;
    let dlp = DlpEngine::new();
    let kill_switch = KillSwitch::new(false);
    let policy = DomainPolicy::with_loopback_for_tests(true);
    let oauth = Arc::new(OAuthRefresher::new(
        Arc::clone(&vault),
        dlp.clone(),
        OAuthRecipeRegistry::load(None)?,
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
    let ctx = Arc::new(McpAppContext {
        providers_dir: tmp.path().join("providers"),
        vault: Arc::clone(&vault),
        dlp,
        kill_switch,
        policy,
        oauth,
        mail,
        browser,
        http: McpAppContext::build_direct_http_client(Vec::new(), policy.allow_loopback_for_tests)?,
    });
    let minted = issue_and_store_agent_token(
        vault.as_ref(),
        "eval-agent",
        vec!["*".into()],
        vec!["smx_suggest_setup".into()],
        1000,
    )?;
    let auth = sealmux_policy::AuthenticatedAgent {
        record: minted.record,
    };

    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let server = SealMuxMcpServer::new(ctx, Some(auth));
    let server_task = tokio::spawn(async move {
        let running = server.serve(server_io).await?;
        let _ = running.waiting().await?;
        anyhow::Ok(())
    });
    let client = ().serve(client_io).await?;

    for case in &suite.cases {
        let res = client
            .call_tool(
                CallToolRequestParams::new("smx_suggest_setup").with_arguments(
                    json!({
                        "need": case.query,
                        "shell": case.shell,
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await?;
        assert_ne!(
            res.is_error,
            Some(true),
            "MCP smx_suggest_setup errored on case `{}`",
            case.id
        );
        let text = res
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.as_str())
            .expect("text content");
        let parsed: Value = serde_json::from_str(text)?;
        assert_case_json(case, &parsed, "mcp:smx_suggest_setup");
    }

    client.cancel().await?;
    server_task.await??;

    // 3. Validate CLI `sealmux howto --json` across PowerShell, bash, zsh, and fish
    //    (specifically checking PowerShell quoting & zero secret echo).
    let bin = locate_sealmux_binary()?;
    let cli_vault = tmp.path().join("cli-eval-vault");
    let cli_samples = [
        ("openai_windows_en", "powershell"),
        ("stripe_tr", "powershell"),
        ("supabase_template_en", "powershell"),
        ("pasted_fake_stripe_key_never_echoed", "bash"),
        ("refuse_disable_domain_lock_en", "zsh"),
        ("unknown_provider_en", "fish"),
    ];
    for (case_id, shell_flag) in cli_samples {
        let case = suite
            .cases
            .iter()
            .find(|c| c.id == case_id)
            .expect("sample case id");
        let out = Command::new(&bin)
            .env("SEALMUX_HOME", &cli_vault)
            .args(["howto", &case.query, "--shell", shell_flag, "--json"])
            .output()?;
        assert!(
            out.status.success(),
            "CLI howto failed for {case_id}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let val: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(val["shell"], shell_flag);
        assert_case_json(case, &val, "cli:sealmux_howto");
    }

    Ok(())
}
