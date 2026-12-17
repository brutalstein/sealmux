use std::fs;
use std::io::{self, IsTerminal, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, ExitCode};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use sealmux_cli::clipboard::{clear_clipboard, read_clipboard};
use sealmux_cli::daemon::run_daemon;
use sealmux_cli::doctor::run_doctor_with_options;
use sealmux_cli::paths::{
    DEFAULT_DAEMON_PORT, DEFAULT_PROXY_PORT, mint_disk_bootstrap_token, open_vault,
    resolve_app_data_dir, resolve_home_dir, resolve_vault_dir, should_use_headless,
};
use sealmux_cli::service::{ServiceAction, handle_service_command};
use sealmux_cli::verify::verify_saved_handle;
use sealmux_cli::wizard::{AddCommandArgs, load_provider_registry, run_add, run_status};
use sealmux_connectors::{AgentKind, ConnectOptions, ConnectorRegistry, DiscoveryContext};
use sealmux_core::crypto::sha256_hex;
use sealmux_core::unsealer::default_unsealer_for_dir;
use sealmux_core::{
    AuditDecision, CredentialPayload, CredentialRequestStatus, InjectionPolicy, NewAuditEvent,
    NewCredential, SqliteVault, VaultRepository, export_recovery_kit, restore_recovery_kit,
    validate_handle_name,
};
use sealmux_importers::{apply_import, importer_for_format};
use sealmux_lifecycle::{
    BrowserSidecarCoordinator, LoopbackCallbackServer, MailEngine, NativeImapSmtpBackend,
    OAuthRecipeRegistry, OAuthRefresher, PkceSession, build_authorize_url,
};
use sealmux_mcp::{McpAppContext, run_stdio_server};
use sealmux_policy::{
    AgentRateLimiter, AuthenticatedAgent, DlpEngine, DomainPolicy, KillSwitch,
    issue_and_store_agent_token, propose_handle, validate_domain_pattern,
};
use sealmux_proxy::{
    ProxyState, RunEnvMapping, ensure_root_ca, run_wrapped_command, spawn_proxy_server,
};
use secrecy::ExposeSecret;
use secrecy::zeroize::Zeroizing;
use serde_json::json;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "sealmux",
    version,
    about = "SealMux — Zero-Exposure AI Credential Broker & Persistent Session Multiplexer"
)]
struct Cli {
    /// Override vault directory (defaults to SEALMUX_HOME or ~/.sealmux).
    #[arg(long, global = true, value_name = "DIR")]
    vault: Option<PathBuf>,

    /// Output structured machine-readable JSON on stdout where supported.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize the SealMux encrypted vault, unsealer, Local Root CA, and optional OS autostart.
    Init {
        /// Force permission-hardened machine keyfile unsealing (WSL2 / headless Linux / CI).
        #[arg(long)]
        headless: bool,
        /// Skip installing the OS background autostart service.
        #[arg(long)]
        no_service: bool,
        /// Export an encrypted recovery kit immediately after initialization.
        #[arg(long, value_name = "FILE")]
        export_recovery: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_DAEMON_PORT)]
        port: u16,
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        proxy_port: u16,
        /// Automatically connect detected AI agents during guided setup without extra prompts.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Run guided onboarding prompts even when stdin is scripted or headless.
        #[arg(long)]
        guided: bool,
        /// Skip guided onboarding prompts (initialize vault, CA & service only).
        #[arg(long)]
        no_guided: bool,
    },

    /// Run the SealMux background daemon (MCP HTTP, Web UI Control Center, Egress Proxy & Refreshers).
    Daemon {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = DEFAULT_DAEMON_PORT)]
        port: u16,
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        proxy_port: u16,
        /// Explicitly allow binding beyond 127.0.0.1 (requires external TLS/firewall).
        #[arg(long)]
        allow_non_loopback: bool,
        #[arg(long)]
        headless: bool,
    },

    /// Manage the native OS autostart background service (Task Scheduler / launchd / systemd --user).
    Service {
        #[command(subcommand)]
        action: ServiceAction,
        #[arg(long, default_value_t = DEFAULT_DAEMON_PORT)]
        port: u16,
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        proxy_port: u16,
        #[arg(long)]
        dry_run: bool,
    },

    /// Add or update a credential (interactive wizard by default, or `<provider>` shortcut / explicit flags).
    Add {
        /// Optional handle name or provider shortcut (e.g. `github`, `openai`). Omit to launch the interactive wizard.
        target: Option<String>,
        /// Explicit credential handle override (e.g. `github_work`).
        #[arg(long)]
        handle: Option<String>,
        /// Explicit provider ID (e.g. `github`, `openai`, `anthropic`).
        #[arg(long)]
        provider: Option<String>,
        /// Credential kind: api_key | login_password | totp_secret | mail_account | oauth2 | web_session | kv_bundle.
        #[arg(long)]
        kind: Option<String>,
        /// Comma-separated or repeated allowed target domains (e.g. api.openai.com).
        #[arg(long, value_delimiter = ',')]
        domains: Vec<String>,
        /// Read plaintext secret value (or structured JSON object for non-API-key kinds) from stdin.
        #[arg(long)]
        from_stdin: bool,
        /// Read secret once from clipboard and offer to clear it immediately.
        #[arg(long)]
        from_clipboard: bool,
        /// Inline secret string (prefer interactive paste, --from-clipboard, or --from-stdin).
        #[arg(long)]
        secret: Option<String>,
        /// Optional username (for login_password / web_session / mail_account).
        #[arg(long)]
        username: Option<String>,
        /// Optional TOTP otpauth URI or Base32 secret.
        #[arg(long)]
        totp: Option<String>,
        /// Comma-separated tags.
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Verify the credential against the provider endpoint before completing.
        #[arg(long)]
        verify: bool,
        /// Skip verification prompt during interactive setup.
        #[arg(long)]
        no_verify: bool,
        /// Accept detected provider/handle/domains without prompting (for scripts & CI).
        #[arg(short = 'y', long)]
        yes: bool,
        /// Allow placeholder substitution inside HTTP request bodies (disabled by default for security).
        #[arg(long)]
        allow_body_injection: bool,
        /// Allow loopback URLs when verifying against local test servers.
        #[arg(long, hide = true)]
        allow_loopback_for_tests: bool,
    },

    /// Test a stored credential handle safely against its provider endpoint without revealing the secret.
    Test {
        /// Stored credential handle to test.
        handle: String,
        /// Optional provider ID override when handle has no recorded provider metadata.
        #[arg(long)]
        provider: Option<String>,
        /// Allow loopback URLs when verifying against local test servers.
        #[arg(long, hide = true)]
        allow_loopback_for_tests: bool,
    },

    /// Show single-screen SealMux status: daemon, vault, agents, credentials, and health.
    Status {
        #[arg(long, default_value_t = DEFAULT_DAEMON_PORT)]
        port: u16,
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        proxy_port: u16,
    },

    /// List credential handles and non-secret metadata (zero secret values).
    List,

    /// Remove a credential handle from the vault.
    Rm { handle: String },

    /// Import credentials from Bitwarden JSON, .env, browser CSV, or generic JSON manifests.
    Import {
        path: PathBuf,
        #[arg(long, value_name = "bitwarden|dotenv|csv|json")]
        format: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long = "domain")]
        domains: Vec<String>,
    },

    /// OAuth 2.0 / 2.1 + PKCE session commands.
    Oauth {
        #[command(subcommand)]
        action: OauthCommands,
    },

    /// Friendly OAuth sign-in (`sealmux login google`) with guided client setup, scope presets, and device flow.
    Login {
        /// OAuth provider (`google`, `github`, `microsoft`, `slack`, `notion`, `linear`, or custom recipe).
        provider: String,
        /// Optional handle override (defaults to `<provider>_<account>` from verified userinfo identity).
        #[arg(long)]
        handle: Option<String>,
        /// Comma-separated scope preset IDs (e.g. `gmail-read,calendar`) or raw OAuth scopes.
        #[arg(long, value_delimiter = ',')]
        scopes: Vec<String>,
        /// Optional OAuth Client ID (reuses encrypted vault client config if previously saved).
        #[arg(long)]
        client_id: Option<String>,
        /// Optional OAuth Client Secret.
        #[arg(long)]
        client_secret: Option<String>,
        /// Override default allowlisted domains.
        #[arg(long = "domain", value_delimiter = ',')]
        domains: Vec<String>,
        /// Authorization flow preference: `auto` (device flow first when supported), `device`, or `loopback`.
        #[arg(long, default_value = "auto")]
        flow: String,
        /// Timeout in seconds waiting for browser/device approval.
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
        /// Non-interactive mode: accept default scopes and stored client config without prompting.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Allow loopback URLs for local mock integration tests.
        #[arg(long, hide = true)]
        allow_loopback_for_tests: bool,
    },

    /// Interactive one-time Playwright browser login capture into encrypted storageState archive.
    Capture {
        url: String,
        #[arg(long)]
        handle: String,
        #[arg(long)]
        recipe: Option<String>,
        #[arg(long = "domain", value_delimiter = ',')]
        domains: Vec<String>,
        #[arg(long)]
        headless: bool,
        /// Automatically install the optional Playwright browser sidecar if missing.
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Auto-discover and configure AI agent tools to use SealMux MCP & scoped capability tokens.
    Connect {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        stdio: bool,
        #[arg(long)]
        wsl_bridge: bool,
        #[arg(long)]
        rotate: bool,
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_DAEMON_PORT)]
        port: u16,
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        proxy_port: u16,
    },

    /// Remove SealMux integration from agent config(s) and optionally restore original `.sealmux.bak`.
    Disconnect {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        restore: bool,
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_DAEMON_PORT)]
        port: u16,
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        proxy_port: u16,
    },

    /// Execute a command inside a zero-exposure egress proxy environment with opaque placeholders.
    Run(RunArgs),

    /// Run an MCP server transport (`sealmux mcp stdio`).
    Mcp {
        #[command(subcommand)]
        action: McpCommands,
    },

    /// Mint a one-time Control Center URL and open the embedded local Web UI.
    Ui {
        #[arg(long, default_value_t = DEFAULT_DAEMON_PORT)]
        port: u16,
        #[arg(long)]
        no_open: bool,
    },

    /// Engage the global Emergency Kill-Switch immediately blocking all agent secret usage.
    Panic,

    /// Disengage the Emergency Kill-Switch and restore normal policy evaluation.
    Resume,

    /// Export or restore an encrypted Argon2id vault Recovery Kit.
    Recovery {
        #[command(subcommand)]
        action: RecoveryCommands,
    },

    /// Review and fulfill or decline an agent-initiated pending credential request (`req_...`).
    Approve {
        /// Request ID printed by an AI agent's `smx_request_credential` call.
        request_id: String,
        /// Decline the request cleanly instead of storing a credential.
        #[arg(long)]
        decline: bool,
        /// Override or confirm the target handle name before saving.
        #[arg(long)]
        handle: Option<String>,
        /// Comma-separated or repeated allowed domains (allows narrowing requested domains).
        #[arg(long = "domain", value_delimiter = ',')]
        domains: Vec<String>,
        /// Read plaintext secret value from stdin.
        #[arg(long)]
        from_stdin: bool,
        /// Read secret once from clipboard and clear it immediately.
        #[arg(long)]
        from_clipboard: bool,
        /// Inline secret value (prefer interactive prompt or `--from-stdin`).
        #[arg(long)]
        secret: Option<String>,
        /// Accept request defaults without interactive handle/domain confirmation prompts.
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Inspect vault integrity, cipher mode, audit hash-chain, Root CA, connectors, and sidecar.
    Doctor {
        #[arg(long, default_value_t = DEFAULT_DAEMON_PORT)]
        port: u16,
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        proxy_port: u16,
        /// Automatically repair safe issues (initialize vault/CA, re-patch agent configs, register service, start daemon).
        #[arg(long)]
        fix: bool,
        /// Do not attempt to spawn the background daemon when running with `--fix`.
        #[arg(long)]
        no_daemon: bool,
    },
}

#[derive(Subcommand)]
enum OauthCommands {
    /// Complete an interactive PKCE S256 OAuth 2.0/2.1 authorization flow over 127.0.0.1 callback.
    Connect {
        provider: String,
        #[arg(long)]
        handle: String,
        #[arg(long)]
        client_id: String,
        #[arg(long)]
        client_secret: Option<String>,
        #[arg(long, value_delimiter = ',')]
        scopes: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        domains: Vec<String>,
        #[arg(long, default_value_t = 180)]
        timeout_secs: u64,
    },
}

#[derive(Args)]
struct RunArgs {
    /// Map child env vars to opaque handles (`--env OPENAI_API_KEY=smx:openai_prod`).
    #[arg(long = "env")]
    envs: Vec<String>,
    /// Optional preset handle tags/profile hint.
    #[arg(long)]
    preset: Option<String>,
    #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
    proxy_port: u16,
    /// Target executable and arguments after `--`.
    #[arg(required = true, last = true)]
    command: Vec<String>,
}

#[derive(Subcommand)]
enum McpCommands {
    /// Serve pure JSON-RPC MCP frames over stdin/stdout (logs strictly on stderr / log file).
    Stdio {
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        allow_loopback_for_tests: bool,
    },
}

#[derive(Subcommand)]
enum RecoveryCommands {
    /// Export an Argon2id-encrypted recovery kit for vault disaster recovery.
    Export {
        file: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Restore the master vault DEK from an encrypted recovery kit on a new machine.
    Restore {
        file: PathBuf,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        headless: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let is_mcp_stdio = matches!(
        cli.command,
        Commands::Mcp {
            action: McpCommands::Stdio { .. }
        }
    );

    init_tracing(is_mcp_stdio);

    match Box::pin(run(cli)).await {
        Ok(code) => code,
        Err(err) => {
            if is_mcp_stdio {
                tracing::error!(error = %err, "mcp stdio fatal error");
            } else {
                eprintln!("{}", format_friendly_error(&err));
            }
            ExitCode::FAILURE
        }
    }
}

fn init_tracing(is_mcp_stdio: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(if is_mcp_stdio { "warn" } else { "info" }));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .try_init();
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let vault_dir = resolve_vault_dir(cli.vault.as_deref());
    let json_mode = cli.json;

    match cli.command {
        Commands::Init {
            headless,
            no_service,
            export_recovery,
            port,
            proxy_port,
            yes,
            guided,
            no_guided,
        } => {
            Box::pin(cmd_init(
                &vault_dir,
                headless,
                no_service,
                export_recovery.as_deref(),
                port,
                proxy_port,
                yes,
                guided,
                no_guided,
                json_mode,
            ))
            .await
        }
        Commands::Daemon {
            host,
            port,
            proxy_port,
            allow_non_loopback,
            headless,
        } => {
            Box::pin(run_daemon(
                vault_dir,
                &host,
                port,
                proxy_port,
                allow_non_loopback,
                headless,
            ))
            .await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Service {
            action,
            port,
            proxy_port,
            dry_run,
        } => {
            let msg = handle_service_command(action, &vault_dir, port, proxy_port, dry_run)?;
            if json_mode {
                println!("{}", json!({ "ok": true, "message": msg }));
            } else {
                println!("{msg}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Add {
            target,
            handle,
            provider,
            kind,
            domains,
            from_stdin,
            from_clipboard,
            secret,
            username,
            totp,
            tags,
            verify,
            no_verify,
            yes,
            allow_body_injection,
            allow_loopback_for_tests,
        } => {
            let code = Box::pin(run_add(
                &vault_dir,
                AddCommandArgs {
                    target,
                    handle,
                    provider,
                    kind,
                    domains,
                    from_stdin,
                    from_clipboard,
                    secret,
                    username,
                    totp,
                    tags,
                    verify,
                    no_verify,
                    yes,
                    allow_body_injection,
                    json_mode,
                    allow_loopback_for_tests,
                },
            ))
            .await?;
            Ok(if code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Commands::Test {
            handle,
            provider,
            allow_loopback_for_tests,
        } => {
            Box::pin(cmd_test(
                &vault_dir,
                &handle,
                provider.as_deref(),
                allow_loopback_for_tests,
                json_mode,
            ))
            .await
        }
        Commands::Status { port, proxy_port } => {
            let code = Box::pin(run_status(&vault_dir, port, proxy_port, json_mode)).await?;
            Ok(if code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Commands::List => cmd_list(&vault_dir, json_mode),
        Commands::Rm { handle } => cmd_rm(&vault_dir, &handle, json_mode),
        Commands::Import {
            path,
            format,
            dry_run,
            domains,
        } => cmd_import(&vault_dir, &path, &format, dry_run, &domains, json_mode),
        Commands::Oauth { action } => match action {
            OauthCommands::Connect {
                provider,
                handle,
                client_id,
                client_secret,
                scopes,
                domains,
                timeout_secs,
            } => {
                Box::pin(cmd_oauth_connect(
                    &vault_dir,
                    &provider,
                    &handle,
                    &client_id,
                    client_secret.as_deref(),
                    scopes,
                    domains,
                    timeout_secs,
                    json_mode,
                ))
                .await
            }
        },
        Commands::Login {
            provider,
            handle,
            scopes,
            client_id,
            client_secret,
            domains,
            flow,
            timeout_secs,
            yes,
            allow_loopback_for_tests,
        } => {
            Box::pin(cmd_login(
                &vault_dir,
                &provider,
                handle.as_deref(),
                scopes,
                client_id.as_deref(),
                client_secret.as_deref(),
                domains,
                &flow,
                timeout_secs,
                yes,
                allow_loopback_for_tests,
                json_mode,
            ))
            .await
        }
        Commands::Capture {
            url,
            handle,
            recipe,
            domains,
            headless,
            yes,
        } => {
            Box::pin(cmd_capture(
                &vault_dir, &url, &handle, recipe, domains, headless, yes, json_mode,
            ))
            .await
        }
        Commands::Connect {
            all,
            agent,
            dry_run,
            stdio,
            wsl_bridge,
            rotate,
            project,
            port,
            proxy_port,
        } => cmd_connect(
            &vault_dir, all, agent, dry_run, stdio, wsl_bridge, rotate, project, port, proxy_port,
            json_mode,
        ),
        Commands::Disconnect {
            all,
            agent,
            restore,
            project,
            port,
            proxy_port,
        } => cmd_disconnect(
            &vault_dir, all, agent, restore, project, port, proxy_port, json_mode,
        ),
        Commands::Run(args) => Box::pin(cmd_run(&vault_dir, args)).await,
        Commands::Mcp { action } => match action {
            McpCommands::Stdio {
                token,
                allow_loopback_for_tests,
            } => {
                Box::pin(cmd_mcp_stdio(
                    &vault_dir,
                    token.as_deref(),
                    allow_loopback_for_tests,
                ))
                .await
            }
        },
        Commands::Ui { port, no_open } => cmd_ui(&vault_dir, port, no_open, json_mode),
        Commands::Panic => cmd_kill_switch(&vault_dir, true, json_mode),
        Commands::Resume => cmd_kill_switch(&vault_dir, false, json_mode),
        Commands::Recovery { action } => match action {
            RecoveryCommands::Export { file, passphrase } => {
                let (_, _, dek) = open_vault(&vault_dir, false, false)?;
                let key = export_recovery_kit(&dek, &file, passphrase.as_deref())?;
                if json_mode {
                    println!(
                        "{}",
                        json!({
                            "exported_to": file.display().to_string(),
                            "recovery_key": key.as_str(),
                        })
                    );
                } else {
                    println!("Exported encrypted Recovery Kit to {}", file.display());
                    println!(
                        "Recovery Key (store offline, separate from file): {}",
                        key.as_str()
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            RecoveryCommands::Restore {
                file,
                key,
                headless,
            } => {
                let secret = match key {
                    Some(k) => k,
                    None => read_secret_line("Enter recovery key / passphrase: ")?,
                };
                let dek = restore_recovery_kit(&file, &secret)?;
                let use_headless = should_use_headless(headless, &vault_dir);
                let unsealer = default_unsealer_for_dir(&vault_dir, use_headless);
                fs::create_dir_all(&vault_dir)?;
                unsealer.seal_dek(&dek)?;
                let _ = SqliteVault::open(&vault_dir, dek)?;
                if json_mode {
                    println!(
                        "{}",
                        json!({
                            "restored": true,
                            "vault_dir": vault_dir.display().to_string(),
                            "unsealer": unsealer.name(),
                        })
                    );
                } else {
                    println!(
                        "Restored master key into '{}' for vault {}",
                        unsealer.name(),
                        vault_dir.display()
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Doctor {
            port,
            proxy_port,
            fix,
            no_daemon,
        } => {
            let report =
                run_doctor_with_options(&vault_dir, port, proxy_port, fix, no_daemon).await;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "SealMux Doctor v{} (cipher={}, unsealer={})",
                    report.version, report.storage_cipher_mode, report.unsealer
                );
                for c in &report.checks {
                    println!(
                        "  [{:<4}] {:<20} {}",
                        c.status.to_uppercase(),
                        c.name,
                        c.detail
                    );
                }
                if !report.applied_fixes.is_empty() {
                    println!("\nApplied fixes:");
                    for f in &report.applied_fixes {
                        println!("  [FIXED] {f}");
                    }
                }
                if !report.remaining_guidance.is_empty() {
                    println!("\nRecommended next steps:");
                    for g in &report.remaining_guidance {
                        println!("  - {g}");
                    }
                }
            }
            Ok(if report.overall_healthy {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Commands::Approve {
            request_id,
            decline,
            handle,
            domains,
            from_stdin,
            from_clipboard,
            secret,
            yes,
        } => cmd_approve(
            &vault_dir,
            &request_id,
            decline,
            handle.as_deref(),
            domains,
            from_stdin,
            from_clipboard,
            secret,
            yes,
            json_mode,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_init(
    vault_dir: &Path,
    headless: bool,
    no_service: bool,
    export_recovery: Option<&Path>,
    port: u16,
    proxy_port: u16,
    yes: bool,
    guided: bool,
    no_guided: bool,
    json_mode: bool,
) -> Result<ExitCode> {
    let (vault, unsealer, dek) = open_vault(vault_dir, true, headless)?;
    let ca = sealmux_proxy::ensure_root_ca(vault_dir, &dek)?;
    let _ = vault.append_audit(NewAuditEvent {
        agent_name: "cli".to_string(),
        action: "vault_init".to_string(),
        handle: None,
        target_host: None,
        decision: AuditDecision::Allow,
        reason: format!(
            "initialized vault (cipher={}, unsealer={})",
            vault.storage_cipher_mode(),
            unsealer.name()
        ),
    });

    let recovery_info = if let Some(path) = export_recovery {
        let key = export_recovery_kit(&dek, path, None)?;
        Some((path.display().to_string(), key.to_string()))
    } else {
        None
    };

    let service_msg = if no_service {
        "skipped (--no-service)".to_string()
    } else {
        match handle_service_command(ServiceAction::Install, vault_dir, port, proxy_port, false) {
            Ok(msg) => msg,
            Err(err) => format!("warning: service install deferred ({err})"),
        }
    };

    if json_mode {
        println!(
            "{}",
            json!({
                "initialized": true,
                "vault_dir": vault_dir.display().to_string(),
                "cipher_mode": vault.storage_cipher_mode(),
                "unsealer": unsealer.name(),
                "ca_path": ca.ca_cert_path.display().to_string(),
                "service": service_msg,
                "recovery_kit": recovery_info.as_ref().map(|(p, _)| p),
                "recovery_key": recovery_info.as_ref().map(|(_, k)| k),
            })
        );
        return Ok(ExitCode::SUCCESS);
    }

    println!("Initialized SealMux vault at {}", vault_dir.display());
    println!("  Cipher mode : {}", vault.storage_cipher_mode());
    println!("  Unsealer    : {}", unsealer.name());
    println!("  Local CA    : {}", ca.ca_cert_path.display());
    println!("  Autostart   : {service_msg}");
    if let Some((path, key)) = recovery_info {
        println!("  Recovery Kit: {path}");
        println!("  Recovery Key: {key}");
    }

    let run_guided = !no_guided && (guided || (!headless && io::stdin().is_terminal()));
    if !run_guided {
        return Ok(ExitCode::SUCCESS);
    }

    let discovery_ctx = DiscoveryContext {
        home_dir: resolve_home_dir(),
        app_data_dir: resolve_app_data_dir(),
        project_dir: None,
        mcp_url: format!("http://127.0.0.1:{port}/mcp"),
        proxy_url: format!("http://127.0.0.1:{proxy_port}"),
        ca_path: ca.ca_cert_path.clone(),
        binary_path: std::env::current_exe().unwrap_or_else(|_| vault_dir.join("sealmux")),
    };
    let registry = ConnectorRegistry::new();
    let vault_ref: &dyn VaultRepository = vault.as_ref();
    let statuses = registry.discover_all(&discovery_ctx, Some(vault_ref));
    let detected_unconnected: Vec<_> = statuses
        .iter()
        .filter(|st| st.detected && !st.connected)
        .collect();

    if !detected_unconnected.is_empty() {
        let names: Vec<String> = detected_unconnected
            .iter()
            .map(|st| st.display_name.clone())
            .collect();
        println!(
            "\nDetected AI tools not yet connected: {}",
            names.join(", ")
        );
        let should_connect = if yes {
            true
        } else {
            let ans =
                prompt_plain_line("Connect detected AI agents now? [Y/n] ")?.to_ascii_lowercase();
            ans.is_empty() || ans == "y" || ans == "yes"
        };
        if should_connect {
            let outcomes =
                registry.connect_detected(&discovery_ctx, vault_ref, &ConnectOptions::default())?;
            for o in outcomes {
                if o.changed {
                    println!("  + Connected {} -> {}", o.agent, o.config_path);
                }
            }
        }
    } else {
        println!(
            "\nNo unconnected AI tool configs auto-detected (run `sealmux connect --all` anytime)."
        );
    }

    if !yes {
        let choice = prompt_plain_line("\nAdd your first credential now? [add/login/skip] ")?
            .to_ascii_lowercase();
        if choice == "add" || choice == "a" {
            drop(vault);
            let code = Box::pin(run_add(
                vault_dir,
                AddCommandArgs {
                    target: None,
                    handle: None,
                    provider: None,
                    kind: None,
                    domains: Vec::new(),
                    from_stdin: false,
                    from_clipboard: false,
                    secret: None,
                    username: None,
                    totp: None,
                    tags: Vec::new(),
                    verify: false,
                    no_verify: false,
                    yes: false,
                    allow_body_injection: false,
                    json_mode: false,
                    allow_loopback_for_tests: false,
                },
            ))
            .await?;
            return Ok(if code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        } else if choice == "login" || choice == "l" {
            drop(vault);
            let prov = prompt_plain_line("OAuth provider (e.g. github, google, microsoft): ")?;
            if !prov.is_empty() {
                return Box::pin(cmd_login(
                    vault_dir,
                    &prov,
                    None,
                    Vec::new(),
                    None,
                    None,
                    Vec::new(),
                    "auto",
                    180,
                    false,
                    false,
                    false,
                ))
                .await;
            }
        }
    }

    println!("\nNext steps:");
    println!("  sealmux add          Paste an API key cleanly (provider auto-detected)");
    println!("  sealmux login github Sign in with OAuth");
    println!("  sealmux status       Check daemon, vault & credential health");
    Ok(ExitCode::SUCCESS)
}

async fn cmd_test(
    vault_dir: &Path,
    handle: &str,
    provider: Option<&str>,
    allow_loopback_for_tests: bool,
    json_mode: bool,
) -> Result<ExitCode> {
    let (vault, _, _) = open_vault(vault_dir, false, false)?;
    let registry = load_provider_registry(vault_dir);
    let dlp = DlpEngine::new();
    dlp.rebuild_from_vault(vault.as_ref())?;
    let policy = DomainPolicy::with_loopback_for_tests(allow_loopback_for_tests);
    let outcome = verify_saved_handle(
        vault.as_ref(),
        &registry,
        &dlp,
        handle,
        provider,
        &policy,
        "cli",
    )
    .await?;

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!("{}", outcome.message);
    }

    Ok(if outcome.verified || outcome.skipped {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn cmd_list(vault_dir: &Path, json_mode: bool) -> Result<ExitCode> {
    let (vault, _, _) = open_vault(vault_dir, false, false)?;
    let creds = vault.list_credentials()?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&creds)?);
    } else if creds.is_empty() {
        println!("Vault has 0 credentials.");
    } else {
        println!(
            "{:<28} {:<13} {:<14} {:<6} DOMAINS",
            "HANDLE", "PROVIDER", "KIND", "VER"
        );
        for c in creds {
            let label = match &c.account_label {
                Some(acct) => format!("{} ({acct})", c.handle),
                None => c.handle.clone(),
            };
            let provider = c.provider_id.as_deref().unwrap_or("-");
            println!(
                "{:<28} {:<13} {:<14} v{:<5} {}",
                label,
                provider,
                c.kind.as_str(),
                c.version,
                c.allowed_domains.join(", ")
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_rm(vault_dir: &Path, handle: &str, json_mode: bool) -> Result<ExitCode> {
    let (vault, _, _) = open_vault(vault_dir, false, false)?;
    let deleted = vault.delete_credential_by_handle(handle)?;
    if !deleted {
        bail!("handle '{handle}' not found");
    }
    let _ = vault.append_audit(NewAuditEvent {
        agent_name: "cli".to_string(),
        action: "credential_rm".to_string(),
        handle: Some(handle.to_string()),
        target_host: None,
        decision: AuditDecision::Allow,
        reason: "removed handle via CLI".to_string(),
    });
    if json_mode {
        println!("{}", json!({ "deleted": true, "handle": handle }));
    } else {
        println!("Removed handle '{handle}'.");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_import(
    vault_dir: &Path,
    path: &Path,
    format: &str,
    dry_run: bool,
    domains: &[String],
    json_mode: bool,
) -> Result<ExitCode> {
    let (vault, _, _) = open_vault(vault_dir, false, false)?;
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read import file '{}'", path.display()))?;
    let importer = importer_for_format(format)?;
    let plan = importer.parse(&content, domains)?;
    let report = apply_import(vault.as_ref(), plan, dry_run)?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Import{} summary: created={}, updated={}, unchanged={}, warnings={}",
            if dry_run { " (dry-run)" } else { "" },
            report.created,
            report.updated,
            report.unchanged,
            report.warnings.len()
        );
        for item in &report.items {
            println!(
                "  {:?}: {} ({}) -> {:?}",
                item.action,
                item.handle,
                item.kind.as_str(),
                item.allowed_domains
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_oauth_connect(
    vault_dir: &Path,
    provider: &str,
    handle: &str,
    client_id: &str,
    client_secret: Option<&str>,
    scopes: Vec<String>,
    domains: Vec<String>,
    timeout_secs: u64,
    json_mode: bool,
) -> Result<ExitCode> {
    let (vault_concrete, _, _) = open_vault(vault_dir, false, false)?;
    let vault: Arc<dyn VaultRepository> = vault_concrete;
    let dlp = DlpEngine::new();
    dlp.rebuild_from_vault(vault.as_ref())?;
    let registry = OAuthRecipeRegistry::load(Some(vault_dir))?;
    let recipe = registry.get(provider)?.clone();
    let refresher = OAuthRefresher::new(Arc::clone(&vault), dlp, registry, Vec::new())?;

    let pkce = PkceSession::generate()?;
    let callback = LoopbackCallbackServer::bind(pkce.state.clone()).await?;
    let redirect_uri = callback.redirect_uri.clone();
    let auth_url = build_authorize_url(&recipe, client_id, &redirect_uri, &scopes, &pkce)?;

    eprintln!("Open this URL to authorize '{handle}' ({provider}):\n{auth_url}");
    let _ = open_browser_url(&auth_url);

    let code = callback
        .wait_for_code(Duration::from_secs(timeout_secs))
        .await?;
    let domains_opt = if domains.is_empty() {
        None
    } else {
        Some(domains)
    };
    let sess = refresher
        .exchange_authorization_code(
            handle,
            provider,
            client_id,
            client_secret,
            &code,
            &redirect_uri,
            Some(&pkce),
            domains_opt,
            scopes,
        )
        .await?;

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&sess)?);
    } else {
        println!(
            "Connected OAuth session '{handle}' (status={:?}).",
            sess.status
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_login(
    vault_dir: &Path,
    provider: &str,
    handle_opt: Option<&str>,
    raw_scopes: Vec<String>,
    client_id_opt: Option<&str>,
    client_secret_opt: Option<&str>,
    domains: Vec<String>,
    flow: &str,
    timeout_secs: u64,
    yes: bool,
    allow_loopback_for_tests: bool,
    json_mode: bool,
) -> Result<ExitCode> {
    let (vault_concrete, _, _) = open_vault(vault_dir, false, false)?;
    let vault: Arc<dyn VaultRepository> = vault_concrete;
    let dlp = DlpEngine::new();
    dlp.rebuild_from_vault(vault.as_ref())?;
    let registry = OAuthRecipeRegistry::load(Some(vault_dir))?;
    let recipe = registry.get(provider)?.clone();
    let refresher = OAuthRefresher::new(Arc::clone(&vault), dlp, registry, Vec::new())?;

    let saved_cfg = vault.get_oauth_client_config(&recipe.provider)?;
    let (client_id, client_secret) = if let Some(cid) = client_id_opt {
        let sec = client_secret_opt.map(str::to_string).or_else(|| {
            saved_cfg.as_ref().and_then(|(saved_id, saved_sec)| {
                if saved_id == cid {
                    saved_sec.as_ref().map(|s| s.expose_secret().to_string())
                } else {
                    None
                }
            })
        });
        (cid.to_string(), sec)
    } else if let Some((saved_id, saved_sec)) = saved_cfg {
        let sec = client_secret_opt
            .map(str::to_string)
            .or_else(|| saved_sec.map(|s| s.expose_secret().to_string()));
        (saved_id, sec)
    } else if yes {
        let guide = if recipe.oauth_setup_guide.is_empty() {
            format!(
                "Pass `--client-id <CLIENT_ID>` for {}.",
                recipe.display_name
            )
        } else {
            recipe.oauth_setup_guide.join("\n  - ")
        };
        bail!(
            "No OAuth Client ID is stored for `{}`.\nSetup steps:\n  - {}\nRe-run interactively (`sealmux login {}`) or pass `--client-id <CLIENT_ID>`.",
            recipe.provider,
            guide,
            recipe.provider
        );
    } else {
        eprintln!(
            "No saved OAuth Client ID found for {}.",
            recipe.display_name
        );
        if !recipe.oauth_setup_guide.is_empty() {
            eprintln!("Quick setup guide:");
            for (idx, step) in recipe.oauth_setup_guide.iter().enumerate() {
                eprintln!("  {}. {step}", idx + 1);
            }
        }
        let cid = prompt_plain_line("Paste OAuth Client ID: ")?;
        if cid.is_empty() {
            bail!("OAuth Client ID cannot be empty.");
        }
        let sec_raw = read_secret_line("Paste OAuth Client Secret (press Enter if none): ")?;
        let sec_opt = if sec_raw.is_empty() {
            None
        } else {
            Some(sec_raw)
        };
        let save_ans = prompt_plain_line(
            "Save Client ID/Secret encrypted in the vault so you won't be asked again? [Y/n]: ",
        )?;
        if save_ans.is_empty()
            || save_ans.eq_ignore_ascii_case("y")
            || save_ans.eq_ignore_ascii_case("yes")
        {
            vault.put_oauth_client_config(&recipe.provider, &cid, sec_opt.as_deref())?;
            eprintln!(
                "Saved encrypted OAuth client config for '{}'.",
                recipe.provider
            );
        }
        (cid, sec_opt)
    };

    // Expand scope presets or prompt interactively
    let final_scopes = resolve_login_scopes(&recipe, raw_scopes, yes)?;
    let domains_opt = if domains.is_empty() {
        None
    } else {
        Some(domains)
    };
    let policy = DomainPolicy::with_loopback_for_tests(allow_loopback_for_tests);
    let flow_norm = flow.trim().to_ascii_lowercase();
    let timeout = Duration::from_secs(timeout_secs.max(5));

    let prefer_device = match flow_norm.as_str() {
        "device" => true,
        "loopback" => false,
        "auto" => recipe.device_authorization_url.is_some(),
        other => bail!("invalid --flow '{other}' (expected auto, device, or loopback)"),
    };

    let (meta, session) = if prefer_device {
        match refresher
            .request_device_code(&recipe.provider, &client_id, &final_scopes)
            .await
        {
            Ok(device) => {
                let open_url = device
                    .verification_uri_complete
                    .as_deref()
                    .unwrap_or(&device.verification_uri);
                eprintln!(
                    "\nAuthorize {} in any browser:\n  URL : {}\n  Code: {}\n",
                    recipe.display_name, open_url, device.user_code
                );
                let _ = open_browser_url(open_url);
                refresher
                    .complete_device_flow(
                        handle_opt,
                        &recipe.provider,
                        &client_id,
                        client_secret.as_deref(),
                        &device,
                        domains_opt,
                        final_scopes,
                        timeout,
                        &policy,
                    )
                    .await?
            }
            Err(err) if flow_norm == "auto" => {
                eprintln!(
                    "Device authorization unavailable ({err}); falling back to loopback browser callback."
                );
                run_loopback_login(
                    &refresher,
                    &recipe,
                    handle_opt,
                    &client_id,
                    client_secret.as_deref(),
                    domains_opt,
                    final_scopes,
                    timeout,
                    &policy,
                )
                .await?
            }
            Err(err) => return Err(err.into()),
        }
    } else {
        run_loopback_login(
            &refresher,
            &recipe,
            handle_opt,
            &client_id,
            client_secret.as_deref(),
            domains_opt,
            final_scopes,
            timeout,
            &policy,
        )
        .await?
    };

    if json_mode {
        println!(
            "{}",
            json!({
                "handle": meta.handle,
                "provider_id": meta.provider_id,
                "account_label": meta.account_label,
                "allowed_domains": meta.allowed_domains,
                "status": session.status,
                "expires_at": session.expires_at,
                "placeholder": format!("{{{{smx:{}}}}}", meta.handle),
            })
        );
    } else {
        let acct = meta
            .account_label
            .as_deref()
            .map(|a| format!(" ({a})"))
            .unwrap_or_default();
        println!(
            "Logged in {}{} via {} (status={:?}).",
            meta.handle, acct, recipe.display_name, session.status
        );
        println!("  Placeholder: {{{{smx:{}}}}}", meta.handle);
        println!("  Test later : sealmux test {}", meta.handle);
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
async fn run_loopback_login(
    refresher: &OAuthRefresher,
    recipe: &sealmux_lifecycle::OAuthRecipe,
    handle_opt: Option<&str>,
    client_id: &str,
    client_secret: Option<&str>,
    domains_opt: Option<Vec<String>>,
    scopes: Vec<String>,
    timeout: Duration,
    policy: &DomainPolicy,
) -> Result<(
    sealmux_core::CredentialMetadata,
    sealmux_core::SessionRecord,
)> {
    let pkce = PkceSession::generate()?;
    let callback = LoopbackCallbackServer::bind(pkce.state.clone()).await?;
    let redirect_uri = callback.redirect_uri.clone();
    let auth_url = build_authorize_url(recipe, client_id, &redirect_uri, &scopes, &pkce)?;
    eprintln!(
        "\nOpen this URL to authorize {}:\n  {}\n",
        recipe.display_name, auth_url
    );
    let _ = open_browser_url(&auth_url);
    let code = callback.wait_for_code(timeout).await?;
    let pair = refresher
        .exchange_authorization_code_with_options(
            handle_opt,
            &recipe.provider,
            client_id,
            client_secret,
            &code,
            &redirect_uri,
            Some(&pkce),
            domains_opt,
            scopes,
            policy,
        )
        .await?;
    Ok(pair)
}

fn resolve_login_scopes(
    recipe: &sealmux_lifecycle::OAuthRecipe,
    raw_scopes: Vec<String>,
    yes: bool,
) -> Result<Vec<String>> {
    let inputs = if !raw_scopes.is_empty() {
        raw_scopes
    } else if !yes && !recipe.scope_presets.is_empty() {
        eprintln!("\nAvailable scope presets for {}:", recipe.display_name);
        for (i, preset) in recipe.scope_presets.iter().enumerate() {
            eprintln!(
                "  [{}] {} ({}) — {}",
                i + 1,
                preset.id,
                preset.label,
                preset.description
            );
        }
        let ans = prompt_plain_line(
            "Select preset numbers/IDs (comma-separated, Enter for recommended default): ",
        )?;
        if ans.is_empty() {
            Vec::new()
        } else {
            ans.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        }
    } else {
        Vec::new()
    };

    if inputs.is_empty() {
        return Ok(recipe.default_scopes.clone());
    }

    let mut expanded = Vec::new();
    for item in inputs {
        if let Ok(idx) = item.parse::<usize>()
            && idx >= 1
            && idx <= recipe.scope_presets.len()
        {
            for sc in &recipe.scope_presets[idx - 1].scopes {
                if !expanded.contains(sc) {
                    expanded.push(sc.clone());
                }
            }
            continue;
        }
        if let Some(preset) = recipe
            .scope_presets
            .iter()
            .find(|p| p.id.eq_ignore_ascii_case(&item))
        {
            for sc in &preset.scopes {
                if !expanded.contains(sc) {
                    expanded.push(sc.clone());
                }
            }
        } else if !expanded.contains(&item) {
            expanded.push(item);
        }
    }
    Ok(expanded)
}

fn prompt_plain_line(prompt: &str) -> Result<String> {
    use std::io::Write;
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn find_sidecar_source_dir(vault_dir: &Path) -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("SEALMUX_SIDECAR_SOURCE_DIR") {
        let p = PathBuf::from(explicit);
        if p.join("package.json").is_file() {
            return Some(p);
        }
    }
    let mut candidates = vec![vault_dir.join("sidecar-browser")];
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("sidecar-browser"));
        candidates.push(cwd.join("../sidecar-browser"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("sidecar-browser"));
        candidates.push(dir.join("../../sidecar-browser"));
    }
    candidates
        .into_iter()
        .find(|p| p.join("package.json").is_file())
}

fn ensure_playwright_sidecar_installed(vault_dir: &Path, yes: bool, json_mode: bool) -> Result<()> {
    if json_mode || (!io::stdin().is_terminal() && !yes) {
        bail!(
            "Optional Playwright browser sidecar is not installed. Run `sealmux capture --yes <url> --handle <handle>` to install it on demand, or run `cd sidecar-browser && npm install && npm run build && npx playwright install chromium`."
        );
    }

    if !yes {
        let ans = prompt_plain_line(
            "Optional Playwright browser sidecar is not installed (~150 MB Chromium download). Install it now? [Y/n] ",
        )?
        .to_ascii_lowercase();
        if !ans.is_empty() && ans != "y" && ans != "yes" {
            bail!(
                "Aborted Playwright sidecar setup. You can install it anytime with `sealmux capture --yes <url> --handle <handle>`."
            );
        }
    }

    let _node = which::which("node").map_err(|_| {
        anyhow::anyhow!(
            "Node.js (`node`) was not found on PATH. Install Node.js 20+ first, then re-run `sealmux capture`."
        )
    })?;
    let npm = which::which("npm").map_err(|_| {
        anyhow::anyhow!(
            "`npm` was not found on PATH. Install Node.js/npm first, then re-run `sealmux capture`."
        )
    })?;
    let npx = which::which("npx").map_err(|_| {
        anyhow::anyhow!(
            "`npx` was not found on PATH. Install Node.js/npm first, then re-run `sealmux capture`."
        )
    })?;

    let sidecar_dir = find_sidecar_source_dir(vault_dir).ok_or_else(|| {
        anyhow::anyhow!(
            "Could not locate `sidecar-browser/package.json` in this workspace or '{}'. Clone the SealMux `sidecar-browser` directory into '{}' and re-run `sealmux capture --yes`.",
            vault_dir.join("sidecar-browser").display(),
            vault_dir.join("sidecar-browser").display()
        )
    })?;

    eprintln!(
        "Installing optional Playwright browser sidecar in {}...",
        sidecar_dir.display()
    );
    let st_install = StdCommand::new(&npm)
        .arg("install")
        .current_dir(&sidecar_dir)
        .status()
        .context("failed to run `npm install` for sidecar-browser")?;
    if !st_install.success() {
        bail!("`npm install` failed inside {}", sidecar_dir.display());
    }

    let st_build = StdCommand::new(&npm)
        .args(["run", "build"])
        .current_dir(&sidecar_dir)
        .status()
        .context("failed to run `npm run build` for sidecar-browser")?;
    if !st_build.success() {
        bail!("`npm run build` failed inside {}", sidecar_dir.display());
    }

    let st_pw = StdCommand::new(&npx)
        .args(["playwright", "install", "chromium"])
        .current_dir(&sidecar_dir)
        .status()
        .context("failed to run `npx playwright install chromium`")?;
    if !st_pw.success() {
        bail!(
            "`npx playwright install chromium` failed inside {}",
            sidecar_dir.display()
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_capture(
    vault_dir: &Path,
    url: &str,
    handle: &str,
    recipe: Option<String>,
    domains: Vec<String>,
    headless: bool,
    yes: bool,
    json_mode: bool,
) -> Result<ExitCode> {
    validate_handle_name(handle)?;
    let (vault_concrete, _, _) = open_vault(vault_dir, false, false)?;
    let vault: Arc<dyn VaultRepository> = vault_concrete;
    let parsed = url::Url::parse(url).context("invalid capture URL")?;
    let host = parsed.host_str().context("capture URL missing host")?;

    let dlp = DlpEngine::new();
    dlp.rebuild_from_vault(vault.as_ref())?;
    let mut browser =
        BrowserSidecarCoordinator::new(vault.clone(), dlp.clone(), DomainPolicy::strict(), None);
    if !browser.is_sidecar_present() {
        ensure_playwright_sidecar_installed(vault_dir, yes, json_mode)?;
        browser = BrowserSidecarCoordinator::new(vault.clone(), dlp, DomainPolicy::strict(), None);
        if !browser.is_sidecar_present() {
            bail!("Playwright browser sidecar built but `dist/cli.js` was still not discovered.");
        }
    }

    if vault.get_credential_by_handle(handle)?.is_none() {
        let allowed_domains = if domains.is_empty() {
            vec![sealmux_policy::normalize_host(host)?]
        } else {
            domains
                .into_iter()
                .map(|d| validate_domain_pattern(&d))
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        vault.upsert_credential(NewCredential {
            handle: handle.to_string(),
            allowed_domains,
            injection_policy: InjectionPolicy::default(),
            tags: vec!["web".to_string()],
            provider_id: None,
            account_label: None,
            payload: CredentialPayload::WebSession {
                login_url: url.to_string(),
                username: None,
                password: None,
                totp: None,
                recipe: recipe.clone(),
                keepalive_url: Some(url.to_string()),
            },
        })?;
    }

    let sess = browser
        .capture_session(handle, url, recipe.as_deref(), headless, 180_000)
        .await?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&sess)?);
    } else {
        println!(
            "Captured persistent web session for '{handle}' -> {:?}",
            sess.encrypted_blob_path
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_connect(
    vault_dir: &Path,
    all: bool,
    agent: Option<String>,
    dry_run: bool,
    stdio: bool,
    wsl_bridge: bool,
    rotate: bool,
    project: Option<PathBuf>,
    port: u16,
    proxy_port: u16,
    json_mode: bool,
) -> Result<ExitCode> {
    let (vault_concrete, _, _) = open_vault(vault_dir, false, false)?;
    let vault: Arc<dyn VaultRepository> = vault_concrete;
    let ctx = build_discovery_context(vault_dir, project, port, proxy_port);
    let registry = ConnectorRegistry::new();
    let opts = ConnectOptions {
        stdio,
        dry_run,
        rotate,
        wsl_bridge,
    };

    let outcomes = if let Some(name) = agent {
        let kind = AgentKind::parse(&name)?;
        vec![registry.get(kind).connect(&ctx, vault.as_ref(), &opts)?]
    } else if all {
        registry.connect_detected(&ctx, vault.as_ref(), &opts)?
    } else {
        bail!("specify either --all or --agent <name>");
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&outcomes)?);
    } else if outcomes.is_empty() {
        println!(
            "No installed agent configs discovered (use `--agent <name>` to create one explicitly)."
        );
    } else {
        for o in outcomes {
            println!(
                "  {:<15} {} (changed={}, prefix={}, backup={:?})",
                o.agent, o.config_path, o.changed, o.token_prefix, o.backup_path
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_disconnect(
    vault_dir: &Path,
    all: bool,
    agent: Option<String>,
    restore: bool,
    project: Option<PathBuf>,
    port: u16,
    proxy_port: u16,
    json_mode: bool,
) -> Result<ExitCode> {
    let (vault_concrete, _, _) = open_vault(vault_dir, false, false)?;
    let vault: Arc<dyn VaultRepository> = vault_concrete;
    let ctx = build_discovery_context(vault_dir, project, port, proxy_port);
    let registry = ConnectorRegistry::new();

    let outcomes = if let Some(name) = agent {
        let kind = AgentKind::parse(&name)?;
        vec![
            registry
                .get(kind)
                .disconnect(&ctx, vault.as_ref(), restore)?,
        ]
    } else if all {
        registry.disconnect_all(&ctx, vault.as_ref(), restore)?
    } else {
        bail!("specify either --all or --agent <name>");
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&outcomes)?);
    } else {
        for o in outcomes {
            println!(
                "  {:<15} {} (changed={}, restored_from={:?})",
                o.agent, o.config_path, o.changed, o.restored_from
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_run(vault_dir: &Path, args: RunArgs) -> Result<ExitCode> {
    let (vault_concrete, _, dek) = open_vault(vault_dir, false, false)?;
    let vault: Arc<dyn VaultRepository> = vault_concrete;
    let ca = ensure_root_ca(vault_dir, &dek)?;

    let mut mappings = Vec::with_capacity(args.envs.len());
    for spec in &args.envs {
        mappings.push(RunEnvMapping::parse(spec)?);
    }
    if let Some(preset) = &args.preset {
        let tagged = vault
            .list_credentials()?
            .into_iter()
            .filter(|c| c.tags.iter().any(|t| t == preset));
        for cred in tagged {
            let var_name = cred.handle.to_ascii_uppercase().replace('-', "_");
            if !mappings.iter().any(|m| m.env_var == var_name) {
                mappings.push(RunEnvMapping {
                    env_var: var_name,
                    handle: cred.handle,
                    field: None,
                });
            }
        }
    }

    let dlp = DlpEngine::new();
    dlp.rebuild_from_vault(vault.as_ref())?;
    let proxy_state = Arc::new(ProxyState {
        vault: Arc::clone(&vault),
        dlp,
        kill_switch: KillSwitch::new(vault.get_kill_switch().unwrap_or(false)),
        rate_limiter: AgentRateLimiter::new(),
        policy: DomainPolicy::strict(),
        require_agent_auth: true,
        default_agent_token: None,
    });
    let ephemeral_proxy = spawn_proxy_server(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        ca.clone().into_authority()?,
        proxy_state,
        Vec::new(),
    )
    .await?;
    let proxy_addr = ephemeral_proxy.addr;

    let (program, cmd_args) = args
        .command
        .split_first()
        .context("missing command after `--`")?;

    let status = run_wrapped_command(
        vault,
        proxy_addr,
        &ca.ca_cert_path,
        &mappings,
        program,
        cmd_args,
    )
    .await?;
    let _ = ephemeral_proxy.shutdown().await;

    let code = status.code().unwrap_or(1);
    Ok(ExitCode::from(
        u8::try_from(code.clamp(0, 255)).unwrap_or(1),
    ))
}

async fn cmd_mcp_stdio(
    vault_dir: &Path,
    token: Option<&str>,
    allow_loopback_for_tests: bool,
) -> Result<ExitCode> {
    let (vault_concrete, _, _) = open_vault(vault_dir, false, false)?;
    let vault: Arc<dyn VaultRepository> = vault_concrete;

    let agent = if let Some(tok) = token {
        let hash = sha256_hex(tok.as_bytes());
        let rec = vault
            .find_agent_token_by_hash(&hash)?
            .context("invalid --token for `sealmux mcp stdio`")?;
        if rec.revoked {
            bail!("agent token '{}' is revoked", rec.token_prefix);
        }
        AuthenticatedAgent { record: rec }
    } else {
        let minted = issue_and_store_agent_token(
            vault.as_ref(),
            "mcp-stdio",
            vec!["*".to_string()],
            vec!["*".to_string()],
            240,
        )?;
        AuthenticatedAgent {
            record: minted.record,
        }
    };

    let dlp = DlpEngine::new();
    dlp.rebuild_from_vault(vault.as_ref())?;
    let kill_switch = KillSwitch::new(vault.get_kill_switch().unwrap_or(false));
    let policy = DomainPolicy::with_loopback_for_tests(allow_loopback_for_tests);
    let oauth = Arc::new(OAuthRefresher::new(
        Arc::clone(&vault),
        dlp.clone(),
        OAuthRecipeRegistry::load(Some(vault_dir))?,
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
    let http = McpAppContext::build_direct_http_client(Vec::new())?;
    let ctx = Arc::new(McpAppContext {
        vault,
        dlp,
        kill_switch,
        policy,
        oauth,
        mail,
        browser,
        http,
    });

    run_stdio_server(ctx, agent).await?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_ui(vault_dir: &Path, port: u16, no_open: bool, json_mode: bool) -> Result<ExitCode> {
    let (_, _, _) = open_vault(vault_dir, false, false)?;
    let tok = mint_disk_bootstrap_token(vault_dir)?;
    let url = format!("http://127.0.0.1:{port}/#bootstrap={tok}");
    if !no_open {
        let _ = open_browser_url(&url);
    }
    if json_mode {
        println!("{}", json!({ "url": url, "port": port }));
    } else {
        println!("SealMux Control Center URL (one-time bootstrap token, valid 5 min):");
        println!("  {url}");
        println!("Ensure daemon is running: `sealmux daemon --port {port}`");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_kill_switch(vault_dir: &Path, active: bool, json_mode: bool) -> Result<ExitCode> {
    let (vault, _, _) = open_vault(vault_dir, false, false)?;
    vault.set_kill_switch(active)?;
    let _ = vault.append_audit(NewAuditEvent {
        agent_name: "cli".to_string(),
        action: "kill_switch".to_string(),
        handle: None,
        target_host: None,
        decision: AuditDecision::Allow,
        reason: if active {
            "Emergency Kill-Switch ENGAGED via CLI".to_string()
        } else {
            "Emergency Kill-Switch DISENGAGED via CLI".to_string()
        },
    });
    if json_mode {
        println!("{}", json!({ "kill_switch_active": active }));
    } else if active {
        println!("PANIC ENGAGED: All SealMux agent credential brokering is LOCKED.");
    } else {
        println!("RESUMED: SealMux normal policy evaluation restored.");
    }
    Ok(ExitCode::SUCCESS)
}

fn build_discovery_context(
    vault_dir: &Path,
    project: Option<PathBuf>,
    port: u16,
    proxy_port: u16,
) -> DiscoveryContext {
    DiscoveryContext {
        home_dir: resolve_home_dir(),
        app_data_dir: resolve_app_data_dir(),
        project_dir: project,
        mcp_url: format!("http://127.0.0.1:{port}/mcp"),
        proxy_url: format!("http://127.0.0.1:{proxy_port}"),
        ca_path: vault_dir.join("ca").join("sealmux-root-ca.pem"),
        binary_path: std::env::current_exe().unwrap_or_else(|_| PathBuf::from("sealmux")),
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_approve(
    vault_dir: &Path,
    request_id: &str,
    decline: bool,
    handle_opt: Option<&str>,
    domains: Vec<String>,
    from_stdin: bool,
    from_clipboard: bool,
    secret_opt: Option<String>,
    yes: bool,
    json_mode: bool,
) -> Result<ExitCode> {
    let (vault, _, _) = open_vault(vault_dir, false, false)?;
    let pending = vault
        .get_credential_request(request_id)?
        .ok_or_else(|| anyhow::anyhow!("Credential request `{request_id}` not found."))?;

    if pending.status != CredentialRequestStatus::Pending {
        bail!(
            "Credential request `{}` is '{}' and cannot be approved or modified.",
            pending.id,
            pending.status
        );
    }

    if !json_mode {
        println!("Agent Request: {}", pending.id);
        println!("  Agent   : {}", pending.agent_name);
        println!("  Provider: {}", pending.provider);
        println!("  Purpose : {}", pending.purpose);
        println!(
            "  Domains : {}",
            if pending.requested_domains.is_empty() {
                "(none suggested)".to_string()
            } else {
                pending.requested_domains.join(", ")
            }
        );
        if !pending.requested_scopes.is_empty() {
            println!("  Scopes  : {}", pending.requested_scopes.join(", "));
        }
        println!("  Expires : {}", pending.expires_at);
    }

    if decline {
        let updated = vault.resolve_credential_request(
            request_id,
            CredentialRequestStatus::Declined,
            None,
        )?;
        let _ = vault.append_audit(NewAuditEvent {
            agent_name: "cli".to_string(),
            action: "credential_request_decline".to_string(),
            handle: pending.requested_handle,
            target_host: pending.requested_domains.first().cloned(),
            decision: AuditDecision::Deny,
            reason: format!(
                "declined request {request_id} from agent '{}'",
                pending.agent_name
            ),
        });
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&updated)?);
        } else {
            println!("Declined request `{}`.", updated.id);
        }
        return Ok(ExitCode::SUCCESS);
    }

    let reg = load_provider_registry(vault_dir);
    let existing = vault.list_credentials()?;
    let existing_handles: Vec<String> = existing.into_iter().map(|c| c.handle).collect();
    let existing_refs: Vec<&str> = existing_handles.iter().map(String::as_str).collect();

    let default_handle = handle_opt
        .map(str::to_string)
        .or_else(|| pending.requested_handle.clone())
        .unwrap_or_else(|| {
            let base = reg
                .get(&pending.provider)
                .map(|p| p.base_handle())
                .unwrap_or_else(|| format!("{}_personal", pending.provider));
            propose_handle(&base, &existing_refs)
        });

    let final_handle = if yes || handle_opt.is_some() {
        default_handle
    } else {
        let input = prompt_plain_line(&format!("Handle [{default_handle}]: "))?;
        if input.is_empty() {
            default_handle
        } else {
            input
        }
    };
    validate_handle_name(&final_handle)?;

    let raw_domains = if !domains.is_empty() {
        domains
    } else if yes || pending.requested_domains.is_empty() {
        pending.requested_domains.clone()
    } else {
        let disp = pending.requested_domains.join(", ");
        let input = prompt_plain_line(&format!("Allowed domain(s) [{disp}]: "))?;
        if input.is_empty() {
            pending.requested_domains.clone()
        } else {
            input
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        }
    };

    let mut normalized_domains = Vec::with_capacity(raw_domains.len());
    for d in raw_domains {
        if !d.trim().is_empty() {
            normalized_domains.push(validate_domain_pattern(&d)?);
        }
    }

    let secret_val = if from_stdin {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        Zeroizing::new(buf.trim().to_string())
    } else if from_clipboard {
        let clip = read_clipboard()?;
        let v = Zeroizing::new(clip.expose_secret().trim().to_string());
        let _ = clear_clipboard();
        v
    } else if let Some(s) = secret_opt {
        Zeroizing::new(s.trim().to_string())
    } else {
        Zeroizing::new(read_secret_line(&format!(
            "Paste secret for '{final_handle}' (hidden): "
        ))?)
    };

    if secret_val.is_empty() {
        bail!("Secret value cannot be empty.");
    }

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

    let meta = vault.upsert_credential(NewCredential {
        handle: final_handle.clone(),
        allowed_domains: normalized_domains,
        injection_policy: InjectionPolicy::default(),
        tags: vec![format!("agent_request:{}", pending.agent_name)],
        provider_id,
        account_label: None,
        payload: CredentialPayload::ApiKey {
            value: secret_val.as_str().to_string(),
            header_template: None,
        },
    })?;

    let resolved = vault.resolve_credential_request(
        request_id,
        CredentialRequestStatus::Fulfilled,
        Some(&meta.handle),
    )?;

    let _ = vault.append_audit(NewAuditEvent {
        agent_name: "cli".to_string(),
        action: "credential_request_approve".to_string(),
        handle: Some(meta.handle.clone()),
        target_host: meta.allowed_domains.first().cloned(),
        decision: AuditDecision::Allow,
        reason: format!(
            "approved request {request_id} for agent '{}'",
            pending.agent_name
        ),
    });

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "request": resolved,
                "handle": meta.handle,
                "allowed_domains": meta.allowed_domains,
                "provider_id": meta.provider_id,
            })
        );
    } else {
        println!(
            "Approved request `{}` -> handle '{}' (domains={}).",
            resolved.id,
            meta.handle,
            meta.allowed_domains.join(", ")
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn format_friendly_error(err: &anyhow::Error) -> String {
    let msg = format!("{err:#}");
    let lower = msg.to_ascii_lowercase();

    let hint = if lower.contains("not initialized")
        || lower.contains("vault key missing")
        || lower.contains("no such file") && lower.contains("vault")
    {
        Some((
            "SealMux vault has not been initialized yet in this directory.",
            "Run `sealmux init` to create your encrypted vault (or `sealmux doctor --fix`).",
        ))
    } else if lower.contains("does not exist in this vault")
        || lower.contains("not found") && lower.contains("handle")
    {
        Some((
            "No credential with that handle name is stored in the vault.",
            "Run `sealmux list` to view existing handles, or `sealmux add` to add a new key.",
        ))
    } else if lower.contains("invalid domain") || lower.contains("domain pattern") {
        Some((
            "Domain-Lock patterns must be exact hostnames (e.g. `api.github.com`) or `*.domain` wildcards without paths/IPs.",
            "Re-run with a valid hostname pattern such as `--domains api.github.com`.",
        ))
    } else if lower.contains("kill switch") || lower.contains("kill-switch") {
        Some((
            "The SealMux Emergency Kill-Switch is currently locking all credential access.",
            "Run `sealmux resume` once you are ready to re-enable brokering.",
        ))
    } else if lower.contains("handle") && lower.contains("invalid") {
        Some((
            "Credential handles may only contain letters, numbers, `_`, and `-`.",
            "Choose a handle such as `github_personal` or `openai_prod`.",
        ))
    } else {
        None
    };

    match hint {
        Some((why, fix)) => format!("error: {msg}\n  why: {why}\n  fix: {fix}"),
        None => format!(
            "error: {msg}\n  fix: Run `sealmux doctor --fix` or `sealmux status` for diagnostics."
        ),
    }
}

fn read_secret_line(prompt: &str) -> Result<String> {
    if io::stdin().is_terminal() {
        return Ok(rpassword::prompt_password(prompt)?.trim().to_string());
    }
    eprint!("{prompt}");
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn open_browser_url(url: &str) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        StdCommand::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()?;
    }
    #[cfg(target_os = "macos")]
    {
        StdCommand::new("open").arg(url).spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        StdCommand::new("xdg-open").arg(url).spawn()?;
    }
    Ok(())
}
