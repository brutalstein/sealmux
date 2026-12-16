use std::fs;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, ExitCode};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use sealmux_cli::daemon::run_daemon;
use sealmux_cli::doctor::run_doctor;
use sealmux_cli::paths::{
    DEFAULT_DAEMON_PORT, DEFAULT_PROXY_PORT, mint_disk_bootstrap_token, open_vault,
    resolve_app_data_dir, resolve_home_dir, resolve_vault_dir, should_use_headless,
};
use sealmux_cli::service::{ServiceAction, handle_service_command};
use sealmux_connectors::{AgentKind, ConnectOptions, ConnectorRegistry, DiscoveryContext};
use sealmux_core::crypto::sha256_hex;
use sealmux_core::unsealer::default_unsealer_for_dir;
use sealmux_core::{
    AuditDecision, CredentialKind, CredentialPayload, InjectionPolicy, NewAuditEvent,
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
    issue_and_store_agent_token, validate_domain_pattern,
};
use sealmux_proxy::{
    ProxyState, RunEnvMapping, ensure_root_ca, run_wrapped_command, spawn_proxy_server,
};
use serde_json::{Value, json};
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

    /// Add or update a credential in the encrypted vault.
    Add {
        /// Unique handle name (alphanumeric, `_`, `-`).
        handle: String,
        /// Credential kind: api_key | login_password | totp_secret | mail_account | oauth2 | web_session | kv_bundle.
        #[arg(long, default_value = "api_key")]
        kind: String,
        /// Comma-separated or repeated allowed target domains (e.g. api.openai.com).
        #[arg(long, value_delimiter = ',')]
        domains: Vec<String>,
        /// Read plaintext secret value (or structured JSON object for non-API-key kinds) from stdin.
        #[arg(long)]
        from_stdin: bool,
        /// Inline secret string (prefer --from-stdin to avoid shell history).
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

    /// Inspect vault integrity, cipher mode, audit hash-chain, Root CA, connectors, and sidecar.
    Doctor {
        #[arg(long, default_value_t = DEFAULT_DAEMON_PORT)]
        port: u16,
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        proxy_port: u16,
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

    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            if is_mcp_stdio {
                tracing::error!(error = %err, "mcp stdio fatal error");
            } else {
                eprintln!("error: {err:#}");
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
        } => cmd_init(
            &vault_dir,
            headless,
            no_service,
            export_recovery.as_deref(),
            port,
            proxy_port,
            json_mode,
        ),
        Commands::Daemon {
            host,
            port,
            proxy_port,
            allow_non_loopback,
            headless,
        } => {
            run_daemon(
                vault_dir,
                &host,
                port,
                proxy_port,
                allow_non_loopback,
                headless,
            )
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
            handle,
            kind,
            domains,
            from_stdin,
            secret,
            username,
            totp,
            tags,
        } => cmd_add(
            &vault_dir, &handle, &kind, domains, from_stdin, secret, username, totp, tags,
            json_mode,
        ),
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
                cmd_oauth_connect(
                    &vault_dir,
                    &provider,
                    &handle,
                    &client_id,
                    client_secret.as_deref(),
                    scopes,
                    domains,
                    timeout_secs,
                    json_mode,
                )
                .await
            }
        },
        Commands::Capture {
            url,
            handle,
            recipe,
            domains,
            headless,
        } => {
            cmd_capture(
                &vault_dir, &url, &handle, recipe, domains, headless, json_mode,
            )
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
        Commands::Run(args) => cmd_run(&vault_dir, args).await,
        Commands::Mcp { action } => match action {
            McpCommands::Stdio {
                token,
                allow_loopback_for_tests,
            } => cmd_mcp_stdio(&vault_dir, token.as_deref(), allow_loopback_for_tests).await,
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
                let _ = SqliteVault::open(vault_dir.join("vault.db"), dek)?;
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
        Commands::Doctor { port, proxy_port } => {
            let report = run_doctor(&vault_dir, port, proxy_port).await;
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
            }
            Ok(if report.overall_healthy {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

fn cmd_init(
    vault_dir: &Path,
    headless: bool,
    no_service: bool,
    export_recovery: Option<&Path>,
    port: u16,
    proxy_port: u16,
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
    } else {
        println!("Initialized SealMux vault at {}", vault_dir.display());
        println!("  Cipher mode : {}", vault.storage_cipher_mode());
        println!("  Unsealer    : {}", unsealer.name());
        println!("  Local CA    : {}", ca.ca_cert_path.display());
        println!("  Autostart   : {service_msg}");
        if let Some((path, key)) = recovery_info {
            println!("  Recovery Kit: {path}");
            println!("  Recovery Key: {key}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_add(
    vault_dir: &Path,
    handle: &str,
    kind_str: &str,
    domains: Vec<String>,
    from_stdin: bool,
    secret_opt: Option<String>,
    username: Option<String>,
    totp: Option<String>,
    tags: Vec<String>,
    json_mode: bool,
) -> Result<ExitCode> {
    validate_handle_name(handle)?;
    let kind: CredentialKind = kind_str.parse()?;
    let (vault, _, _) = open_vault(vault_dir, false, false)?;

    let mut normalized_domains = Vec::with_capacity(domains.len());
    for d in domains {
        if !d.trim().is_empty() {
            normalized_domains.push(validate_domain_pattern(&d)?);
        }
    }

    let raw_input = if from_stdin {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        buf.trim().to_string()
    } else if let Some(s) = secret_opt {
        s
    } else {
        read_secret_line(&format!("Secret value for '{handle}' ({kind_str}): "))?
    };

    if raw_input.is_empty() {
        bail!("secret value cannot be empty");
    }

    let payload = if raw_input.starts_with('{') {
        let obj: Value = serde_json::from_str(&raw_input)
            .context("invalid JSON secret payload supplied to --from-stdin")?;
        CredentialPayload::from_kind_and_json(kind, obj)?
    } else {
        match kind {
            CredentialKind::ApiKey => CredentialPayload::ApiKey {
                value: raw_input,
                header_template: None,
            },
            CredentialKind::TotpSecret => CredentialPayload::TotpSecret { totp: raw_input },
            CredentialKind::LoginPassword => CredentialPayload::LoginPassword {
                username: username.unwrap_or_default(),
                password: raw_input,
                totp,
                login_url: None,
            },
            CredentialKind::WebSession => CredentialPayload::WebSession {
                login_url: String::new(),
                username,
                password: Some(raw_input),
                totp,
                recipe: None,
                keepalive_url: None,
            },
            _ => bail!(
                "for kind '{}', provide structured JSON payload matching `docs/API.md` via --from-stdin",
                kind.as_str()
            ),
        }
    };

    let meta = vault.upsert_credential(NewCredential {
        handle: handle.to_string(),
        allowed_domains: normalized_domains,
        injection_policy: InjectionPolicy::default(),
        tags,
        payload,
    })?;

    let _ = vault.append_audit(NewAuditEvent {
        agent_name: "cli".to_string(),
        action: "credential_add".to_string(),
        handle: Some(meta.handle.clone()),
        target_host: None,
        decision: AuditDecision::Allow,
        reason: format!("stored {} credential v{}", meta.kind.as_str(), meta.version),
    });

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&meta)?);
    } else {
        println!(
            "Saved handle '{}' ({}, version {}, domains={:?})",
            meta.handle,
            meta.kind.as_str(),
            meta.version,
            meta.allowed_domains
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_list(vault_dir: &Path, json_mode: bool) -> Result<ExitCode> {
    let (vault, _, _) = open_vault(vault_dir, false, false)?;
    let creds = vault.list_credentials()?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&creds)?);
    } else if creds.is_empty() {
        println!("Vault has 0 credentials.");
    } else {
        println!("{:<24} {:<15} {:<8} DOMAINS", "HANDLE", "KIND", "VER");
        for c in creds {
            println!(
                "{:<24} {:<15} v{:<7} {}",
                c.handle,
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

async fn cmd_capture(
    vault_dir: &Path,
    url: &str,
    handle: &str,
    recipe: Option<String>,
    domains: Vec<String>,
    headless: bool,
    json_mode: bool,
) -> Result<ExitCode> {
    validate_handle_name(handle)?;
    let (vault_concrete, _, _) = open_vault(vault_dir, false, false)?;
    let vault: Arc<dyn VaultRepository> = vault_concrete;
    let parsed = url::Url::parse(url).context("invalid capture URL")?;
    let host = parsed.host_str().context("capture URL missing host")?;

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

    let dlp = DlpEngine::new();
    dlp.rebuild_from_vault(vault.as_ref())?;
    let browser = BrowserSidecarCoordinator::new(vault, dlp, DomainPolicy::strict(), None);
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

fn read_secret_line(prompt: &str) -> Result<String> {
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
