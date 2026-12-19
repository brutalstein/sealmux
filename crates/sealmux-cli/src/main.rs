use std::fs;
use std::io::{self, IsTerminal, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, ExitCode};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, CommandFactory, Parser, Subcommand};
use sealmux_cli::agent_docs::{resolve_repo_root, sync_agent_docs};
use sealmux_cli::cli_schema::export_cli_schema;
use sealmux_cli::clipboard::{clear_clipboard, read_clipboard};
use sealmux_cli::completions::{install_completions, render_completion_script};
use sealmux_cli::daemon::run_daemon;
use sealmux_cli::doctor::run_doctor_with_options;
use sealmux_cli::i18n::{Localizer, suggest_closest};
use sealmux_cli::paste::{self, Pasted};
use sealmux_cli::paths::{
    DEFAULT_DAEMON_PORT, DEFAULT_PROXY_PORT, mint_disk_bootstrap_token, open_vault,
    resolve_app_data_dir, resolve_home_dir, resolve_vault_dir, should_use_headless,
};
use sealmux_cli::servers::{self, NewServer};
use sealmux_cli::service::{ServiceAction, handle_service_command};
use sealmux_cli::verify::verify_saved_handle;
use sealmux_cli::wizard::{
    AddCommandArgs, load_provider_registry, provider_dir, run_add, run_status,
};
use sealmux_connectors::{AgentKind, ConnectOptions, ConnectorRegistry, DiscoveryContext};
use sealmux_core::crypto::sha256_hex;
use sealmux_core::unsealer::default_unsealer_for_dir;
use sealmux_core::{
    AuditDecision, CredentialKind, CredentialPayload, CredentialRequestRecord,
    CredentialRequestStatus, InjectionPolicy, NewAuditEvent, NewCredential, SqliteVault, SudoMode,
    VaultRepository, classify_error_message, explain_error, export_recovery_kit,
    restore_recovery_kit, validate_handle_name,
};
use sealmux_importers::{apply_import, importer_for_format};
use sealmux_lifecycle::{
    BrowserSidecarCoordinator, LoopbackCallbackServer, MailEngine, NativeImapSmtpBackend,
    OAuthRecipeRegistry, OAuthRefresher, PkceSession, build_authorize_url,
};
use sealmux_mcp::{
    ACCESS_REQUEST_PROVIDER, McpAppContext, RECORD_REQUEST_PROVIDER, SSH_REQUEST_PROVIDER,
    run_stdio_server,
};
use sealmux_policy::{
    AgentRateLimiter, AuthenticatedAgent, DlpEngine, DomainPolicy, KillSwitch, ShellKind,
    issue_and_store_agent_token, propose_handle, resolve_howto, validate_domain_pattern,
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
    command: Option<Commands>,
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
        /// Export an encrypted recovery kit immediately after initialization (interactive terminal only).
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
        /// Run without a console window (set by the Windows autostart task).
        #[arg(long)]
        background: bool,
    },

    /// Manage the native OS autostart background service (Task Scheduler / launchd / systemd --user).
    Service {
        #[command(subcommand)]
        action: ServiceAction,
        #[arg(long, global = true, default_value_t = DEFAULT_DAEMON_PORT)]
        port: u16,
        #[arg(long, global = true, default_value_t = DEFAULT_PROXY_PORT)]
        proxy_port: u16,
        #[arg(long, global = true)]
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
        /// Credential kind: api_key | login_password | totp_secret | mail_account | oauth2 | web_session | kv_bundle | ssh_server.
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

    /// Store anything from the clipboard: a key, a password, an address, a list. Names it for you.
    Paste {
        /// Name to use. It must be free. Without it SealMux picks one.
        #[arg(long)]
        name: Option<String>,
        /// Read the text from stdin instead of the clipboard.
        #[arg(long)]
        from_stdin: bool,
        /// Read the text from a file instead of the clipboard.
        #[arg(long, conflicts_with = "from_stdin")]
        from_file: Option<PathBuf>,
        /// Comma-separated tags.
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
    },

    /// Add SSH servers that agents can work on, run commands and copy files.
    Ssh {
        #[command(subcommand)]
        action: SshCommands,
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

    /// Rotate an existing credential secret safely (hidden input, keeps handle & narrow domains intact).
    Rotate {
        /// Existing credential handle to rotate.
        handle: String,
        /// Read replacement secret from stdin instead of hidden prompt.
        #[arg(long)]
        from_stdin: bool,
        /// Read replacement secret once from clipboard and clear clipboard immediately.
        #[arg(long)]
        from_clipboard: bool,
        /// Verify the replacement secret against the provider endpoint before completing.
        #[arg(long)]
        verify: bool,
        /// Skip interactive confirmations.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Allow loopback URLs for local mock integration tests.
        #[arg(long, hide = true)]
        allow_loopback_for_tests: bool,
    },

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
        /// Also install the SealMux Agent Skill or rule file in SealMux-owned paths (never edits CLAUDE.md / AGENTS.md).
        #[arg(long)]
        with_skill: bool,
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

    /// List, inspect, or fuzzy-search built-in and custom YAML API/OAuth providers.
    Providers {
        #[command(subcommand)]
        action: ProvidersCommands,
    },

    /// Export the machine-readable CLI command & flag schema generated from clap.
    Schema,

    /// Explain a SealMux error code (`SMX-E0006`) or error message offline with causes and fix.
    Explain {
        /// Error code (`SMX-E0006`) or error text to look up.
        code_or_message: String,
    },

    /// Turn a natural-language request (English or Turkish) into exact safe SealMux commands.
    Howto {
        /// Natural-language request (e.g. `"add my stripe key"` or `connect cursor`).
        #[arg(required = true)]
        query: Vec<String>,
        /// Override target shell (`powershell`, `bash`, `zsh`, `fish`).
        #[arg(long)]
        shell: Option<String>,
    },

    /// Generate or drift-check single-source Agent Skills, CLI schema, and assistant rule files.
    AgentDocs {
        #[command(subcommand)]
        action: AgentDocsCommands,
    },

    /// Generate or install dynamic shell completions (PowerShell, bash, zsh, fish).
    Completions {
        #[command(subcommand)]
        action: CompletionsCommands,
    },

    /// Internal dynamic completion helper emitting non-secret handle or provider IDs.
    #[command(name = "__complete-dynamic", hide = true)]
    CompleteDynamic {
        /// Target list: `handles` or `providers`.
        kind: String,
    },
}

#[derive(Subcommand)]
enum CompletionsCommands {
    /// Print PowerShell completion script (with dynamic handle & provider completion).
    Powershell,
    /// Print bash completion script (with dynamic handle & provider completion).
    Bash,
    /// Print zsh completion script (with dynamic handle & provider completion).
    Zsh,
    /// Print fish completion script (with dynamic handle & provider completion).
    Fish,
    /// Install dynamic completions into the user's shell profile or completions directory.
    Install {
        /// Override target shell (`powershell`, `bash`, `zsh`, `fish`).
        #[arg(long)]
        shell: Option<String>,
        /// Preview installation target without writing files.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum AgentDocsCommands {
    /// Regenerate all skill, schema, and assistant rule files (or verify freshness with `--check`).
    Generate {
        /// Fail with non-zero exit if any generated file is missing or stale.
        #[arg(long)]
        check: bool,
        /// Optional repository root directory override.
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SshCommands {
    /// Store a server login, confirm the server's identity and check that it works.
    Add {
        /// Alias from `~/.ssh/config`, or `user@host[:port]`.
        target: String,
        /// Name to use. It must be free. Without it SealMux picks one.
        #[arg(long)]
        name: Option<String>,
        /// Private key file. Default: the file from `~/.ssh/config`, then the clipboard, then a password prompt.
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// How commands become root: passwordless | password | off.
        #[arg(long, value_parser = parse_sudo_mode)]
        sudo: Option<SudoMode>,
        /// Expected server fingerprint (`SHA256:...`), to add a server without a question.
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Run one command on a stored server. Output is masked.
    Exec {
        /// Server handle.
        handle: String,
        /// Send this command's standard input to the remote command.
        #[arg(long)]
        stdin: bool,
        /// Command line, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Copy a local file to a stored server.
    Put {
        /// Server handle.
        handle: String,
        /// Local file.
        local: PathBuf,
        /// Absolute path on the server.
        remote: String,
    },
    /// Copy a file from a stored server.
    Get {
        /// Server handle.
        handle: String,
        /// Absolute path on the server.
        remote: String,
        /// Local file to create.
        local: PathBuf,
        /// Replace an existing local file.
        #[arg(long)]
        force: bool,
    },
}

fn parse_sudo_mode(text: &str) -> std::result::Result<SudoMode, String> {
    match text {
        "passwordless" => Ok(SudoMode::Passwordless),
        "password" => Ok(SudoMode::Password),
        "off" => Ok(SudoMode::Off),
        _ => Err("use passwordless, password or off".to_string()),
    }
}

#[derive(Subcommand)]
enum ProvidersCommands {
    /// List all known built-in and `~/.sealmux/providers/` entries.
    List,
    /// Show full details (URLs, narrow domains, domain templates, inject rules) for a provider.
    Show {
        /// Provider ID or alias (e.g. `stripe`, `gemini`, `jira`).
        id: String,
    },
    /// Fuzzy search providers across IDs, aliases (including typos & Turkish), categories, and keywords.
    Search {
        /// Search text.
        text: String,
    },
    /// List provider proposals awaiting review.
    Pending,
    /// Review and activate one pending recipe in an interactive terminal.
    Approve {
        /// Pending provider ID.
        id: String,
    },
    /// Discard a pending provider proposal.
    Reject {
        /// Pending provider ID.
        id: String,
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
    /// Export an Argon2id-encrypted recovery kit for vault disaster recovery (interactive terminal only).
    Export { file: PathBuf },
    /// Restore the master vault DEK from an encrypted recovery kit on a new machine.
    Restore {
        file: PathBuf,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        headless: bool,
    },
}

fn main() -> ExitCode {
    let builder = std::thread::Builder::new()
        .name("sealmux-main".to_string())
        .stack_size(8 * 1024 * 1024);

    match builder.spawn(run_cli_main_worker) {
        Ok(handle) => match handle.join() {
            Ok(code) => code,
            Err(_) => {
                eprintln!("error: sealmux main worker panicked [SMX-E9999]");
                ExitCode::FAILURE
            }
        },
        Err(_) => run_cli_main_worker(),
    }
}

fn run_cli_main_worker() -> ExitCode {
    let cli = Cli::parse();
    let is_mcp_stdio = matches!(
        cli.command,
        Some(Commands::Mcp {
            action: McpCommands::Stdio { .. }
        })
    );

    #[cfg(windows)]
    if matches!(
        cli.command,
        Some(Commands::Daemon {
            background: true,
            ..
        })
    ) {
        release_console();
    }

    // Only the long-running daemon logs at info; interactive commands (and `run`, whose stderr
    // is shared with the child) stay quiet unless RUST_LOG asks for more.
    init_tracing(matches!(cli.command, Some(Commands::Daemon { .. })));

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to start async runtime: {err} [SMX-E9999]");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(Box::pin(run(cli))) {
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

/// Leave the console window Task Scheduler opens: closing that window would kill the daemon.
#[cfg(windows)]
fn release_console() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn FreeConsole() -> i32;
        fn SetStdHandle(std_handle: u32, handle: *mut std::ffi::c_void) -> i32;
    }
    const STD_HANDLES: [u32; 3] = [-10_i32 as u32, -11_i32 as u32, -12_i32 as u32];
    // SAFETY: plain Win32 calls without borrowed memory, made before any thread uses stdio. The
    // handles are cleared because Windows may reuse their closed values for files opened later.
    unsafe {
        for std_handle in STD_HANDLES {
            SetStdHandle(std_handle, std::ptr::null_mut());
        }
        FreeConsole();
    }
}

fn init_tracing(verbose: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(if verbose { "info" } else { "warn" }));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .try_init();
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let vault_dir = resolve_vault_dir(cli.vault.as_deref());
    let json_mode = cli.json;

    let Some(command) = cli.command else {
        return Box::pin(cmd_default_overview(&vault_dir, json_mode)).await;
    };

    match command {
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
            background: _,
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
        Commands::Paste {
            name,
            from_stdin,
            from_file,
            tags,
        } => {
            Box::pin(cmd_paste(
                &vault_dir,
                name,
                from_stdin,
                from_file.as_deref(),
                tags,
                json_mode,
            ))
            .await
        }
        Commands::Ssh { action } => Box::pin(cmd_ssh(&vault_dir, action, json_mode)).await,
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
        Commands::Rotate {
            handle,
            from_stdin,
            from_clipboard,
            verify,
            yes,
            allow_loopback_for_tests,
        } => {
            Box::pin(cmd_rotate(
                &vault_dir,
                &handle,
                from_stdin,
                from_clipboard,
                verify,
                yes,
                allow_loopback_for_tests,
                json_mode,
            ))
            .await
        }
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
            with_skill,
            project,
            port,
            proxy_port,
        } => cmd_connect(
            &vault_dir, all, agent, dry_run, stdio, wsl_bridge, rotate, with_skill, project, port,
            proxy_port, json_mode,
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
            RecoveryCommands::Export { file } => {
                require_human_terminal("sealmux recovery export")?;
                let (vault, _, dek) = open_vault(&vault_dir, false, false)?;
                let passphrase = Zeroizing::new(read_secret_line(
                    "Recovery passphrase (leave empty to generate a recovery key): ",
                )?);
                let key = export_recovery_kit(&dek, &file, Some(passphrase.as_str()))?;
                let now = time::OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_else(|_| "1".to_string());
                let _ = vault.set_meta_flag("recovery_exported_at", &now);
                if json_mode {
                    println!(
                        "{}",
                        json!({
                            "schema_version": "1",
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
                // Prove the key fits before it replaces the stored one: a kit from another vault
                // would otherwise lock this vault for good.
                let vault = SqliteVault::open(&vault_dir, dek.clone())?;
                let stored = vault.list_credentials()?;
                if !stored.is_empty()
                    && !stored
                        .iter()
                        .any(|c| matches!(vault.get_credential_by_handle(&c.handle), Ok(Some(_))))
                {
                    bail!(
                        "this recovery kit belongs to a different vault: its key cannot open the credentials in {}. Nothing was changed.",
                        vault_dir.display()
                    );
                }
                unsealer.seal_dek(&dek)?;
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
        } => {
            Box::pin(cmd_approve(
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
            ))
            .await
        }
        Commands::Providers { action } => cmd_providers(&vault_dir, action, json_mode),
        Commands::Schema => cmd_schema(),
        Commands::Explain { code_or_message } => cmd_explain(&code_or_message, json_mode),
        Commands::Howto { query, shell } => {
            cmd_howto(&vault_dir, &query.join(" "), shell.as_deref(), json_mode)
        }
        Commands::AgentDocs { action } => match action {
            AgentDocsCommands::Generate { check, root } => {
                cmd_agent_docs_generate(check, root.as_deref(), json_mode)
            }
        },
        Commands::Completions { action } => cmd_completions(action, json_mode),
        Commands::CompleteDynamic { kind } => cmd_complete_dynamic(&vault_dir, &kind),
    }
}

fn cmd_agent_docs_generate(check: bool, root: Option<&Path>, json_mode: bool) -> Result<ExitCode> {
    let repo_root = resolve_repo_root(root)?;
    let schema = export_cli_schema(&Cli::command());
    let report = sync_agent_docs(&repo_root, &schema, check)?;

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if check {
        if report.ok {
            println!(
                "All {} generated SealMux agent-docs & schema files are up to date.",
                report.total_files
            );
        } else {
            eprintln!("Stale or missing generated agent-docs files:");
            for f in &report.stale_files {
                eprintln!("  - {f}");
            }
            eprintln!("Run `sealmux agent-docs generate` to regenerate them cleanly.");
        }
    } else if report.updated_files.is_empty() {
        println!(
            "All {} generated files are already up to date.",
            report.total_files
        );
    } else {
        println!(
            "Generated {} file(s) ({} total managed):",
            report.updated_files.len(),
            report.total_files
        );
        for f in &report.updated_files {
            println!("  + {f}");
        }
    }

    Ok(if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn cmd_providers(vault_dir: &Path, action: ProvidersCommands, json_mode: bool) -> Result<ExitCode> {
    let dir = provider_dir(vault_dir);
    let reg = load_provider_registry(vault_dir);
    match action {
        ProvidersCommands::List => {
            let items: Vec<_> = reg.list().collect();
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "providers": items }))?
                );
            } else {
                println!(
                    "{:<18} {:<10} {:<24} ALLOWED DOMAINS / TEMPLATES",
                    "ID", "KIND", "NAME"
                );
                println!("{}", "-".repeat(86));
                for p in items {
                    let doms = if !p.domain_templates.is_empty() {
                        p.domain_templates
                            .iter()
                            .map(|t| t.template.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    } else {
                        p.allowed_domains.join(", ")
                    };
                    println!(
                        "{:<18} {:<10} {:<24} {}",
                        p.id,
                        p.kind.as_str(),
                        p.display_name,
                        doms
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ProvidersCommands::Show { id } => {
            let spec = reg.resolve_id_or_alias(&id).ok_or_else(|| {
                let all_ids: Vec<&str> = reg.list().map(|p| p.id.as_str()).collect();
                if let Some(suggestion) = suggest_closest(&id, &all_ids) {
                    let loc = Localizer::load(Some(vault_dir));
                    anyhow::anyhow!(
                        "Unknown provider `{id}`. {}: `{suggestion}` (`sealmux providers show {suggestion}`). [SMX-E0019]",
                        loc.t("error.did_you_mean")
                    )
                } else {
                    anyhow::anyhow!("Unknown provider `{id}`. [SMX-E0019]")
                }
            })?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(spec)?);
            } else {
                println!("Provider    : {} ({})", spec.display_name, spec.id);
                println!("Category    : {}", spec.category);
                println!("Kind        : {}", spec.kind.as_str());
                println!("Support     : {}", spec.support.as_str());
                println!("Evidence    : {}", spec.verification.status.as_str());
                for limitation in &spec.limitations {
                    println!("Limitation  : {limitation}");
                }
                if let Some(url) = spec.effective_create_key_url() {
                    println!("Create key  : {url}");
                }
                if !spec.allowed_domains.is_empty() {
                    println!("Domains     : {}", spec.allowed_domains.join(", "));
                }
                for tmpl in &spec.domain_templates {
                    println!(
                        "Template    : {}  (e.g. {}) -> {}",
                        tmpl.template, tmpl.example, tmpl.prompt
                    );
                }
                if !spec.aliases.is_empty() {
                    println!("Aliases     : {}", spec.aliases.join(", "));
                }
                if let Some(note) = &spec.notes {
                    println!("Notes       : {note}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ProvidersCommands::Search { text } => {
            let matches = reg.search(&text);
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "matches": matches }))?
                );
            } else if matches.is_empty() {
                println!(
                    "No providers matched '{text}'. Use `sealmux providers list` to inspect all entries."
                );
            } else {
                for p in matches {
                    println!(
                        "{:<18} {:<10} {:<26} {}",
                        p.id,
                        p.category,
                        p.display_name,
                        p.allowed_domains.join(", ")
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ProvidersCommands::Pending => {
            let ids = sealmux_policy::list_pending(&dir);
            if json_mode {
                println!("{}", json!({ "pending": ids }));
            } else if ids.is_empty() {
                println!("No provider proposals are pending.");
            } else {
                for id in ids {
                    println!("{id}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ProvidersCommands::Approve { id } => {
            if json_mode || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
                bail!("Provider approval requires your interactive terminal.");
            }
            let yaml = sealmux_policy::read_pending(&dir, &id).map_err(anyhow::Error::msg)?;
            let (report, spec) = sealmux_policy::validate_proposal(&yaml, &reg);
            println!("{}", serde_json::to_string_pretty(&report)?);
            let Some(spec) = spec.filter(|spec| report.valid && spec.id == id) else {
                bail!("The pending recipe failed validation.");
            };
            println!("{}", serde_json::to_string_pretty(&spec)?);
            println!(
                "Confirm the exact destination hosts and authentication against the official documentation."
            );
            if prompt_plain_line(&format!("Type the provider ID ({id}) to activate it: "))? != id {
                bail!("Provider approval cancelled.");
            }
            let (_, path) =
                sealmux_policy::approve_pending(&dir, &id, &yaml).map_err(anyhow::Error::msg)?;
            println!(
                "Provider {id} is available at {}. Enroll credentials separately.",
                path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        ProvidersCommands::Reject { id } => {
            sealmux_policy::reject_pending(&dir, &id).map_err(anyhow::Error::msg)?;
            if json_mode {
                println!("{}", json!({ "rejected": id }));
            } else {
                println!("Rejected provider proposal {id}.");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_schema() -> Result<ExitCode> {
    let schema = export_cli_schema(&Cli::command());
    println!("{}", serde_json::to_string_pretty(&schema)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_explain(code_or_message: &str, json_mode: bool) -> Result<ExitCode> {
    let entry = explain_error(code_or_message);
    if json_mode {
        println!("{}", serde_json::to_string_pretty(entry)?);
    } else {
        let loc = Localizer::load(None);
        println!("{} — {}", entry.code, entry.title);
        println!("  {} : {}", loc.t("error.why_label"), entry.explanation);
        println!("  {}:", loc.t("error.causes_label"));
        for c in entry.causes {
            println!("    - {c}");
        }
        println!("  {} : {}", loc.t("error.fix_label"), entry.fix_command);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_howto(
    vault_dir: &Path,
    query: &str,
    shell_opt: Option<&str>,
    json_mode: bool,
) -> Result<ExitCode> {
    let shell = match shell_opt {
        Some(raw) => ShellKind::parse(raw).map_err(|e| anyhow::anyhow!("{e}"))?,
        None => ShellKind::detect_default(),
    };
    let reg = load_provider_registry(vault_dir);
    let existing_handles: Vec<String> = open_vault(vault_dir, false, false)
        .ok()
        .and_then(|(v, _, _)| v.list_credentials().ok())
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.handle)
        .collect();
    let existing_refs: Vec<&str> = existing_handles.iter().map(String::as_str).collect();
    let out = resolve_howto(&reg, query, shell, &existing_refs);

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "{} ({}; confidence={}; shell={})",
            out.display_name.as_deref().unwrap_or(out.kind),
            out.kind,
            out.confidence,
            out.shell.as_str()
        );
        if let Some(url) = &out.create_key_url {
            println!("  Key URL : {url}");
        }
        if !out.allowed_domains.is_empty() {
            println!("  Domains : {}", out.allowed_domains.join(", "));
        }
        if let Some(h) = &out.recommended_handle {
            println!("  Handle  : {h}");
        }
        println!("\nSteps:");
        for (idx, step) in out.steps.iter().enumerate() {
            println!("  {}. {step}", idx + 1);
        }
        if !out.commands.is_empty() {
            println!("\nCommands:");
            for cmd in &out.commands {
                println!("  # {}", cmd.label);
                println!("  {}", cmd.command);
            }
        }
        if let Some(v) = &out.verify_command {
            println!("\nVerify: {v}");
        }
        if let Some(u) = &out.usage_example {
            println!("Use   : {u}");
        }
        for w in &out.warnings {
            println!("! {w}");
        }
    }
    Ok(ExitCode::SUCCESS)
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
    if export_recovery.is_some() {
        require_human_terminal("sealmux init --export-recovery")?;
    }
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
    } else {
        let loc = Localizer::load(Some(vault_dir));
        println!("  {}", loc.t("backup.reminder"));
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
            let outcomes = registry.connect_detected(
                &discovery_ctx,
                vault_ref,
                &ConnectOptions {
                    with_skill: true,
                    ..Default::default()
                },
            )?;
            for o in outcomes {
                if o.changed {
                    println!("  + Connected {} -> {}", o.agent, o.config_path);
                    for sp in &o.skill_paths {
                        println!("    + Installed skill/rule -> {sp}");
                    }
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
    let Some(cred) = vault.get_credential_by_handle(handle)? else {
        return Err(handle_not_found(
            vault.as_ref(),
            vault_dir,
            handle,
            "sealmux test ",
        ));
    };
    if cred.meta.kind == CredentialKind::SshServer {
        servers::verify_server(vault.as_ref(), handle).await?;
        if json_mode {
            println!("{}", json!({ "handle": handle, "verified": true }));
        } else {
            println!("Login to '{handle}' works.");
        }
        return Ok(ExitCode::SUCCESS);
    }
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
        return Err(handle_not_found(
            vault.as_ref(),
            vault_dir,
            handle,
            "sealmux rm ",
        ));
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
        for warning in &report.warnings {
            println!("  ! {warning}");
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
    let recipe = match registry.get(provider) {
        Ok(r) => r.clone(),
        Err(err) => {
            let names = registry.list_providers();
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            if let Some(suggestion) = suggest_closest(provider, &refs) {
                let loc = Localizer::load(Some(vault_dir));
                bail!(
                    "{err}. {}: `{suggestion}` (`sealmux login {suggestion}`). [SMX-E0019]",
                    loc.t("error.did_you_mean")
                );
            }
            return Err(err.into());
        }
    };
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
    let recipe = match registry.get(provider) {
        Ok(r) => r.clone(),
        Err(err) => {
            let names = registry.list_providers();
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            if let Some(suggestion) = suggest_closest(provider, &refs) {
                let loc = Localizer::load(Some(vault_dir));
                bail!(
                    "{err}. {}: `{suggestion}` (`sealmux login {suggestion}`). [SMX-E0019]",
                    loc.t("error.did_you_mean")
                );
            }
            return Err(err.into());
        }
    };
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

macro_rules! sidecar_sources {
    ($($path:literal),+ $(,)?) => {
        &[$(($path, include_str!(concat!("../../../sidecar-browser/", $path)))),+]
    };
}

/// Sidecar source shipped inside the binary, so a prebuilt install needs no repository checkout.
const SIDECAR_SOURCES: &[(&str, &str)] = sidecar_sources![
    "package.json",
    "package-lock.json",
    "tsconfig.json",
    "scripts/clean.mjs",
    "src/cli.ts",
    "src/domain.ts",
    "src/engine.ts",
    "src/fingerprint.ts",
    "src/index.ts",
    "src/protocol.ts",
    "src/recipe.ts",
    "src/secrets.ts",
];

/// Directory to build the sidecar in: an explicit override, the checkout this binary was built
/// from, or the bundled source written to the vault directory. The working directory is never
/// consulted, because a project could plant code there that would receive login secrets.
fn prepare_sidecar_source_dir(vault_dir: &Path) -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("SEALMUX_SIDECAR_SOURCE_DIR") {
        let p = PathBuf::from(explicit);
        if p.join("package.json").is_file() {
            return Ok(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let checkout = dir.join("../../sidecar-browser");
        if checkout.join("package.json").is_file() {
            return Ok(checkout);
        }
    }
    let target = vault_dir.join("sidecar-browser");
    for (path, content) in SIDECAR_SOURCES {
        let file = target.join(path);
        std::fs::create_dir_all(file.parent().unwrap_or(&target))?;
        std::fs::write(&file, content)
            .with_context(|| format!("failed to write {}", file.display()))?;
    }
    Ok(target)
}

fn ensure_playwright_sidecar_installed(vault_dir: &Path, yes: bool, json_mode: bool) -> Result<()> {
    if json_mode || (!io::stdin().is_terminal() && !yes) {
        bail!(
            "Optional Playwright browser sidecar is not installed. Run `sealmux capture --yes <url> --handle <handle>` to install it on demand, or run `cd sidecar-browser && npm ci && npm run build && npx playwright install chromium`."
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
            "Node.js (`node`) was not found on PATH. Install Node.js 22+ first, then re-run `sealmux capture`."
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

    let sidecar_dir = prepare_sidecar_source_dir(vault_dir)?;

    eprintln!(
        "Installing optional Playwright browser sidecar in {}...",
        sidecar_dir.display()
    );
    let st_install = StdCommand::new(&npm)
        .arg("ci")
        .current_dir(&sidecar_dir)
        .status()
        .context("failed to run `npm ci` for sidecar-browser")?;
    if !st_install.success() {
        bail!("`npm ci` failed inside {}", sidecar_dir.display());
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
    with_skill: bool,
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
        with_skill,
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
            for sp in &o.skill_paths {
                println!("      skill/rule: {sp}");
            }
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

/// `SMX-E0003` error for a missing handle. Suggests the closest stored one, shown after `usage`.
fn handle_not_found(
    vault: &dyn VaultRepository,
    vault_dir: &Path,
    handle: &str,
    usage: &str,
) -> anyhow::Error {
    let handles: Vec<String> = match vault.list_credentials() {
        Ok(creds) => creds.into_iter().map(|c| c.handle).collect(),
        Err(err) => return err.into(),
    };
    let refs: Vec<&str> = handles.iter().map(String::as_str).collect();
    match suggest_closest(handle, &refs) {
        Some(suggestion) => anyhow::anyhow!(
            "handle '{handle}' not found. {}: `{suggestion}` (`{usage}{suggestion}`). [SMX-E0003]",
            Localizer::load(Some(vault_dir)).t("error.did_you_mean")
        ),
        None => anyhow::anyhow!("handle '{handle}' not found [SMX-E0003]"),
    }
}

async fn cmd_run(vault_dir: &Path, args: RunArgs) -> Result<ExitCode> {
    let (vault_concrete, _, dek) = open_vault(vault_dir, false, false)?;
    let vault: Arc<dyn VaultRepository> = vault_concrete;
    let ca = ensure_root_ca(vault_dir, &dek)?;

    let mut mappings = Vec::with_capacity(args.envs.len());
    for spec in &args.envs {
        let mapping = RunEnvMapping::parse(spec)?;
        if vault.get_credential_by_handle(&mapping.handle)?.is_none() {
            let usage = format!("sealmux run --env {}=smx:", mapping.env_var);
            return Err(handle_not_found(
                vault.as_ref(),
                vault_dir,
                &mapping.handle,
                &usage,
            ));
        }
        mappings.push(mapping);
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
        kill_switch: KillSwitch::load_from_vault(vault.as_ref())?,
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
    let kill_switch = KillSwitch::load_from_vault(vault.as_ref())?;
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
    let http =
        McpAppContext::build_direct_http_client(Vec::new(), policy.allow_loopback_for_tests)?;
    let ctx = Arc::new(McpAppContext {
        providers_dir: provider_dir(vault_dir),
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
async fn cmd_approve(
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

    match pending.provider.as_str() {
        ACCESS_REQUEST_PROVIDER => {
            return approve_access(vault.as_ref(), &pending, json_mode);
        }
        SSH_REQUEST_PROVIDER => {
            let target = prompt_plain_line("Server (name from ~/.ssh/config, or user@host): ")?;
            let new = NewServer {
                target,
                name: handle_opt.map(str::to_string),
                tags: vec![format!("agent_request:{}", pending.agent_name)],
                ..Default::default()
            };
            let meta = servers::add_server(vault.as_ref(), new, json_mode).await?;
            return finish_approval(vault.as_ref(), &pending, &meta, json_mode);
        }
        RECORD_REQUEST_PROVIDER => {
            let text = if from_stdin {
                read_stdin_text()?
            } else if let Some(text) = secret_opt {
                Zeroizing::new(text)
            } else {
                if !from_clipboard {
                    prompt_plain_line("Copy the information, then press Enter: ")?;
                }
                Zeroizing::new(read_clipboard()?.expose_secret().to_string())
            };
            return approve_record(
                vault.as_ref(),
                &pending,
                &text,
                handle_opt,
                !from_stdin,
                yes,
                json_mode,
            );
        }
        _ => {}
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
        injection_policy: InjectionPolicy {
            allowed_headers: reg
                .get(&pending.provider)
                .and_then(sealmux_policy::ProviderSpec::enrollment_headers),
            allowed_query_params: reg
                .get(&pending.provider)
                .map(sealmux_policy::ProviderSpec::enrollment_query_params)
                .unwrap_or_default(),
            ..Default::default()
        },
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

/// Let an existing entry be used in more places. Only the owner can answer, so no flag skips this.
fn approve_access(
    vault: &SqliteVault,
    pending: &CredentialRequestRecord,
    json_mode: bool,
) -> Result<ExitCode> {
    let handle = pending.requested_handle.as_deref().unwrap_or_default();
    let access = paste::Access::from_request(vault, pending)?;
    if json_mode || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!(
            "Only you can allow this. Run `sealmux approve {}` in your own terminal, or use `sealmux ui`.",
            pending.id
        );
    }
    println!("Entry '{handle}':");
    for line in access.explain() {
        println!("  {line}");
    }
    if !confirm("Allow this? [y/N]: ")? {
        bail!("Nothing was changed. To refuse the request, add --decline.");
    }
    let meta = paste::grant(vault, handle, &access)?;
    finish_approval(vault, pending, &meta, json_mode)
}

fn approve_record(
    vault: &SqliteVault,
    pending: &CredentialRequestRecord,
    text: &str,
    name: Option<&str>,
    clear: bool,
    yes: bool,
    json_mode: bool,
) -> Result<ExitCode> {
    if text.trim().is_empty() {
        bail!("There is nothing to store: the text is empty.");
    }
    let access = paste::Access::from_request(vault, pending)?;
    if !access.is_empty() && !yes {
        for line in access.explain() {
            println!("  {line}");
        }
        if !confirm("Store it and allow this? [y/N]: ")? {
            bail!("Nothing was stored.");
        }
    }
    let tags = vec![format!("agent_request:{}", pending.agent_name)];
    let mut draft = paste::record_from(text);
    if let Some(wanted) = &pending.requested_handle {
        draft.base.clone_from(wanted);
    }
    let mut meta = paste::store(vault, draft, name, tags, "cli")?;
    if clear {
        let _ = clear_clipboard();
    }
    if !access.is_empty() {
        meta = paste::grant(vault, &meta.handle, &access)?;
    }
    finish_approval(vault, pending, &meta, json_mode)
}

fn finish_approval(
    vault: &SqliteVault,
    pending: &CredentialRequestRecord,
    meta: &sealmux_core::CredentialMetadata,
    json_mode: bool,
) -> Result<ExitCode> {
    let resolved = paste::fulfil(vault, pending, meta, "cli")?;
    if json_mode {
        println!(
            "{}",
            json!({
                "request": resolved,
                "handle": meta.handle,
                "allowed_domains": meta.allowed_domains,
            })
        );
    } else {
        println!("Approved request `{}` -> '{}'.", resolved.id, meta.handle);
    }
    Ok(ExitCode::SUCCESS)
}

fn confirm(prompt: &str) -> Result<bool> {
    Ok(matches!(
        prompt_plain_line(prompt)?.to_ascii_lowercase().as_str(),
        "y" | "yes" | "e" | "evet"
    ))
}

fn read_stdin_text() -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut text)?;
    Ok(text)
}

async fn cmd_paste(
    vault_dir: &Path,
    name: Option<String>,
    from_stdin: bool,
    from_file: Option<&Path>,
    tags: Vec<String>,
    json_mode: bool,
) -> Result<ExitCode> {
    let (vault, _, _) = open_vault(vault_dir, false, false)?;
    let from_clipboard = !from_stdin && from_file.is_none();
    let text = if let Some(file) = from_file {
        Zeroizing::new(
            std::fs::read_to_string(file)
                .with_context(|| format!("Could not read {} as text", file.display()))?,
        )
    } else if from_stdin {
        read_stdin_text()?
    } else {
        Zeroizing::new(read_clipboard()?.expose_secret().to_string())
    };

    let meta = match paste::recognise(&text, &load_provider_registry(vault_dir))? {
        Pasted::Entry(draft) => paste::store(vault.as_ref(), *draft, name.as_deref(), tags, "cli")?,
        Pasted::SshKey => {
            let target = if io::stdin().is_terminal() && !json_mode {
                prompt_plain_line(
                    "This is a private key. Server (user@host or a name from ~/.ssh/config, empty = only store it): ",
                )?
            } else {
                String::new()
            };
            if target.is_empty() {
                let mut draft = paste::record_from("");
                draft.base = "private_key".to_string();
                draft.payload = CredentialPayload::KvBundle {
                    fields: [("private_key".to_string(), text.trim().to_string())].into(),
                };
                paste::store(vault.as_ref(), draft, name.as_deref(), tags, "cli")?
            } else {
                let new = NewServer {
                    target,
                    name,
                    key_text: Some(text.clone()),
                    tags,
                    ..Default::default()
                };
                servers::add_server(vault.as_ref(), new, true).await?
            }
        }
    };
    if from_clipboard {
        let _ = clear_clipboard();
    }

    let fields = paste::field_names(vault.as_ref(), &meta.handle)?;
    if json_mode {
        println!(
            "{}",
            json!({
                "handle": meta.handle,
                "kind": meta.kind,
                "provider_id": meta.provider_id,
                "allowed_domains": meta.allowed_domains,
                "fields": fields,
            })
        );
        return Ok(ExitCode::SUCCESS);
    }
    println!("Saved as '{}' ({}).", meta.handle, meta.kind);
    if !fields.is_empty() {
        println!("  Fields: {}", fields.join(", "));
        println!(
            "  Agents see these names, never the values. They must ask you before they use it anywhere."
        );
    } else if !meta.allowed_domains.is_empty() {
        println!("  Usable only on: {}", meta.allowed_domains.join(", "));
    }
    if from_clipboard {
        println!("  The clipboard was cleared.");
    } else if let Some(file) = from_file {
        println!("  The file {} still exists.", file.display());
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_ssh(vault_dir: &Path, action: SshCommands, json_mode: bool) -> Result<ExitCode> {
    let (vault, _, _) = open_vault(vault_dir, false, false)?;
    match action {
        SshCommands::Add {
            target,
            name,
            key_file,
            sudo,
            fingerprint,
        } => {
            let new = NewServer {
                target,
                name,
                key_file,
                sudo,
                fingerprint,
                ..Default::default()
            };
            let meta = servers::add_server(vault.as_ref(), new, json_mode).await?;
            if json_mode {
                println!("{}", json!({ "handle": meta.handle, "kind": meta.kind }));
            }
        }
        SshCommands::Exec {
            handle,
            stdin,
            command,
        } => {
            // Like `ssh`: the words are joined and the remote shell splits them again.
            let code = servers::exec(vault, &handle, &command.join(" "), stdin).await?;
            return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
        }
        SshCommands::Put {
            handle,
            local,
            remote,
        } => {
            let bytes = servers::put(vault, &handle, &local, &remote).await?;
            if json_mode {
                println!("{}", json!({ "bytes": bytes }));
            } else {
                println!("Copied {bytes} bytes to {remote} on '{handle}'.");
            }
        }
        SshCommands::Get {
            handle,
            remote,
            local,
            force,
        } => {
            let bytes = servers::get(vault, &handle, &remote, &local, force).await?;
            if json_mode {
                println!("{}", json!({ "bytes": bytes }));
            } else {
                println!("Copied {bytes} bytes to {}.", local.display());
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn format_friendly_error(err: &anyhow::Error) -> String {
    let msg = format!("{err:#}");
    let entry = classify_error_message(&msg);
    let loc = Localizer::load(None);
    format!(
        "error: {msg}\n  {}: {}\n  {}: {} (run `sealmux explain {}`) [{}]",
        loc.t("error.why_label"),
        entry.explanation,
        loc.t("error.fix_label"),
        entry.fix_command,
        entry.code,
        entry.code
    )
}

async fn cmd_default_overview(vault_dir: &Path, json_mode: bool) -> Result<ExitCode> {
    let loc = Localizer::load(Some(vault_dir));
    let vault_exists = vault_dir.join("vault.db").exists();

    if !vault_exists {
        let next_step = loc.t("status.next_init");
        if json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "schema_version": "1",
                    "lang": loc.lang(),
                    "vault_initialized": false,
                    "credential_count": 0,
                    "daemon_reachable": false,
                    "next_step": next_step,
                    "next_command": "sealmux init",
                }))?
            );
        } else {
            println!("{} ({})", loc.t("status.title"), vault_dir.display());
            println!("  {}", loc.t("status.vault_missing"));
            println!("  {next_step}");
        }
        return Ok(ExitCode::SUCCESS);
    }

    let (vault, _, _) = open_vault(vault_dir, false, false)?;
    let creds = vault.list_credentials()?;
    let kill_switch_active = vault.get_kill_switch()?;
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let daemon_reachable = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(350))
        .build()
    {
        Ok(client) => client
            .get(format!(
                "http://127.0.0.1:{DEFAULT_DAEMON_PORT}/api/v1/session"
            ))
            .send()
            .await
            .is_ok(),
        Err(_) => false,
    };

    let (next_step, next_command) = if creds.is_empty() {
        (loc.t("status.next_add"), "sealmux add")
    } else if !daemon_reachable {
        (loc.t("status.next_daemon"), "sealmux doctor --fix")
    } else {
        (loc.t("status.next_ready"), "sealmux status")
    };

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": "1",
                "lang": loc.lang(),
                "vault_initialized": true,
                "vault_dir": vault_dir.display().to_string(),
                "credential_count": creds.len(),
                "kill_switch_active": kill_switch_active,
                "daemon_reachable": daemon_reachable,
                "next_step": next_step,
                "next_command": next_command,
            }))?
        );
    } else {
        println!("{} ({})", loc.t("status.title"), vault_dir.display());
        println!(
            "  Daemon: {} | Vault: {} key(s) | Kill-Switch: {}",
            if daemon_reachable {
                "RUNNING"
            } else {
                "STOPPED"
            },
            creds.len(),
            if kill_switch_active { "ACTIVE" } else { "OFF" }
        );
        println!("  {next_step}");
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_rotate(
    vault_dir: &Path,
    handle: &str,
    from_stdin: bool,
    from_clipboard: bool,
    verify: bool,
    yes: bool,
    allow_loopback_for_tests: bool,
    json_mode: bool,
) -> Result<ExitCode> {
    let (vault, _, _) = open_vault(vault_dir, false, false)?;
    let existing = match vault.get_credential_by_handle(handle)? {
        Some(cred) => cred,
        None => {
            return Err(handle_not_found(
                vault.as_ref(),
                vault_dir,
                handle,
                "sealmux rotate ",
            ));
        }
    };

    let new_secret = if from_stdin {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        Zeroizing::new(buf.trim().to_string())
    } else if from_clipboard {
        let clip = read_clipboard()?;
        let v = Zeroizing::new(clip.expose_secret().trim().to_string());
        let _ = clear_clipboard();
        v
    } else {
        Zeroizing::new(read_secret_line(&format!(
            "Paste new secret for '{handle}' (hidden): "
        ))?)
    };

    if new_secret.is_empty() {
        bail!("Replacement secret cannot be empty. [SMX-E0022]");
    }

    let updated_payload = match existing.payload.expose_secret() {
        CredentialPayload::ApiKey {
            header_template, ..
        } => CredentialPayload::ApiKey {
            value: new_secret.as_str().to_string(),
            header_template: header_template.clone(),
        },
        CredentialPayload::LoginPassword {
            username,
            totp,
            login_url,
            ..
        } => CredentialPayload::LoginPassword {
            username: username.clone(),
            password: new_secret.as_str().to_string(),
            totp: totp.clone(),
            login_url: login_url.clone(),
        },
        CredentialPayload::TotpSecret { .. } => CredentialPayload::TotpSecret {
            totp: new_secret.as_str().to_string(),
        },
        _ => CredentialPayload::ApiKey {
            value: new_secret.as_str().to_string(),
            header_template: None,
        },
    };

    let meta = vault.upsert_credential(NewCredential {
        handle: existing.meta.handle.clone(),
        allowed_domains: existing.meta.allowed_domains.clone(),
        injection_policy: existing.meta.injection_policy.clone(),
        tags: existing.meta.tags.clone(),
        provider_id: existing.meta.provider_id.clone(),
        account_label: existing.meta.account_label.clone(),
        payload: updated_payload,
    })?;

    let _ = vault.append_audit(NewAuditEvent {
        agent_name: "cli".to_string(),
        action: "credential_rotate".to_string(),
        handle: Some(meta.handle.clone()),
        target_host: meta.allowed_domains.first().cloned(),
        decision: AuditDecision::Allow,
        reason: format!("rotated secret to v{}", meta.version),
    });

    let mut verify_outcome = None;
    if verify || (!yes && !from_stdin && !from_clipboard && io::stdin().is_terminal()) {
        let registry = load_provider_registry(vault_dir);
        let dlp = DlpEngine::new();
        dlp.rebuild_from_vault(vault.as_ref())?;
        let policy = DomainPolicy::with_loopback_for_tests(allow_loopback_for_tests);
        let outcome = verify_saved_handle(
            vault.as_ref(),
            &registry,
            &dlp,
            &meta.handle,
            meta.provider_id.as_deref(),
            &policy,
            "cli",
        )
        .await?;
        verify_outcome = Some(outcome);
    }

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": "1",
                "rotated": true,
                "handle": meta.handle,
                "version": meta.version,
                "provider_id": meta.provider_id,
                "allowed_domains": meta.allowed_domains,
                "verification": verify_outcome,
            }))?
        );
    } else {
        let loc = Localizer::load(Some(vault_dir));
        println!(
            "{} (handle='{}', v{}, domains={})",
            loc.t("rotate.success"),
            meta.handle,
            meta.version,
            meta.allowed_domains.join(", ")
        );
        if let Some(v) = &verify_outcome {
            println!("  Verify: {}", v.message);
        }
        println!("  Test  : sealmux test {}", meta.handle);
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_completions(action: CompletionsCommands, json_mode: bool) -> Result<ExitCode> {
    let cmd = Cli::command();
    match action {
        CompletionsCommands::Powershell => {
            print!("{}", render_completion_script(&cmd, ShellKind::PowerShell));
        }
        CompletionsCommands::Bash => {
            print!("{}", render_completion_script(&cmd, ShellKind::Bash));
        }
        CompletionsCommands::Zsh => {
            print!("{}", render_completion_script(&cmd, ShellKind::Zsh));
        }
        CompletionsCommands::Fish => {
            print!("{}", render_completion_script(&cmd, ShellKind::Fish));
        }
        CompletionsCommands::Install { shell, dry_run } => {
            let target_shell = match shell.as_deref() {
                Some(raw) => ShellKind::parse(raw).map_err(|e| anyhow::anyhow!("{e}"))?,
                None => ShellKind::detect_default(),
            };
            let report = install_completions(&cmd, &resolve_home_dir(), target_shell, dry_run)?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let loc = Localizer::load(None);
                println!(
                    "{} ({} -> {})",
                    loc.t("completions.installed"),
                    report.shell,
                    report.target_path
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_complete_dynamic(vault_dir: &Path, kind: &str) -> Result<ExitCode> {
    match kind {
        "handles" => {
            if let Ok((vault, _, _)) = open_vault(vault_dir, false, false)
                && let Ok(creds) = vault.list_credentials()
            {
                for c in creds {
                    println!("{}", c.handle);
                }
            }
        }
        "providers" => {
            let reg = load_provider_registry(vault_dir);
            for p in reg.list() {
                println!("{}", p.id);
            }
        }
        _ => {}
    }
    Ok(ExitCode::SUCCESS)
}

/// Recovery material unlocks every stored secret, so it is only ever shown on a human's
/// interactive terminal, never in captured output (AI agent shells, CI logs, pipes).
fn require_human_terminal(action: &str) -> Result<()> {
    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        return Ok(());
    }
    anyhow::bail!(
        "`{action}` reveals vault recovery material and only runs in an interactive terminal. \
         Run it yourself in a terminal window; AI agent shells, pipes and CI are refused by design. [SMX-E0023]"
    )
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
        // Not `cmd /C start`: cmd cuts an unquoted URL at the first `&` and runs the rest.
        StdCommand::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_sidecar_contains_every_source_file() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar-browser/src");
        for entry in fs::read_dir(src).unwrap() {
            let name = format!("src/{}", entry.unwrap().file_name().to_string_lossy());
            assert!(
                SIDECAR_SOURCES.iter().any(|(path, _)| *path == name),
                "{name} is missing from SIDECAR_SOURCES"
            );
        }
    }
}
