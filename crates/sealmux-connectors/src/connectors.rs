use std::fs;
use std::path::{Path, PathBuf};

use sealmux_core::crypto::sha256_hex;
use sealmux_core::{AuditDecision, NewAuditEvent, VaultRepository};
use sealmux_policy::issue_and_store_agent_token;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use toml_edit::{Array, Item, Table};

use crate::error::{ConnectorError, Result};
use crate::patcher::{
    ConfigFormat, atomic_write_verified, backup_path_for, forget_rollback_state, patch_json_text,
    patch_jsonc_text, patch_toml_mcp_server, read_json_or_jsonc_entry, read_toml_entry,
    restore_from_backup, unpatch_json_text, unpatch_jsonc_text, unpatch_toml_mcp_server,
};
use crate::skills::{install_skill_for_agent, remove_skill_for_agent};
use crate::wsl::windows_path_to_wsl;

/// Supported AI agent / runtime targets in the SealMux Multiplexer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentKind {
    ClaudeCode,
    OpenCode,
    Codex,
    Cursor,
    Windsurf,
    ClaudeDesktop,
    VsCode,
    Generic,
}

impl AgentKind {
    /// All 8 targets in canonical display order.
    pub const fn all() -> [AgentKind; 8] {
        [
            AgentKind::ClaudeCode,
            AgentKind::OpenCode,
            AgentKind::Codex,
            AgentKind::Cursor,
            AgentKind::Windsurf,
            AgentKind::ClaudeDesktop,
            AgentKind::VsCode,
            AgentKind::Generic,
        ]
    }

    /// Machine identifier matching CLI `--agent` and `/api/v1/agents/{name}`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::OpenCode => "opencode",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Windsurf => "windsurf",
            Self::ClaudeDesktop => "claude-desktop",
            Self::VsCode => "vscode",
            Self::Generic => "generic",
        }
    }

    /// Human-readable agent name.
    pub const fn display_name(&self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::OpenCode => "OpenCode",
            Self::Codex => "OpenAI Codex CLI",
            Self::Cursor => "Cursor",
            Self::Windsurf => "Windsurf",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::VsCode => "VS Code",
            Self::Generic => "Generic / n8n / Docker",
        }
    }

    /// Native config file format.
    pub const fn format(&self) -> ConfigFormat {
        match self {
            Self::OpenCode => ConfigFormat::Jsonc,
            Self::Codex => ConfigFormat::Toml,
            Self::Generic => ConfigFormat::Env,
            _ => ConfigFormat::Json,
        }
    }

    /// Whether the target defaults to stdio transport when not explicitly forced.
    pub const fn default_stdio(&self) -> bool {
        matches!(self, Self::ClaudeDesktop)
    }

    /// Parse agent identifier string (accepting aliases like `claude`, `codex-cli`, `vs-code`).
    pub fn parse(raw: &str) -> Result<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace('_', "-");
        match norm.as_str() {
            "claude-code" | "claudecode" | "claude" => Ok(Self::ClaudeCode),
            "opencode" | "open-code" => Ok(Self::OpenCode),
            "codex" | "openai-codex" | "codex-cli" => Ok(Self::Codex),
            "cursor" => Ok(Self::Cursor),
            "windsurf" | "codeium" => Ok(Self::Windsurf),
            "claude-desktop" | "claudedesktop" => Ok(Self::ClaudeDesktop),
            "vscode" | "vs-code" => Ok(Self::VsCode),
            "generic" | "n8n" | "docker" | "openclaw" => Ok(Self::Generic),
            _ => Err(ConnectorError::UnknownAgent(raw.to_string())),
        }
    }
}

/// Environment/paths context used by connectors so tests and WSL bridging stay pure and isolated.
#[derive(Debug, Clone)]
pub struct DiscoveryContext {
    /// User home directory (`~`).
    pub home_dir: PathBuf,
    /// Optional OS user application config/roaming directory (`%APPDATA%` on Windows, `~/.config` on Linux).
    pub app_data_dir: Option<PathBuf>,
    /// Optional project root directory for `.mcp.json` / `.vscode/mcp.json`.
    pub project_dir: Option<PathBuf>,
    /// Streamable HTTP MCP URL (typically `http://127.0.0.1:47821/mcp`).
    pub mcp_url: String,
    /// Local MITM egress proxy URL (typically `http://127.0.0.1:47822`).
    pub proxy_url: String,
    /// Path to SealMux Local Root CA PEM.
    pub ca_path: PathBuf,
    /// Absolute path to the `sealmux` executable (used in stdio connectors).
    pub binary_path: PathBuf,
}

impl DiscoveryContext {
    /// Build a [`DiscoveryContext`] using the live OS home/app-data directories and current executable.
    pub fn from_os(
        project_dir: Option<PathBuf>,
        mcp_url: impl Into<String>,
        proxy_url: impl Into<String>,
        ca_path: PathBuf,
    ) -> Self {
        let home_dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let app_data_dir = dirs::config_dir();
        let binary_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("sealmux"));
        Self {
            home_dir,
            app_data_dir,
            project_dir,
            mcp_url: mcp_url.into(),
            proxy_url: proxy_url.into(),
            ca_path,
            binary_path,
        }
    }

    pub(crate) fn roaming_or_config_dir(&self) -> PathBuf {
        if let Some(dir) = &self.app_data_dir {
            return dir.clone();
        }
        #[cfg(target_os = "windows")]
        {
            self.home_dir.join("AppData").join("Roaming")
        }
        #[cfg(target_os = "macos")]
        {
            self.home_dir.join("Library").join("Application Support")
        }
        #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
        {
            self.home_dir.join(".config")
        }
    }

    fn clean_binary_str(&self) -> String {
        let s = self.binary_path.to_string_lossy();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    }

    fn effective_ca_string(&self, wsl_bridge: bool) -> String {
        let raw = self.ca_path.to_string_lossy().to_string();
        if wsl_bridge && let Some(wsl) = windows_path_to_wsl(&raw) {
            return wsl;
        }
        raw
    }
}

/// Options controlling `connect` and `rotate` operations.
#[derive(Debug, Clone, Default)]
pub struct ConnectOptions {
    /// Prefer local stdio (`sealmux mcp stdio --token ...`) rather than Streamable HTTP.
    pub stdio: bool,
    /// Preview changes without writing files or minting tokens in the vault.
    pub dry_run: bool,
    /// Force minting a fresh token and revoking previous tokens for this agent.
    pub rotate: bool,
    /// Translate CA / host paths for WSL2 compatibility.
    pub wsl_bridge: bool,
    /// Install Agent Skill / assistant rule files alongside MCP configuration.
    pub with_skill: bool,
}

/// Status record returned by `GET /api/v1/agents` and discovery scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentStatus {
    pub name: String,
    pub display_name: String,
    pub detected: bool,
    pub connected: bool,
    pub config_path: String,
    pub format: String,
    pub transport: String,
    pub token_prefix: Option<String>,
}

/// Outcome returned by `POST /api/v1/agents/{name}/connect` and `rotate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectOutcome {
    pub agent: String,
    pub config_path: String,
    pub backup_path: Option<String>,
    pub token_prefix: String,
    pub changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skill_paths: Vec<String>,
}

/// Outcome returned by `POST /api/v1/agents/{name}/disconnect`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisconnectOutcome {
    pub agent: String,
    pub config_path: String,
    pub restored_from: Option<String>,
    pub changed: bool,
}

/// Copy-pasteable configuration snippet returned by `POST /api/v1/agents/{name}/snippet`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSnippet {
    pub agent: String,
    pub format: String,
    pub snippet: String,
    pub token_prefix: String,
}

/// Abstraction implemented by every supported AI tool connector.
pub trait AgentConnector: Send + Sync {
    /// Canonical agent target enum.
    fn kind(&self) -> AgentKind;

    /// Canonical config file path under `ctx`.
    fn config_path(&self, ctx: &DiscoveryContext) -> PathBuf;

    /// Detect installation and existing SealMux linkage.
    fn status(&self, ctx: &DiscoveryContext, vault: Option<&dyn VaultRepository>) -> AgentStatus;

    /// Connect or update (or dry-run) SealMux configuration in the agent's native config file.
    fn connect(
        &self,
        ctx: &DiscoveryContext,
        vault: &dyn VaultRepository,
        opts: &ConnectOptions,
    ) -> Result<ConnectOutcome>;

    /// Remove the SealMux entry and revoke tokens. With `restore`, a config that nothing else has
    /// edited since `connect` goes back to `.sealmux.bak` byte for byte; later edits are kept.
    fn disconnect(
        &self,
        ctx: &DiscoveryContext,
        vault: &dyn VaultRepository,
        restore: bool,
    ) -> Result<DisconnectOutcome>;

    /// Mint a scoped token and render a copy-pasteable configuration snippet.
    fn snippet(
        &self,
        ctx: &DiscoveryContext,
        vault: &dyn VaultRepository,
        opts: &ConnectOptions,
    ) -> Result<AgentSnippet>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExistingEntry {
    transport: String,
    endpoint_or_cmd: String,
    token: Option<String>,
}

/// Shared connector implementation parameterized by per-agent config specification.
pub struct BuiltinConnector {
    kind: AgentKind,
}

impl BuiltinConnector {
    /// Construct a connector for `kind`.
    pub const fn new(kind: AgentKind) -> Self {
        Self { kind }
    }

    fn effective_stdio(&self, opts: &ConnectOptions) -> bool {
        opts.stdio || self.kind.default_stdio()
    }

    fn config_exists_or_parent_detected(&self, ctx: &DiscoveryContext) -> bool {
        let path = self.config_path(ctx);
        if path.exists() {
            return true;
        }
        match self.kind {
            AgentKind::ClaudeCode => ctx.home_dir.join(".claude").exists(),
            AgentKind::OpenCode => ctx.home_dir.join(".config").join("opencode").exists(),
            AgentKind::Codex => ctx.home_dir.join(".codex").exists(),
            AgentKind::Cursor => ctx.home_dir.join(".cursor").exists(),
            AgentKind::Windsurf => ctx.home_dir.join(".codeium").join("windsurf").exists(),
            AgentKind::ClaudeDesktop => path.parent().is_some_and(Path::exists),
            AgentKind::VsCode => path.parent().is_some_and(Path::exists),
            AgentKind::Generic => false,
        }
    }

    fn read_existing_entry(&self, path: &Path) -> Option<ExistingEntry> {
        let raw = fs::read_to_string(path).ok()?;
        match self.kind {
            AgentKind::Codex => {
                let snap = read_toml_entry(&raw, "mcp_servers", "sealmux").ok()??;
                if let Some(cmd) = snap.command {
                    let tok = extract_stdio_token_from_args(&snap.args);
                    Some(ExistingEntry {
                        transport: "stdio".to_string(),
                        endpoint_or_cmd: cmd,
                        token: tok,
                    })
                } else {
                    let url = snap.url?;
                    let tok = snap
                        .auth_header
                        .as_deref()
                        .and_then(|v| v.strip_prefix("Bearer "))
                        .map(str::to_string);
                    Some(ExistingEntry {
                        transport: "http".to_string(),
                        endpoint_or_cmd: url,
                        token: tok,
                    })
                }
            }
            AgentKind::Generic => {
                let parsed: Value = serde_json::from_str(&raw).ok()?;
                let mcp = parsed.get("mcp")?;
                let url = mcp.get("url")?.as_str()?.to_string();
                let tok = mcp
                    .get("headers")
                    .and_then(|h| h.get("Authorization"))
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .map(str::to_string);
                Some(ExistingEntry {
                    transport: "http".to_string(),
                    endpoint_or_cmd: url,
                    token: tok,
                })
            }
            _ => {
                let section = match self.kind {
                    AgentKind::OpenCode => "mcp",
                    AgentKind::VsCode => "servers",
                    _ => "mcpServers",
                };
                let val = read_json_or_jsonc_entry(&raw, section, "sealmux").ok()??;
                parse_json_mcp_entry(self.kind, &val)
            }
        }
    }

    fn entry_matches_desired(
        &self,
        existing: &ExistingEntry,
        ctx: &DiscoveryContext,
        use_stdio: bool,
    ) -> bool {
        if use_stdio {
            existing.transport == "stdio" && existing.endpoint_or_cmd == ctx.clean_binary_str()
        } else {
            existing.transport == "http" && existing.endpoint_or_cmd == ctx.mcp_url
        }
    }

    fn find_active_token_prefix(
        &self,
        token: Option<&str>,
        vault: Option<&dyn VaultRepository>,
    ) -> Option<String> {
        let raw_tok = token?;
        if let Some(v) = vault {
            let hash = sha256_hex(raw_tok.as_bytes());
            if let Ok(Some(rec)) = v.find_agent_token_by_hash(&hash)
                && !rec.revoked
                && rec.agent_name == self.kind.as_str()
            {
                return Some(rec.token_prefix);
            }
            return None;
        }
        Some(raw_tok.chars().take(8).collect())
    }

    fn render_patched_content(
        &self,
        existing_raw: Option<&str>,
        ctx: &DiscoveryContext,
        token: &str,
        use_stdio: bool,
        wsl_bridge: bool,
    ) -> Result<String> {
        let binary = ctx.clean_binary_str();
        let mcp_url = &ctx.mcp_url;
        let bearer = format!("Bearer {token}");

        match self.kind {
            AgentKind::ClaudeCode => {
                let val = if use_stdio {
                    json!({
                        "type": "stdio",
                        "command": binary,
                        "args": ["mcp", "stdio", "--token", token]
                    })
                } else {
                    json!({
                        "type": "http",
                        "url": mcp_url,
                        "headers": { "Authorization": bearer }
                    })
                };
                patch_json_text(existing_raw, "mcpServers", "sealmux", &val)
            }
            AgentKind::OpenCode => {
                let val = if use_stdio {
                    json!({
                        "type": "local",
                        "command": [binary, "mcp", "stdio", "--token", token],
                        "enabled": true
                    })
                } else {
                    json!({
                        "type": "remote",
                        "url": mcp_url,
                        "headers": { "Authorization": bearer },
                        "enabled": true
                    })
                };
                patch_jsonc_text(existing_raw, "mcp", "sealmux", &val)
            }
            AgentKind::Codex => {
                let mut tbl = Table::new();
                if use_stdio {
                    tbl.insert("command", toml_edit::value(binary));
                    let mut arr = Array::new();
                    arr.push("mcp");
                    arr.push("stdio");
                    arr.push("--token");
                    arr.push(token);
                    tbl.insert("args", toml_edit::value(arr));
                } else {
                    tbl.insert("url", toml_edit::value(mcp_url.as_str()));
                    let mut headers = Table::new();
                    headers.insert("Authorization", toml_edit::value(bearer));
                    tbl.insert("http_headers", Item::Table(headers));
                }
                patch_toml_mcp_server(existing_raw, "mcp_servers", "sealmux", tbl)
            }
            AgentKind::Cursor => {
                let val = if use_stdio {
                    json!({
                        "command": binary,
                        "args": ["mcp", "stdio", "--token", token]
                    })
                } else {
                    json!({
                        "url": mcp_url,
                        "headers": { "Authorization": bearer }
                    })
                };
                patch_json_text(existing_raw, "mcpServers", "sealmux", &val)
            }
            AgentKind::Windsurf => {
                let val = if use_stdio {
                    json!({
                        "command": binary,
                        "args": ["mcp", "stdio", "--token", token]
                    })
                } else {
                    json!({
                        "serverUrl": mcp_url,
                        "headers": { "Authorization": bearer }
                    })
                };
                patch_json_text(existing_raw, "mcpServers", "sealmux", &val)
            }
            AgentKind::ClaudeDesktop => {
                // Claude Desktop uses local stdio process configs.
                let val = json!({
                    "command": binary,
                    "args": ["mcp", "stdio", "--token", token]
                });
                patch_json_text(existing_raw, "mcpServers", "sealmux", &val)
            }
            AgentKind::VsCode => {
                let val = if use_stdio {
                    json!({
                        "type": "stdio",
                        "command": binary,
                        "args": ["mcp", "stdio", "--token", token]
                    })
                } else {
                    json!({
                        "type": "http",
                        "url": mcp_url,
                        "headers": { "Authorization": bearer }
                    })
                };
                patch_json_text(existing_raw, "servers", "sealmux", &val)
            }
            AgentKind::Generic => {
                let ca = ctx.effective_ca_string(wsl_bridge);
                let val = json!({
                    "mcp": {
                        "type": "http",
                        "url": mcp_url,
                        "headers": { "Authorization": bearer }
                    },
                    "proxy": {
                        "HTTP_PROXY": format!("http://sealmux:{token}@{}", ctx.proxy_url.trim_start_matches("http://")),
                        "HTTPS_PROXY": format!("http://sealmux:{token}@{}", ctx.proxy_url.trim_start_matches("http://")),
                        "SSL_CERT_FILE": ca,
                        "NODE_EXTRA_CA_CERTS": ctx.effective_ca_string(wsl_bridge),
                        "REQUESTS_CA_BUNDLE": ctx.effective_ca_string(wsl_bridge),
                        "NODE_USE_ENV_PROXY": "1"
                    }
                });
                let mut out = serde_json::to_string_pretty(&val)?;
                out.push('\n');
                Ok(out)
            }
        }
    }

    /// Whether the config still equals its pre-SealMux state plus the SealMux entry. Assistants
    /// and users keep editing these files, so a full rollback is only safe when nothing else moved.
    fn only_sealmux_changed(&self, path: &Path, ctx: &DiscoveryContext) -> bool {
        if self.kind == AgentKind::Generic {
            return true;
        }
        let Ok(current) = fs::read_to_string(path) else {
            return true;
        };
        let before = fs::read_to_string(backup_path_for(path)).ok();
        let expected = self
            .render_patched_content(before.as_deref(), ctx, "token", false, false)
            .and_then(|patched| unpatch_text(self.kind, &patched));
        match (expected, unpatch_text(self.kind, &current)) {
            (Ok((expected, _)), Ok((current, _))) => expected == current,
            _ => false,
        }
    }

    fn format_str_for_snippet(&self) -> &'static str {
        match self.kind {
            AgentKind::Codex => "toml",
            AgentKind::Generic => "env",
            _ => "json",
        }
    }
}

impl AgentConnector for BuiltinConnector {
    fn kind(&self) -> AgentKind {
        self.kind
    }

    fn config_path(&self, ctx: &DiscoveryContext) -> PathBuf {
        match self.kind {
            AgentKind::ClaudeCode => {
                if let Some(proj) = &ctx.project_dir {
                    proj.join(".mcp.json")
                } else {
                    ctx.home_dir.join(".claude.json")
                }
            }
            AgentKind::OpenCode => {
                let dir = ctx.home_dir.join(".config").join("opencode");
                let jsonc = dir.join("opencode.jsonc");
                let json = dir.join("opencode.json");
                if jsonc.exists() || !json.exists() {
                    jsonc
                } else {
                    json
                }
            }
            AgentKind::Codex => ctx.home_dir.join(".codex").join("config.toml"),
            AgentKind::Cursor => ctx.home_dir.join(".cursor").join("mcp.json"),
            AgentKind::Windsurf => ctx
                .home_dir
                .join(".codeium")
                .join("windsurf")
                .join("mcp_config.json"),
            AgentKind::ClaudeDesktop => ctx
                .roaming_or_config_dir()
                .join("Claude")
                .join("claude_desktop_config.json"),
            AgentKind::VsCode => {
                if let Some(proj) = &ctx.project_dir {
                    proj.join(".vscode").join("mcp.json")
                } else {
                    ctx.roaming_or_config_dir()
                        .join("Code")
                        .join("User")
                        .join("mcp.json")
                }
            }
            AgentKind::Generic => ctx.home_dir.join(".sealmux").join("generic-mcp.json"),
        }
    }

    fn status(&self, ctx: &DiscoveryContext, vault: Option<&dyn VaultRepository>) -> AgentStatus {
        let path = self.config_path(ctx);
        let detected = self.config_exists_or_parent_detected(ctx);
        let existing = if path.exists() {
            self.read_existing_entry(&path)
        } else {
            None
        };

        let (connected, transport, token_prefix) = match existing {
            Some(entry) => {
                let active_prefix = self.find_active_token_prefix(entry.token.as_deref(), vault);
                let is_connected = if vault.is_some() {
                    active_prefix.is_some()
                } else {
                    true
                };
                (is_connected, entry.transport, active_prefix)
            }
            None => (
                false,
                if self.kind.default_stdio() {
                    "stdio".to_string()
                } else {
                    "http".to_string()
                },
                None,
            ),
        };

        AgentStatus {
            name: self.kind.as_str().to_string(),
            display_name: self.kind.display_name().to_string(),
            detected,
            connected,
            config_path: path.to_string_lossy().to_string(),
            format: self.kind.format().as_str().to_string(),
            transport,
            token_prefix,
        }
    }

    fn connect(
        &self,
        ctx: &DiscoveryContext,
        vault: &dyn VaultRepository,
        opts: &ConnectOptions,
    ) -> Result<ConnectOutcome> {
        let path = self.config_path(ctx);
        let use_stdio = self.effective_stdio(opts);
        let existing_raw = if path.exists() {
            Some(fs::read_to_string(&path)?)
        } else {
            None
        };

        if !opts.rotate
            && let Some(entry) = self.read_existing_entry(&path)
            && self.entry_matches_desired(&entry, ctx, use_stdio)
            && let Some(prefix) = self.find_active_token_prefix(entry.token.as_deref(), Some(vault))
        {
            let skill_paths = if opts.with_skill {
                install_skill_for_agent(self.kind, ctx, opts.dry_run)?
                    .into_iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect()
            } else {
                Vec::new()
            };
            let bak = backup_path_for(&path);
            return Ok(ConnectOutcome {
                agent: self.kind.as_str().to_string(),
                config_path: path.to_string_lossy().to_string(),
                backup_path: bak.exists().then(|| bak.to_string_lossy().to_string()),
                token_prefix: prefix,
                changed: !skill_paths.is_empty(),
                diff_preview: None,
                skill_paths,
            });
        }

        if opts.dry_run {
            let preview_raw = self.render_patched_content(
                existing_raw.as_deref(),
                ctx,
                "<SEALMUX_NEW_AGENT_TOKEN>",
                use_stdio,
                opts.wsl_bridge,
            )?;
            let skill_paths = if opts.with_skill {
                install_skill_for_agent(self.kind, ctx, true)?
                    .into_iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect()
            } else {
                Vec::new()
            };
            let bak = backup_path_for(&path);
            return Ok(ConnectOutcome {
                agent: self.kind.as_str().to_string(),
                config_path: path.to_string_lossy().to_string(),
                backup_path: if path.exists() || bak.exists() {
                    Some(bak.to_string_lossy().to_string())
                } else {
                    None
                },
                token_prefix: "smx_dry".to_string(),
                changed: true,
                diff_preview: Some(preview_raw),
                skill_paths,
            });
        }

        if opts.rotate {
            let _ = vault.revoke_agent_tokens_for_agent(self.kind.as_str())?;
        }

        let minted = issue_and_store_agent_token(
            vault,
            self.kind.as_str(),
            vec!["*".to_string()],
            vec!["*".to_string()],
            120,
        )?;
        let content = self.render_patched_content(
            existing_raw.as_deref(),
            ctx,
            minted.token.expose_secret(),
            use_stdio,
            opts.wsl_bridge,
        )?;
        let write_fmt = if self.kind == AgentKind::Generic {
            ConfigFormat::Json
        } else {
            self.kind.format()
        };
        if existing_raw.is_some() && self.read_existing_entry(&path).is_none() {
            forget_rollback_state(&path)?;
        }
        let outcome = atomic_write_verified(&path, write_fmt, &content)?;
        let skill_paths = if opts.with_skill {
            install_skill_for_agent(self.kind, ctx, false)?
                .into_iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect()
        } else {
            Vec::new()
        };

        let _ = vault.append_audit(NewAuditEvent {
            agent_name: self.kind.as_str().to_string(),
            action: if opts.rotate {
                "agent_rotate".to_string()
            } else {
                "agent_connect".to_string()
            },
            handle: None,
            target_host: None,
            decision: AuditDecision::Allow,
            reason: format!(
                "configured {} ({}, prefix {}, skills={})",
                path.display(),
                if use_stdio { "stdio" } else { "http" },
                minted.record.token_prefix,
                skill_paths.len()
            ),
        });

        Ok(ConnectOutcome {
            agent: self.kind.as_str().to_string(),
            config_path: path.to_string_lossy().to_string(),
            backup_path: outcome.backup_path.map(|p| p.to_string_lossy().to_string()),
            token_prefix: minted.record.token_prefix,
            changed: true,
            diff_preview: None,
            skill_paths,
        })
    }

    fn disconnect(
        &self,
        ctx: &DiscoveryContext,
        vault: &dyn VaultRepository,
        restore: bool,
    ) -> Result<DisconnectOutcome> {
        let path = self.config_path(ctx);
        let revoked_count = vault.revoke_agent_tokens_for_agent(self.kind.as_str())?;
        let skill_changed = remove_skill_for_agent(self.kind, ctx)?;

        let (cfg_changed, restored_from) = if restore && self.only_sealmux_changed(&path, ctx) {
            let (restored, src) = restore_from_backup(&path)?;
            if !restored && path.exists() {
                unpatch_file_in_place(self.kind, &path)?
            } else {
                (
                    restored || revoked_count > 0,
                    src.map(|p| p.to_string_lossy().to_string()),
                )
            }
        } else if path.exists() {
            unpatch_file_in_place(self.kind, &path)?
        } else {
            (revoked_count > 0, None)
        };
        let changed = cfg_changed || skill_changed;

        let _ = vault.append_audit(NewAuditEvent {
            agent_name: self.kind.as_str().to_string(),
            action: "agent_disconnect".to_string(),
            handle: None,
            target_host: None,
            decision: AuditDecision::Allow,
            reason: format!(
                "disconnected (restore={restore}, revoked_tokens={revoked_count}, changed={changed})"
            ),
        });

        Ok(DisconnectOutcome {
            agent: self.kind.as_str().to_string(),
            config_path: path.to_string_lossy().to_string(),
            restored_from,
            changed,
        })
    }

    fn snippet(
        &self,
        ctx: &DiscoveryContext,
        vault: &dyn VaultRepository,
        opts: &ConnectOptions,
    ) -> Result<AgentSnippet> {
        let minted = issue_and_store_agent_token(
            vault,
            self.kind.as_str(),
            vec!["*".to_string()],
            vec!["*".to_string()],
            120,
        )?;
        let tok = minted.token.expose_secret();
        let use_stdio = self.effective_stdio(opts);

        let snippet = if self.kind == AgentKind::Generic {
            let proxy_addr = ctx
                .proxy_url
                .trim_start_matches("http://")
                .trim_start_matches("https://");
            let ca = ctx.effective_ca_string(opts.wsl_bridge);
            format!(
                "# SealMux Streamable HTTP MCP + Egress Proxy Environment ({prefix})\n\
export SEALMUX_MCP_URL=\"{mcp_url}\"\n\
export SEALMUX_MCP_TOKEN=\"{tok}\"\n\
export HTTP_PROXY=\"http://sealmux:{tok}@{proxy_addr}\"\n\
export HTTPS_PROXY=\"http://sealmux:{tok}@{proxy_addr}\"\n\
export ALL_PROXY=\"http://sealmux:{tok}@{proxy_addr}\"\n\
export SSL_CERT_FILE=\"{ca}\"\n\
export NODE_EXTRA_CA_CERTS=\"{ca}\"\n\
export REQUESTS_CA_BUNDLE=\"{ca}\"\n\
export NODE_USE_ENV_PROXY=\"1\"\n\
# curl verification:\n\
# curl -sS -X POST \"{mcp_url}\" -H \"Authorization: Bearer $SEALMUX_MCP_TOKEN\" -H \"Content-Type: application/json\" -d '{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}}'\n",
                prefix = minted.record.token_prefix,
                mcp_url = ctx.mcp_url,
            )
        } else {
            self.render_patched_content(None, ctx, tok, use_stdio, opts.wsl_bridge)?
        };

        let _ = vault.append_audit(NewAuditEvent {
            agent_name: self.kind.as_str().to_string(),
            action: "agent_snippet".to_string(),
            handle: None,
            target_host: None,
            decision: AuditDecision::Allow,
            reason: format!("minted snippet token {}", minted.record.token_prefix),
        });

        Ok(AgentSnippet {
            agent: self.kind.as_str().to_string(),
            format: self.format_str_for_snippet().to_string(),
            snippet,
            token_prefix: minted.record.token_prefix,
        })
    }
}

fn unpatch_file_in_place(kind: AgentKind, path: &Path) -> Result<(bool, Option<String>)> {
    if kind == AgentKind::Generic {
        if path.exists() {
            fs::remove_file(path)?;
            return Ok((true, None));
        }
        return Ok((false, None));
    }

    let raw = fs::read_to_string(path)?;
    let (new_raw, changed) = unpatch_text(kind, &raw)?;
    if changed {
        atomic_write_verified(path, kind.format(), &new_raw)?;
    }
    Ok((changed, None))
}

fn unpatch_text(kind: AgentKind, raw: &str) -> Result<(String, bool)> {
    match kind {
        AgentKind::OpenCode => unpatch_jsonc_text(raw, "mcp", "sealmux"),
        AgentKind::Codex => unpatch_toml_mcp_server(raw, "mcp_servers", "sealmux"),
        AgentKind::VsCode => unpatch_json_text(raw, "servers", "sealmux"),
        _ => unpatch_json_text(raw, "mcpServers", "sealmux"),
    }
}

fn extract_stdio_token_from_args(args: &[String]) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == "--token")
        .map(|pair| pair[1].clone())
}

fn parse_json_mcp_entry(kind: AgentKind, val: &Value) -> Option<ExistingEntry> {
    let obj = val.as_object()?;
    if kind == AgentKind::OpenCode {
        let typ = obj.get("type").and_then(|v| v.as_str()).unwrap_or("remote");
        if typ == "local" {
            let arr = obj.get("command").and_then(|v| v.as_array())?;
            let strs: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            let cmd = strs.first()?.clone();
            let tok = extract_stdio_token_from_args(&strs[1..]);
            return Some(ExistingEntry {
                transport: "stdio".to_string(),
                endpoint_or_cmd: cmd,
                token: tok,
            });
        }
        let url = obj.get("url").and_then(|v| v.as_str())?.to_string();
        let tok = obj
            .get("headers")
            .and_then(|h| h.get("Authorization"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::to_string);
        return Some(ExistingEntry {
            transport: "http".to_string(),
            endpoint_or_cmd: url,
            token: tok,
        });
    }

    if let Some(cmd) = obj.get("command").and_then(|v| v.as_str()) {
        let args: Vec<String> = obj
            .get("args")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let tok = extract_stdio_token_from_args(&args);
        return Some(ExistingEntry {
            transport: "stdio".to_string(),
            endpoint_or_cmd: cmd.to_string(),
            token: tok,
        });
    }

    let url_key = if kind == AgentKind::Windsurf {
        "serverUrl"
    } else {
        "url"
    };
    let url = obj.get(url_key).and_then(|v| v.as_str())?.to_string();
    let tok = obj
        .get("headers")
        .and_then(|h| h.get("Authorization"))
        .and_then(|v| v.as_str())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::to_string);
    Some(ExistingEntry {
        transport: "http".to_string(),
        endpoint_or_cmd: url,
        token: tok,
    })
}

/// Registry managing all 8 built-in (and optional future plugin) [`AgentConnector`]s.
pub struct ConnectorRegistry {
    connectors: Vec<Box<dyn AgentConnector>>,
}

impl Default for ConnectorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectorRegistry {
    /// Construct the default registry containing all 8 AI agent connectors.
    pub fn new() -> Self {
        let connectors: Vec<Box<dyn AgentConnector>> = AgentKind::all()
            .into_iter()
            .map(|k| Box::new(BuiltinConnector::new(k)) as Box<dyn AgentConnector>)
            .collect();
        Self { connectors }
    }

    /// Look up a single connector by [`AgentKind`].
    pub fn get(&self, kind: AgentKind) -> &dyn AgentConnector {
        self.connectors
            .iter()
            .find(|c| c.kind() == kind)
            .map(|b| b.as_ref())
            .expect("all AgentKind variants registered")
    }

    /// Return discovery + connection statuses for all 8 registered targets.
    pub fn discover_all(
        &self,
        ctx: &DiscoveryContext,
        vault: Option<&dyn VaultRepository>,
    ) -> Vec<AgentStatus> {
        self.connectors
            .iter()
            .map(|c| c.status(ctx, vault))
            .collect()
    }

    /// Connect all detected file-based agents (or preview all in dry-run mode).
    pub fn connect_detected(
        &self,
        ctx: &DiscoveryContext,
        vault: &dyn VaultRepository,
        opts: &ConnectOptions,
    ) -> Result<Vec<ConnectOutcome>> {
        let mut out = Vec::new();
        for conn in &self.connectors {
            if conn.kind() == AgentKind::Generic {
                continue;
            }
            let st = conn.status(ctx, Some(vault));
            if st.detected || st.connected {
                out.push(conn.connect(ctx, vault, opts)?);
            }
        }
        Ok(out)
    }

    /// Disconnect all currently connected agents.
    pub fn disconnect_all(
        &self,
        ctx: &DiscoveryContext,
        vault: &dyn VaultRepository,
        restore: bool,
    ) -> Result<Vec<DisconnectOutcome>> {
        let mut out = Vec::new();
        for conn in &self.connectors {
            let st = conn.status(ctx, Some(vault));
            let bak = backup_path_for(&conn.config_path(ctx));
            if st.connected || bak.exists() {
                out.push(conn.disconnect(ctx, vault, restore)?);
            }
        }
        Ok(out)
    }
}
