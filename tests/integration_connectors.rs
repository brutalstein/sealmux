use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use sealmux_connectors::{
    AgentKind, ConnectOptions, ConnectorRegistry, DiscoveryContext, backup_path_for,
};
use sealmux_core::{MasterKey, SqliteVault, VaultRepository};
use tempfile::TempDir;

struct AgentFixtures {
    orig_bytes: HashMap<AgentKind, (PathBuf, Vec<u8>)>,
}

fn populate_mock_home(ctx: &DiscoveryContext) -> anyhow::Result<AgentFixtures> {
    let mut orig_bytes = HashMap::new();

    // 1. Claude Code (~/.claude.json)
    let claude_path = ctx.home_dir.join(".claude.json");
    let claude_raw = r#"{
  "numStartups": 12,
  "mcpServers": {
    "existing_mcp": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "example-mcp"]
    }
  }
}
"#;
    fs::write(&claude_path, claude_raw)?;
    orig_bytes.insert(
        AgentKind::ClaudeCode,
        (claude_path, claude_raw.as_bytes().to_vec()),
    );

    // 2. OpenCode (~/.config/opencode/opencode.jsonc with // and /* */ comments)
    let opencode_path = ctx
        .home_dir
        .join(".config")
        .join("opencode")
        .join("opencode.jsonc");
    fs::create_dir_all(opencode_path.parent().unwrap())?;
    let opencode_raw = r#"{
  // Top-level OpenCode user comment
  "theme": "tokyonight",
  /* Multi-line block comment
     describing MCP servers */
  "mcp": {
    // Existing MCP comment must survive
    "context7": {
      "type": "remote",
      "url": "https://mcp.context7.com/mcp",
      "enabled": true
    }
  }
}
"#;
    fs::write(&opencode_path, opencode_raw)?;
    orig_bytes.insert(
        AgentKind::OpenCode,
        (opencode_path, opencode_raw.as_bytes().to_vec()),
    );

    // 3. Codex CLI (~/.codex/config.toml with # comments)
    let codex_path = ctx.home_dir.join(".codex").join("config.toml");
    fs::create_dir_all(codex_path.parent().unwrap())?;
    let codex_raw = r#"# User's Codex CLI configuration
model = "gpt-5"

# Existing external MCP server
[mcp_servers.alpha]
url = "https://alpha.invalid/mcp"
"#;
    fs::write(&codex_path, codex_raw)?;
    orig_bytes.insert(
        AgentKind::Codex,
        (codex_path, codex_raw.as_bytes().to_vec()),
    );

    // 4. Cursor (~/.cursor/mcp.json)
    let cursor_path = ctx.home_dir.join(".cursor").join("mcp.json");
    fs::create_dir_all(cursor_path.parent().unwrap())?;
    let cursor_raw =
        "{\n  \"mcpServers\": {\n    \"cursor_helper\": { \"command\": \"echo\" }\n  }\n}\n";
    fs::write(&cursor_path, cursor_raw)?;
    orig_bytes.insert(
        AgentKind::Cursor,
        (cursor_path, cursor_raw.as_bytes().to_vec()),
    );

    // 5. Windsurf (~/.codeium/windsurf/mcp_config.json)
    let windsurf_path = ctx
        .home_dir
        .join(".codeium")
        .join("windsurf")
        .join("mcp_config.json");
    fs::create_dir_all(windsurf_path.parent().unwrap())?;
    let windsurf_raw = "{\n  \"mcpServers\": {\n    \"windsurf_tool\": { \"serverUrl\": \"http://localhost:9000\" }\n  }\n}\n";
    fs::write(&windsurf_path, windsurf_raw)?;
    orig_bytes.insert(
        AgentKind::Windsurf,
        (windsurf_path, windsurf_raw.as_bytes().to_vec()),
    );

    // 6. Claude Desktop (<app_data>/Claude/claude_desktop_config.json)
    let app_data = ctx.app_data_dir.as_ref().unwrap();
    let desktop_path = app_data.join("Claude").join("claude_desktop_config.json");
    fs::create_dir_all(desktop_path.parent().unwrap())?;
    let desktop_raw = "{\n  \"mcpServers\": {\n    \"sqlite\": { \"command\": \"uvx\", \"args\": [\"mcp-server-sqlite\"] }\n  }\n}\n";
    fs::write(&desktop_path, desktop_raw)?;
    orig_bytes.insert(
        AgentKind::ClaudeDesktop,
        (desktop_path, desktop_raw.as_bytes().to_vec()),
    );

    // 7. VS Code (<app_data>/Code/User/mcp.json)
    let vscode_path = app_data.join("Code").join("User").join("mcp.json");
    fs::create_dir_all(vscode_path.parent().unwrap())?;
    let vscode_raw = "{\n  \"servers\": {\n    \"github\": { \"type\": \"http\", \"url\": \"https://api.githubcopilot.com/mcp/\" }\n  }\n}\n";
    fs::write(&vscode_path, vscode_raw)?;
    orig_bytes.insert(
        AgentKind::VsCode,
        (vscode_path, vscode_raw.as_bytes().to_vec()),
    );

    Ok(AgentFixtures { orig_bytes })
}

#[test]
fn connectors_preserve_comments_are_idempotent_and_restore_byte_for_byte() -> anyhow::Result<()> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let app_data = tmp.path().join("appdata");
    let vault_dir = tmp.path().join("sealmux");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&app_data)?;
    fs::create_dir_all(&vault_dir)?;

    let ctx = DiscoveryContext {
        home_dir: home.clone(),
        app_data_dir: Some(app_data),
        project_dir: None,
        mcp_url: "http://127.0.0.1:47821/mcp".to_string(),
        proxy_url: "http://127.0.0.1:47822".to_string(),
        ca_path: vault_dir.join("ca").join("sealmux-root-ca.pem"),
        binary_path: PathBuf::from(if cfg!(windows) {
            r"C:\Program Files\SealMux\sealmux.exe"
        } else {
            "/usr/local/bin/sealmux"
        }),
    };

    let fixtures = populate_mock_home(&ctx)?;
    let vault = SqliteVault::open(vault_dir.join("vault.db"), MasterKey::generate()?)?;
    let registry = ConnectorRegistry::new();

    // Initial discovery: all 7 file-based agents detected, none connected yet.
    let initial = registry.discover_all(&ctx, Some(&vault));
    assert_eq!(initial.len(), 8);
    for st in &initial {
        if st.name == "generic" {
            assert!(!st.detected);
        } else {
            assert!(st.detected, "expected {} to be detected", st.name);
        }
        assert!(!st.connected, "expected {} not yet connected", st.name);
    }

    // Dry-run does not modify disk or mint tokens.
    let dry_res = registry.connect_detected(
        &ctx,
        &vault,
        &ConnectOptions {
            dry_run: true,
            ..Default::default()
        },
    )?;
    assert_eq!(dry_res.len(), 7);
    assert!(
        dry_res
            .iter()
            .all(|o| o.changed && o.diff_preview.is_some())
    );
    assert!(vault.list_agent_tokens()?.is_empty());
    for (path, orig) in fixtures.orig_bytes.values() {
        assert_eq!(
            fs::read(path)?,
            *orig,
            "dry_run modified {}",
            path.display()
        );
    }

    // Real connect patches all 7 files cleanly and creates backups.
    let first_connect = registry.connect_detected(&ctx, &vault, &ConnectOptions::default())?;
    assert_eq!(first_connect.len(), 7);
    assert!(
        first_connect
            .iter()
            .all(|o| o.changed && o.backup_path.is_some())
    );
    assert_eq!(vault.list_agent_tokens()?.len(), 7);

    // Assert comment and existing-key preservation.
    let opencode_patched = fs::read_to_string(&fixtures.orig_bytes[&AgentKind::OpenCode].0)?;
    assert!(opencode_patched.contains("// Top-level OpenCode user comment"));
    assert!(opencode_patched.contains("Multi-line block comment"));
    assert!(opencode_patched.contains("// Existing MCP comment must survive"));
    assert!(opencode_patched.contains("\"context7\""));
    assert!(opencode_patched.contains("\"sealmux\""));

    let codex_patched = fs::read_to_string(&fixtures.orig_bytes[&AgentKind::Codex].0)?;
    assert!(codex_patched.contains("# User's Codex CLI configuration"));
    assert!(codex_patched.contains("# Existing external MCP server"));
    assert!(codex_patched.contains("[mcp_servers.alpha]"));
    assert!(codex_patched.contains("[mcp_servers.sealmux]"));

    let windsurf_patched = fs::read_to_string(&fixtures.orig_bytes[&AgentKind::Windsurf].0)?;
    assert!(windsurf_patched.contains("\"serverUrl\""));
    assert!(windsurf_patched.contains("\"windsurf_tool\""));

    let vscode_patched = fs::read_to_string(&fixtures.orig_bytes[&AgentKind::VsCode].0)?;
    assert!(vscode_patched.contains("\"servers\""));
    assert!(vscode_patched.contains("\"github\""));

    let desktop_patched = fs::read_to_string(&fixtures.orig_bytes[&AgentKind::ClaudeDesktop].0)?;
    assert!(desktop_patched.contains("\"mcp\""));
    assert!(desktop_patched.contains("\"sqlite\""));

    // Idempotent second run: 0 changes and still exactly 7 active tokens.
    let second_connect = registry.connect_detected(&ctx, &vault, &ConnectOptions::default())?;
    assert_eq!(second_connect.len(), 7);
    assert!(
        second_connect.iter().all(|o| !o.changed),
        "second connect run was not idempotent: {second_connect:?}"
    );
    assert_eq!(vault.list_agent_tokens()?.len(), 7);

    // Rotate Claude Code token: revokes old token, writes new token, preserves original .bak.
    let rotated = registry.get(AgentKind::ClaudeCode).connect(
        &ctx,
        &vault,
        &ConnectOptions {
            rotate: true,
            ..Default::default()
        },
    )?;
    assert!(rotated.changed);
    let claude_tokens: Vec<_> = vault
        .list_agent_tokens()?
        .into_iter()
        .filter(|t| t.agent_name == "claude-code")
        .collect();
    assert_eq!(claude_tokens.len(), 2);
    assert_eq!(claude_tokens.iter().filter(|t| t.revoked).count(), 1);
    assert_eq!(claude_tokens.iter().filter(|t| !t.revoked).count(), 1);

    // Generic snippet mints valid token & renders export lines.
    let snippet =
        registry
            .get(AgentKind::Generic)
            .snippet(&ctx, &vault, &ConnectOptions::default())?;
    assert_eq!(snippet.format, "env");
    assert!(snippet.snippet.contains("SEALMUX_MCP_URL="));
    assert!(snippet.snippet.contains("HTTPS_PROXY="));
    assert!(snippet.snippet.contains("SSL_CERT_FILE="));

    // Disconnect with --restore reverts every patched file byte-for-byte!
    let disconnected = registry.disconnect_all(&ctx, &vault, true)?;
    assert_eq!(disconnected.len(), 7);
    for (kind, (path, orig)) in &fixtures.orig_bytes {
        assert_eq!(
            &fs::read(path)?,
            orig,
            "byte-for-byte restore failed for {kind:?}"
        );
        assert!(
            !backup_path_for(path).exists(),
            "backup file should be removed after restore for {kind:?}"
        );
    }

    // All connected agents' tokens (except un-connected generic snippet if unpatched) are revoked.
    let after_discover = registry.discover_all(&ctx, Some(&vault));
    assert!(after_discover.iter().all(|s| !s.connected));

    Ok(())
}
