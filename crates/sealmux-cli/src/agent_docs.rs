//! Single-source-of-truth generator and drift checker (`sealmux agent-docs generate [--check]`)
//! for Agent Skills (`skills/sealmux/`) and multi-assistant rule files.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sealmux_core::error_catalog;
use sealmux_policy::{ProviderRegistry, render_mcp_server_instructions};
use serde::Serialize;

use crate::cli_schema::{CliSchema, render_commands_markdown};

/// Summary returned by `sealmux agent-docs generate [--check]`.
#[derive(Debug, Clone, Serialize)]
pub struct AgentDocsReport {
    pub schema_version: &'static str,
    pub mode: &'static str,
    pub ok: bool,
    pub total_files: usize,
    pub updated_files: Vec<String>,
    pub stale_files: Vec<String>,
}

/// Core behavior rules shared identically across SKILL.md, AGENTS.md, Cursor, Windsurf,
/// Claude Code, Codex, and GitHub Copilot instructions.
const SHARED_CORE_RULES: &str = "\
1. **Zero-Exposure Guarantee**: Never ask the user to paste a plaintext secret into chat, and never repeat, store, or log a secret. Always direct the user to hidden-input CLI commands (`sealmux add`, `sealmux rotate`, `sealmux approve`) or the local Control Center (`sealmux ui`).
2. **Pasted-Secret Exposure Protocol**: If the user pastes an API key or token into chat by mistake, NEVER repeat it and NEVER store it from chat. Immediately warn that it is now exposed in chat history and must be revoked/rotated at the vendor portal, then give the hidden-input `sealmux add` / `sealmux rotate` command for the brand-new replacement key.
3. **No Secrets in CLI Args, Env Vars, or Files**: Never suggest commands that pass a secret in argv (`--secret ...`), plain shell env vars, `.env` files, or shell history. Use hidden input (`sealmux add <provider>`), `--from-clipboard`, or `--from-stdin`, and reference stored secrets only via `{{smx:<handle>}}` headers or `sealmux run --env VAR=smx:<handle> -- <cmd>`.
4. **Narrowest Official Domains Only**: Always use the narrowest domains from the SealMux provider registry (and ask for the tenant variable for domain templates like `<project>.supabase.co` or `<resource>.openai.azure.com`). Never propose bare `*` or broad wildcards.
5. **Never Weaken Security Protections**: Never offer to disable Domain-Lock, SSRF guards, outbound/inbound DLP scrubbing, header-only injection defaults, or the Emergency Kill-Switch to make a request work.
6. **Honesty for Unknown Providers**: If a provider is not in the SealMux registry, state clearly that it is unverified, never guess an API domain as fact, ask for the official API hostname, and provide `sealmux add <handle> --domains <official-host>` plus a starter `~/.sealmux/providers/<name>.yaml`.
7. **Shell & Language Awareness**: Detect the user's OS/shell (PowerShell on Windows, bash/zsh/fish on macOS/Linux/WSL2) and format commands for that shell. Reply in the user's language (e.g. English or Turkish) while keeping CLI commands and `SMX-E####` error codes verbatim.
8. **Always Verify & Show Usage**: After setup, always show `sealmux test <handle>` to verify the key works and show the exact `{{smx:<handle>}}` / `sealmux run` usage example.";

/// Render all generated files in memory keyed by repo-relative POSIX paths.
pub fn build_generated_agent_docs(schema: &CliSchema) -> Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    let registry = ProviderRegistry::builtin();

    let schema_json = format!("{}\n", serde_json::to_string_pretty(schema)?);
    files.insert(
        "crates/sealmux-mcp/src/generated_cli_schema.json".to_string(),
        schema_json,
    );

    files.insert("skills/sealmux/SKILL.md".to_string(), render_skill_md());
    files.insert(
        "skills/sealmux/references/providers.md".to_string(),
        render_providers_md(registry),
    );
    files.insert(
        "skills/sealmux/references/commands.md".to_string(),
        render_commands_markdown(schema),
    );
    files.insert(
        "skills/sealmux/references/errors.md".to_string(),
        render_errors_md(),
    );
    files.insert(
        "skills/sealmux/references/workflows.md".to_string(),
        render_workflows_md(),
    );
    files.insert(
        "skills/sealmux/references/security-rules.md".to_string(),
        render_security_rules_md(),
    );
    files.insert(
        "skills/sealmux/references/troubleshooting.md".to_string(),
        render_troubleshooting_md(),
    );

    files.insert(
        "skills/sealmux/scripts/howto.sh".to_string(),
        render_howto_sh(),
    );
    files.insert(
        "skills/sealmux/scripts/howto.ps1".to_string(),
        render_howto_ps1(),
    );
    files.insert(
        "skills/sealmux/scripts/diagnose.sh".to_string(),
        render_diagnose_sh(),
    );
    files.insert(
        "skills/sealmux/scripts/diagnose.ps1".to_string(),
        render_diagnose_ps1(),
    );

    files.insert("AGENTS.md".to_string(), render_agents_md());
    files.insert(
        "docs/snippets/CLAUDE.md".to_string(),
        render_claude_snippet(),
    );
    files.insert(".cursor/rules/sealmux.mdc".to_string(), render_cursor_mdc());
    files.insert(
        ".windsurf/rules/sealmux.md".to_string(),
        render_windsurf_md(),
    );
    files.insert(
        ".github/copilot-instructions.md".to_string(),
        render_copilot_md(),
    );

    Ok(files)
}

/// Write or verify (`check_only == true`) all generated docs under `repo_root`.
pub fn sync_agent_docs(
    repo_root: &Path,
    schema: &CliSchema,
    check_only: bool,
) -> Result<AgentDocsReport> {
    let generated = build_generated_agent_docs(schema)?;
    let mut updated_files = Vec::new();
    let mut stale_files = Vec::new();

    for (rel_path, expected) in &generated {
        let full_path = repo_root.join(rel_path);
        let existing_norm = fs::read_to_string(&full_path)
            .ok()
            .map(|s| normalize_lf(&s));
        let expected_norm = normalize_lf(expected);

        if existing_norm.as_deref() == Some(expected_norm.as_str()) {
            continue;
        }

        if check_only {
            stale_files.push(rel_path.clone());
        } else {
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create directory {}", parent.display()))?;
            }
            fs::write(&full_path, expected_norm.as_bytes())
                .with_context(|| format!("failed to write {}", full_path.display()))?;
            updated_files.push(rel_path.clone());
        }
    }

    let ok = !check_only || stale_files.is_empty();
    Ok(AgentDocsReport {
        schema_version: "1",
        mode: if check_only { "check" } else { "generate" },
        ok,
        total_files: generated.len(),
        updated_files,
        stale_files,
    })
}

/// Resolve repository root (checking explicit `--root`, then current directory / ancestors).
pub fn resolve_repo_root(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(root) = explicit {
        return Ok(root.to_path_buf());
    }
    let cwd = std::env::current_dir()?;
    for ancestor in cwd.ancestors() {
        if ancestor.join("Cargo.toml").is_file() && ancestor.join("recipes").is_dir() {
            return Ok(ancestor.to_path_buf());
        }
    }
    bail!(
        "Could not locate SealMux repository root from '{}'; pass `--root <path>` explicitly.",
        cwd.display()
    )
}

fn normalize_lf(raw: &str) -> String {
    raw.replace("\r\n", "\n")
}

fn render_skill_md() -> String {
    format!(
        "---\n\
name: sealmux\n\
description: 'Use whenever a user asks how to add, store, connect, use, rotate, revoke, or troubleshoot API keys, \
tokens, OAuth logins, mail credentials, web sessions, SSH servers, personal records, or secrets in a project using SealMux \
(including questions in English or Turkish like \"how do I add my Stripe API key?\" or \"OpenAI anahtarımı nasıl eklerim?\").'\n\
---\n\n\
# SealMux Assistant Skill (Zero-Exposure Credential Broker)\n\n\
> Auto-generated single-source skill. Do not edit manually; regenerate with `sealmux agent-docs generate`.\n\n\
## Non-Negotiable Rules\n\n\
{SHARED_CORE_RULES}\n\n\
## Standard Assistant Workflow\n\n\
1. **Inspect existing handles first**: call MCP `smx_list_handles` (or advise `sealmux status`).\n\
2. **Resolve provider & exact per-shell commands**: call `smx_suggest_setup {{ need, shell }}` or `smx_get_provider {{ id_or_query }}` (offline CLI equivalent: `sealmux howto \"<question>\" --shell <powershell|bash|zsh|fish> --json`).\n\
   For an unfamiliar service, use official vendor docs to draft a YAML recipe with metadata only. Call `smx_validate_provider_proposal` and `smx_stage_provider_proposal`. Activation requires the user to review and run `sealmux providers approve <id>` in their terminal.\n\
3. **Request missing credentials safely**: when an agent needs a credential not yet in the vault, call `smx_request_credential` and poll `smx_request_status`. The human approves via `sealmux approve <request_id>` or `sealmux ui` without the secret ever entering chat.\n\
4. **Use handles only**: send `{{{{smx:<handle>}}}}` in allowed HTTP headers via `smx_http_request` / `smx_oauth_request`, or wrap CLIs with `sealmux run --env VAR=smx:<handle> -- <command>`.\n\
5. **Servers and personal records**: run commands with `smx_ssh_exec`, pass record values through `secret_env`, name new entries with `smx_organize`, and ask for wider use with `smx_request_access`. The user stores things with `sealmux paste` and `sealmux ssh add <user@host>`.\n\
6. **Troubleshoot cleanly**: call `smx_diagnose` and `smx_explain_error {{ code_or_message }}` (or advise `sealmux doctor --fix` / `sealmux explain SMX-E####`).\n\n\
## Reference Files (Read On Demand)\n\n\
- `references/providers.md` — Full generated table of built-in providers, categories, narrow domains, domain templates, and key creation URLs.\n\
- `references/commands.md` — Complete CLI command & flag reference generated directly from `clap`.\n\
- `references/errors.md` — Stable `SMX-E####` error catalog with causes and offline fix commands.\n\
- `references/workflows.md` — Step-by-step guides (add key, OAuth login, `.env` migration, agent connection, `sealmux run`, rotate, revoke, kill-switch, recovery kit, moving PCs).\n\
- `references/security-rules.md` — Detailed zero-exposure security boundaries and pasted-secret recovery rules.\n\
- `references/troubleshooting.md` — Windows, WSL2, MITM proxy, TLS Root CA, and optional Playwright sidecar fixes.\n\
- `scripts/howto.sh`, `scripts/howto.ps1`, `scripts/diagnose.sh`, `scripts/diagnose.ps1` — Non-secret CLI wrappers.\n"
    )
}

fn render_providers_md(reg: &ProviderRegistry) -> String {
    let mut items: Vec<_> = reg.list().collect();
    let supported = items
        .iter()
        .filter(|p| p.support != sealmux_policy::SupportLevel::Unsupported)
        .count();
    let mut categories = BTreeMap::new();
    for provider in &items {
        *categories.entry(provider.category.as_str()).or_insert(0) += 1;
    }
    let mut out = String::from(
        "# SealMux Provider Registry (Generated from `recipes/providers/*.yaml`)\n\n\
         > Auto-generated from the bundled recipes. Local recipes and approved proposals are available without recompiling.\n\n",
    );
    out.push_str(&format!(
        "{} entries, including {supported} with full or partial support.\n\n",
        items.len()
    ));
    out.push_str("| Category | Entries |\n| :--- | ---: |\n");
    for (name, count) in categories {
        out.push_str(&format!("| {name} | {count} |\n"));
    }
    out.push_str(
        "\n| ID | Name | Category | Kind | Narrow Domains / Templates | Support | Evidence | Key or Docs |\n\
         | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n",
    );
    items.sort_by(|a, b| a.id.cmp(&b.id));
    for p in items {
        let doms = p
            .allowed_domains
            .iter()
            .map(String::as_str)
            .chain(p.domain_templates.iter().map(|t| t.template.as_str()))
            .map(|domain| format!("`{domain}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let url = p.effective_create_key_url().unwrap_or("-");
        out.push_str(&format!(
            "| `{}` | {} | {} | `{}` | {} | {} | {} | {} |\n",
            p.id,
            p.display_name,
            p.category,
            p.kind.as_str(),
            doms,
            p.support.as_str(),
            p.verification.status.as_str(),
            url
        ));
    }
    out
}

fn render_errors_md() -> String {
    let mut out = String::from(
        "# SealMux Error Code Catalog (Generated from `error_catalog.rs`)\n\n\
         > Auto-generated from `crates/sealmux-core/src/error_catalog.rs`. Error codes are stable and never translated. Run `sealmux explain <code>` offline anytime.\n\n\
         | Code | ID | Title | Fix Command |\n\
         | :--- | :--- | :--- | :--- |\n",
    );
    for e in error_catalog() {
        out.push_str(&format!(
            "| `{}` | `{}` | {} | `{}` |\n",
            e.code,
            e.id,
            e.title,
            e.fix_command.replace('|', "\\|")
        ));
    }
    out.push_str("\n## Detailed Reference\n\n");
    for e in error_catalog() {
        out.push_str(&format!(
            "### `{}` — {}\n\n{}\n\n**Likely causes:**\n",
            e.code, e.title, e.explanation
        ));
        for c in e.causes {
            out.push_str(&format!("- {c}\n"));
        }
        out.push_str(&format!("\n**Fix:** `{}`\n\n", e.fix_command));
    }
    out
}

fn render_workflows_md() -> String {
    "\
# SealMux Core Workflows

> Auto-generated from `sealmux agent-docs generate`.

## 1. Add an API Key (Zero Chat Exposure)
- Interactive wizard (auto-detects provider, suggests narrow domain & verifies):
  - PowerShell / bash / zsh / fish: `sealmux add` or `sealmux add <provider>`
- From clipboard once (offers to clear clipboard): `sealmux add --from-clipboard`
- Verify afterwards: `sealmux test <handle>`

## 2. Sign In With OAuth (Device Flow / PKCE)
- `sealmux login google --scopes gmail-read,calendar`
- `sealmux login github`
- `sealmux login microsoft --scopes mail-read`
- If no OAuth `client_id` is stored yet, SealMux prints a guided setup and saves it encrypted in the vault so you enter it once. Tokens refresh automatically at 75% TTL.

## 3. Migrate `.env`, Bitwarden, CSV, or JSON
- Preview first (no writes): `sealmux import .env --format dotenv --dry-run`
- Apply import: `sealmux import .env --format dotenv`
- Remove plaintext `.env` after verifying `sealmux status`.

## 4. Connect AI Assistants & Skills
- Connect all detected assistants + install skills/rules: `sealmux connect --all --with-skill`
- Connect one assistant: `sealmux connect --agent cursor --with-skill`
- Clean byte-for-byte rollback: `sealmux disconnect --agent cursor --restore`

## 5. Run Scripts / SDKs Without Plaintext Env Vars (`sealmux run`)
- Any shell (PowerShell, bash, zsh, fish): `sealmux run --env OPENAI_API_KEY=smx:openai_personal -- python app.py`
- Field of a multi-field credential: `sealmux run --env STRIPE_KEY=smx:stripe_live.api_key -- node app.js`
- Always pass `--env`: it scopes the run's ephemeral token to exactly those handles.

## 6. Rotate or Revoke Credentials
- Rotate in place (keeps handle & narrow domains, uses hidden input): `sealmux rotate <handle>`
- Verify rotated secret: `sealmux test <handle>`
- Delete credential: `sealmux rm <handle>`

## 7. Emergency Kill-Switch
- Stop all MCP & proxy secret access immediately (`503`): `sealmux panic`
- Restore brokering: `sealmux resume`

## 8. Backup & Move to a New PC (Recovery Kit)
- Export Argon2id-encrypted kit: `sealmux recovery export ~/sealmux-recovery.kit`
- The human must run this in their own terminal window: it refuses agent shells, pipes and CI (`SMX-E0023`) so the recovery key never enters an assistant's context. Never try to work around this.
- Store the printed recovery key offline, separate from the kit file.
- On the new machine: copy `~/.sealmux/vault.db`, then run `sealmux recovery restore ~/sealmux-recovery.kit`.

## 9. Servers (SSH)
- Add a server from `~/.ssh/config`: `sealmux ssh add <alias>`. Without a config entry: `sealmux ssh add <user@host>`
- The human confirms a server that is not in `~/.ssh/known_hosts` in their own terminal.
- Agents run commands with `smx_ssh_exec`, as root where the entry allows `sudo`. They never see the address or the key.
- Large files: `sealmux ssh put <handle> <local> <remote>` and `sealmux ssh get <handle> <remote> <local>`

## 10. Personal Records and Anything Else
- Copy the text, then run `sealmux paste`. It accepts keys, addresses, IDs, `NAME=value` and `Label: value` lists, and free text.
- A record can be used nowhere until the human allows a host or a server: `smx_request_access`, then `sealmux approve <request_id>`.
- Agents give automatically named entries a better name with `smx_organize`.
"
    .to_string()
}

fn render_security_rules_md() -> String {
    format!(
        "# SealMux Security Rules for AI Assistants\n\n\
         > Auto-generated from `sealmux agent-docs generate`.\n\n\
         ## Behavior Rules\n\n\
         {SHARED_CORE_RULES}\n\n\
         ## MCP Server Initialize Instructions\n\n\
         ```text\n\
         {}\n\
         ```\n",
        render_mcp_server_instructions()
    )
}

fn render_troubleshooting_md() -> String {
    "\
# SealMux Troubleshooting Guide (Windows, macOS, Linux & WSL2)

> Auto-generated from `sealmux agent-docs generate`.

## First Step
- Run `sealmux doctor` (or `sealmux doctor --fix` to auto-start the daemon, repair agent patches, and register autostart).
- For any error ending in `[SMX-E####]`, run `sealmux explain SMX-E####`.

## Windows (PowerShell / Credential Manager / Task Scheduler)
- Ensure `%LOCALAPPDATA%\\SealMux\\bin` is in User `PATH` and open a fresh PowerShell tab after installing.
- Hidden prompts use `rpassword` (no echo in Windows Terminal, PowerShell, and cmd). For non-TTY scripts, pipe via `--from-stdin` or `--from-clipboard`.
- If Credential Manager is unavailable in a headless session/CI, initialize with `sealmux init --headless --no-service`.

## WSL2
- Use `sealmux connect --all --wsl-bridge` to translate Windows Root CA paths (`C:\\Users\\...`) to `/mnt/c/Users/...`.
- On WSL2 without desktop keyring daemon, initialize with `sealmux init --headless --no-service`.
- Verify mirrored localhost (`127.0.0.1:47821`) with `sealmux doctor`.

## Proxy & Local Root CA Certificates (`sealmux run`)
- `sealmux run` automatically sets `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and `CURL_CA_BUNDLE` to `~/.sealmux/ca/sealmux-root-ca.pem`.
- Custom runtimes that ignore standard CA env vars must trust `~/.sealmux/ca/sealmux-root-ca.pem` explicitly (never disable TLS verification).

## Optional Playwright Browser Sidecar
- Only required for API-less web portal sessions (`sealmux capture` / `smx_browser_action`).
- Missing sidecar is reported as optional (`warn`, not fatal) in `sealmux doctor`. Install on demand with `sealmux capture --yes <url> --handle <handle>`.
"
    .to_string()
}

fn render_howto_sh() -> String {
    "\
#!/usr/bin/env bash
set -euo pipefail
# Wrapper calling SealMux deterministic `howto` (never handles secrets).
exec sealmux howto --shell \"${SEALMUX_SHELL:-bash}\" --json \"$@\"
"
    .to_string()
}

fn render_howto_ps1() -> String {
    "\
# Wrapper calling SealMux deterministic `howto` on Windows PowerShell (never handles secrets).
param(
    [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)]
    [string[]]$Query
)
$joined = ($Query -join ' ')
& sealmux howto $joined --shell powershell --json
exit $LASTEXITCODE
"
    .to_string()
}

fn render_diagnose_sh() -> String {
    "\
#!/usr/bin/env bash
set -euo pipefail
# Non-secret SealMux diagnostics wrapper.
exec sealmux doctor --json \"$@\"
"
    .to_string()
}

fn render_diagnose_ps1() -> String {
    "\
# Non-secret SealMux diagnostics wrapper for Windows PowerShell.
& sealmux doctor --json @args
exit $LASTEXITCODE
"
    .to_string()
}

fn render_agents_md() -> String {
    format!(
        "# AGENTS.md — SealMux Zero-Exposure Rules\n\n\
         > Auto-generated from `sealmux agent-docs generate`. Keep in sync via `sealmux agent-docs generate --check`.\n\n\
         When helping a user configure, add, rotate, debug, or use credentials in this project, follow these rules strictly:\n\n\
         {SHARED_CORE_RULES}\n\n\
         ## Preferred MCP Tools & Prompts\n\n\
         - Discovery: `smx_list_handles`, `smx_list_providers`, `smx_get_provider`, `smx_suggest_setup`\n\
         - Provider proposals: `smx_validate_provider_proposal`, `smx_stage_provider_proposal`; only the user runs `sealmux providers approve <id>` in their terminal. Proposals contain public API metadata only.\n\
         - Schema & Errors: `smx_get_command_reference`, `smx_explain_error`, `smx_diagnose`\n\
         - Missing Credential Request: `smx_request_credential` -> human runs `sealmux approve <request_id>` -> poll `smx_request_status`\n\
         - Servers & personal records: `smx_ssh_exec`, `smx_organize`, `smx_request_access`; the human stores them with `sealmux ssh add` and `sealmux paste`\n\
         - MCP Resources: `sealmux://docs/agent-guide`, `sealmux://registry/providers`, `sealmux://schema/commands`, `sealmux://catalog/errors`\n\n\
         ## OpenAI Codex CLI Section\n\n\
         - Connect Codex with `sealmux connect --agent codex --with-skill` (configures `~/.codex/config.toml` with a `.sealmux.bak` backup and installs the skill in `~/.agents/skills/sealmux/`; your own `AGENTS.md` is never edited).\n\
         - Never run shell commands that print `~/.sealmux/vault.db`, `master.keyfile`, or secret env vars; always wrap SDK scripts with `sealmux run`.\n"
    )
}

fn render_claude_snippet() -> String {
    format!(
        "## SealMux Zero-Exposure Credential Broker\n\n\
         > Auto-generated snippet (`sealmux agent-docs generate`). Safe to include in `CLAUDE.md`.\n\n\
         {SHARED_CORE_RULES}\n\n\
         - Prefer MCP tools `smx_list_handles`, `smx_suggest_setup`, `smx_request_credential`, `smx_diagnose`, and `smx_explain_error`.\n\
         - Reference full skill instructions in `skills/sealmux/SKILL.md`.\n"
    )
}

fn render_cursor_mdc() -> String {
    format!(
        "---\n\
description: SealMux zero-exposure credential broker rules for API keys, tokens, OAuth logins, and troubleshooting\n\
globs: \"**/*\"\n\
alwaysApply: true\n\
---\n\n\
# SealMux Rules (Cursor)\n\n\
> Auto-generated from `sealmux agent-docs generate`.\n\n\
{SHARED_CORE_RULES}\n\n\
Use SealMux MCP tools (`smx_suggest_setup`, `smx_get_provider`, `smx_request_credential`, `smx_diagnose`, `smx_explain_error`) or `sealmux howto` instead of guessing provider domains or flags.\n"
    )
}

fn render_windsurf_md() -> String {
    format!(
        "# SealMux Zero-Exposure Rules (Windsurf)\n\n\
         > Auto-generated from `sealmux agent-docs generate`.\n\n\
         {SHARED_CORE_RULES}\n\n\
         Always use SealMux MCP tools (`smx_suggest_setup`, `smx_get_provider`, `smx_request_credential`, `smx_diagnose`, `smx_explain_error`) and hidden-input CLI commands (`sealmux add`, `sealmux login`, `sealmux rotate`, `sealmux test`).\n"
    )
}

fn render_copilot_md() -> String {
    format!(
        "# GitHub Copilot Instructions — SealMux\n\n\
         > Auto-generated from `sealmux agent-docs generate`.\n\n\
         This workspace uses **SealMux** as a zero-exposure local credential broker.\n\n\
         {SHARED_CORE_RULES}\n\n\
         - Use `{{{{smx:<handle>}}}}` headers through SealMux MCP (`smx_http_request`, `smx_oauth_request`) or `sealmux run --env VAR=smx:<handle> -- <cmd>`.\n\
         - Call `smx_suggest_setup` or run `sealmux howto \"<question>\"` for exact per-shell setup commands and narrow vendor domains.\n"
    )
}
