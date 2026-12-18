//! Per-assistant Agent Skill and rule-file installation with `.sealmux.bak` / `.sealmux.created`
//! rollback support (`sealmux connect --with-skill` and `sealmux disconnect --restore`).

use std::fs;
use std::path::PathBuf;

use crate::connectors::{AgentKind, DiscoveryContext};
use crate::error::Result;
use crate::patcher::{ConfigFormat, atomic_write_verified, restore_from_backup};

const SKILL_MD: &str = include_str!("../../../skills/sealmux/SKILL.md");
const REF_PROVIDERS_MD: &str = include_str!("../../../skills/sealmux/references/providers.md");
const REF_COMMANDS_MD: &str = include_str!("../../../skills/sealmux/references/commands.md");
const REF_ERRORS_MD: &str = include_str!("../../../skills/sealmux/references/errors.md");
const REF_WORKFLOWS_MD: &str = include_str!("../../../skills/sealmux/references/workflows.md");
const REF_SECURITY_MD: &str = include_str!("../../../skills/sealmux/references/security-rules.md");
const REF_TROUBLESHOOT_MD: &str =
    include_str!("../../../skills/sealmux/references/troubleshooting.md");
const AGENTS_MD: &str = include_str!("../../../AGENTS.md");
const CURSOR_MDC: &str = include_str!("../../../.cursor/rules/sealmux.mdc");
const WINDSURF_MD: &str = include_str!("../../../.windsurf/rules/sealmux.md");
const COPILOT_MD: &str = include_str!("../../../.github/copilot-instructions.md");

/// One file SealMux owns outright. Shared instruction files the user writes themselves
/// (`CLAUDE.md`, `AGENTS.md`, `copilot-instructions.md`) are never edited: assistants pick
/// SealMux up from its own skill folder or rule file, and from the MCP server instructions
/// every connected session receives automatically.
#[derive(Debug, Clone)]
struct SkillAssetTarget {
    path: PathBuf,
    content: String,
}

/// Full Agent Skill folder (`SKILL.md` + `references/`), loaded on demand by skill-aware agents.
fn skill_bundle(root: PathBuf) -> Vec<SkillAssetTarget> {
    let refs = root.join("references");
    [
        (root.join("SKILL.md"), SKILL_MD),
        (refs.join("providers.md"), REF_PROVIDERS_MD),
        (refs.join("commands.md"), REF_COMMANDS_MD),
        (refs.join("errors.md"), REF_ERRORS_MD),
        (refs.join("workflows.md"), REF_WORKFLOWS_MD),
        (refs.join("security-rules.md"), REF_SECURITY_MD),
        (refs.join("troubleshooting.md"), REF_TROUBLESHOOT_MD),
    ]
    .into_iter()
    .map(|(path, content)| SkillAssetTarget {
        path,
        content: content.to_string(),
    })
    .collect()
}

fn single(path: PathBuf, content: &str) -> Vec<SkillAssetTarget> {
    vec![SkillAssetTarget {
        path,
        content: content.to_string(),
    }]
}

fn skill_targets_for_agent(kind: AgentKind, ctx: &DiscoveryContext) -> Vec<SkillAssetTarget> {
    let proj = ctx.project_dir.as_ref();
    let home = &ctx.home_dir;
    match kind {
        AgentKind::ClaudeCode => skill_bundle(
            proj.unwrap_or(home)
                .join(".claude")
                .join("skills")
                .join("sealmux"),
        ),
        // Codex scans `.agents/skills` (repo) and `~/.agents/skills` (user).
        AgentKind::Codex => skill_bundle(
            proj.unwrap_or(home)
                .join(".agents")
                .join("skills")
                .join("sealmux"),
        ),
        AgentKind::OpenCode => skill_bundle(match proj {
            Some(p) => p.join(".opencode").join("skills").join("sealmux"),
            None => home
                .join(".config")
                .join("opencode")
                .join("skills")
                .join("sealmux"),
        }),
        AgentKind::Cursor => single(
            proj.unwrap_or(home)
                .join(".cursor")
                .join("rules")
                .join("sealmux.mdc"),
            CURSOR_MDC,
        ),
        AgentKind::Windsurf => single(
            match proj {
                Some(p) => p.join(".windsurf").join("rules").join("sealmux.md"),
                None => home
                    .join(".codeium")
                    .join("windsurf")
                    .join("memories")
                    .join("sealmux.md"),
            },
            WINDSURF_MD,
        ),
        AgentKind::VsCode => {
            let path = match proj {
                Some(p) => p
                    .join(".github")
                    .join("instructions")
                    .join("sealmux.instructions.md"),
                None => ctx
                    .roaming_or_config_dir()
                    .join("Code")
                    .join("User")
                    .join("prompts")
                    .join("sealmux.instructions.md"),
            };
            // `applyTo` makes Copilot attach the instructions to every request automatically.
            single(path, &format!("---\napplyTo: \"**\"\n---\n\n{COPILOT_MD}"))
        }
        AgentKind::ClaudeDesktop => single(
            ctx.roaming_or_config_dir()
                .join("Claude")
                .join("sealmux-skill")
                .join("SKILL.md"),
            SKILL_MD,
        ),
        AgentKind::Generic => single(home.join(".sealmux").join("AGENTS.md"), AGENTS_MD),
    }
}

/// Install skill / rule files for `kind` using `.sealmux.bak` / `.sealmux.created` atomic writes.
pub fn install_skill_for_agent(
    kind: AgentKind,
    ctx: &DiscoveryContext,
    dry_run: bool,
) -> Result<Vec<PathBuf>> {
    let targets = skill_targets_for_agent(kind, ctx);
    let mut paths = Vec::with_capacity(targets.len());

    for target in targets {
        if !dry_run {
            let _ = atomic_write_verified(&target.path, ConfigFormat::Env, &target.content)?;
        }
        paths.push(target.path);
    }

    Ok(paths)
}

/// Remove skill / rule files for `kind`: restores a pre-existing file from `.sealmux.bak`
/// byte-for-byte, deletes files SealMux created, then drops now-empty skill folders.
pub fn remove_skill_for_agent(kind: AgentKind, ctx: &DiscoveryContext) -> Result<bool> {
    let targets = skill_targets_for_agent(kind, ctx);
    let mut any_changed = false;
    for target in &targets {
        let (changed, _) = restore_from_backup(&target.path)?;
        any_changed |= changed;
    }

    // Deepest folders first (`sealmux/references` before `sealmux`); non-empty ones stay.
    let mut dirs: Vec<PathBuf> = targets
        .iter()
        .filter_map(|t| t.path.parent().map(PathBuf::from))
        .collect();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    dirs.dedup();
    for dir in dirs {
        let _ = fs::remove_dir(&dir);
    }

    Ok(any_changed)
}
