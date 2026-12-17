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
const CLAUDE_SNIPPET_MD: &str = include_str!("../../../docs/snippets/CLAUDE.md");
const CURSOR_MDC: &str = include_str!("../../../.cursor/rules/sealmux.mdc");
const WINDSURF_MD: &str = include_str!("../../../.windsurf/rules/sealmux.md");
const COPILOT_MD: &str = include_str!("../../../.github/copilot-instructions.md");

const MANAGED_START: &str = "<!-- sealmux:start -->";
const MANAGED_END: &str = "<!-- sealmux:end -->";

#[derive(Debug, Clone)]
struct SkillAssetTarget {
    path: PathBuf,
    content: &'static str,
    managed_block: bool,
}

fn skill_targets_for_agent(kind: AgentKind, ctx: &DiscoveryContext) -> Vec<SkillAssetTarget> {
    match kind {
        AgentKind::ClaudeCode => {
            let skill_root = ctx.home_dir.join(".claude").join("skills").join("sealmux");
            let claude_md = match &ctx.project_dir {
                Some(proj) => proj.join("CLAUDE.md"),
                None => ctx.home_dir.join(".claude").join("CLAUDE.md"),
            };
            vec![
                SkillAssetTarget {
                    path: skill_root.join("SKILL.md"),
                    content: SKILL_MD,
                    managed_block: false,
                },
                SkillAssetTarget {
                    path: skill_root.join("references").join("providers.md"),
                    content: REF_PROVIDERS_MD,
                    managed_block: false,
                },
                SkillAssetTarget {
                    path: skill_root.join("references").join("commands.md"),
                    content: REF_COMMANDS_MD,
                    managed_block: false,
                },
                SkillAssetTarget {
                    path: skill_root.join("references").join("errors.md"),
                    content: REF_ERRORS_MD,
                    managed_block: false,
                },
                SkillAssetTarget {
                    path: skill_root.join("references").join("workflows.md"),
                    content: REF_WORKFLOWS_MD,
                    managed_block: false,
                },
                SkillAssetTarget {
                    path: skill_root.join("references").join("security-rules.md"),
                    content: REF_SECURITY_MD,
                    managed_block: false,
                },
                SkillAssetTarget {
                    path: skill_root.join("references").join("troubleshooting.md"),
                    content: REF_TROUBLESHOOT_MD,
                    managed_block: false,
                },
                SkillAssetTarget {
                    path: claude_md,
                    content: CLAUDE_SNIPPET_MD,
                    managed_block: true,
                },
            ]
        }
        AgentKind::Cursor => {
            let base = ctx
                .project_dir
                .as_ref()
                .cloned()
                .unwrap_or_else(|| ctx.home_dir.clone());
            vec![SkillAssetTarget {
                path: base.join(".cursor").join("rules").join("sealmux.mdc"),
                content: CURSOR_MDC,
                managed_block: false,
            }]
        }
        AgentKind::Windsurf => {
            let path = match &ctx.project_dir {
                Some(proj) => proj.join(".windsurf").join("rules").join("sealmux.md"),
                None => ctx
                    .home_dir
                    .join(".codeium")
                    .join("windsurf")
                    .join("memories")
                    .join("sealmux.md"),
            };
            vec![SkillAssetTarget {
                path,
                content: WINDSURF_MD,
                managed_block: false,
            }]
        }
        AgentKind::Codex => {
            let path = match &ctx.project_dir {
                Some(proj) => proj.join("AGENTS.md"),
                None => ctx.home_dir.join(".codex").join("AGENTS.md"),
            };
            vec![SkillAssetTarget {
                path,
                content: AGENTS_MD,
                managed_block: true,
            }]
        }
        AgentKind::OpenCode => {
            let path = match &ctx.project_dir {
                Some(proj) => proj.join("AGENTS.md"),
                None => ctx
                    .home_dir
                    .join(".config")
                    .join("opencode")
                    .join("AGENTS.md"),
            };
            vec![SkillAssetTarget {
                path,
                content: AGENTS_MD,
                managed_block: true,
            }]
        }
        AgentKind::VsCode => {
            let path = match &ctx.project_dir {
                Some(proj) => proj.join(".github").join("copilot-instructions.md"),
                None => ctx
                    .roaming_or_config_dir()
                    .join("Code")
                    .join("User")
                    .join("prompts")
                    .join("sealmux.instructions.md"),
            };
            vec![SkillAssetTarget {
                path,
                content: COPILOT_MD,
                managed_block: true,
            }]
        }
        AgentKind::ClaudeDesktop => vec![SkillAssetTarget {
            path: ctx
                .roaming_or_config_dir()
                .join("Claude")
                .join("sealmux-skill")
                .join("SKILL.md"),
            content: SKILL_MD,
            managed_block: false,
        }],
        AgentKind::Generic => vec![SkillAssetTarget {
            path: ctx.home_dir.join(".sealmux").join("AGENTS.md"),
            content: AGENTS_MD,
            managed_block: true,
        }],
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
            let final_content = if target.managed_block {
                let existing = if target.path.exists() {
                    Some(fs::read_to_string(&target.path)?)
                } else {
                    None
                };
                upsert_managed_markdown_block(existing.as_deref(), target.content)
            } else {
                target.content.to_string()
            };
            let _ = atomic_write_verified(&target.path, ConfigFormat::Env, &final_content)?;
        }
        paths.push(target.path);
    }

    Ok(paths)
}

/// Remove or restore skill / rule files for `kind`.
/// When `restore == true`, restores `.sealmux.bak` byte-for-byte and deletes newly created files.
pub fn remove_skill_for_agent(
    kind: AgentKind,
    ctx: &DiscoveryContext,
    restore: bool,
) -> Result<bool> {
    let targets = skill_targets_for_agent(kind, ctx);
    let mut any_changed = false;

    for target in targets {
        if restore {
            let (changed, _) = restore_from_backup(&target.path)?;
            if changed {
                any_changed = true;
            }
        } else if target.path.exists() {
            if target.managed_block {
                let raw = fs::read_to_string(&target.path)?;
                if let Some(stripped) = strip_managed_markdown_block(&raw) {
                    if stripped.trim().is_empty() {
                        fs::remove_file(&target.path)?;
                    } else {
                        fs::write(&target.path, stripped)?;
                    }
                    any_changed = true;
                }
            } else {
                let (changed, _) = restore_from_backup(&target.path)?;
                if changed {
                    any_changed = true;
                }
            }
        }
    }

    Ok(any_changed)
}

fn upsert_managed_markdown_block(existing: Option<&str>, snippet: &str) -> String {
    let block = format!("{MANAGED_START}\n{}\n{MANAGED_END}\n", snippet.trim_end());
    match existing {
        None => block,
        Some(raw) if raw.trim().is_empty() => block,
        Some(raw) => {
            if let (Some(start), Some(end)) = (raw.find(MANAGED_START), raw.find(MANAGED_END))
                && start < end
            {
                let after = end + MANAGED_END.len();
                let mut out = String::new();
                out.push_str(&raw[..start]);
                out.push_str(&block);
                let tail = raw[after..].trim_start_matches('\n');
                if !tail.is_empty() {
                    out.push('\n');
                    out.push_str(tail);
                }
                return out;
            }
            let mut out = raw.to_string();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
            out.push_str(&block);
            out
        }
    }
}

fn strip_managed_markdown_block(raw: &str) -> Option<String> {
    let start = raw.find(MANAGED_START)?;
    let end = raw.find(MANAGED_END)?;
    if start >= end {
        return None;
    }
    let after = end + MANAGED_END.len();
    let mut out = String::new();
    out.push_str(raw[..start].trim_end_matches('\n'));
    let tail = raw[after..].trim_start_matches('\n');
    if !tail.is_empty() {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(tail);
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    Some(out)
}
