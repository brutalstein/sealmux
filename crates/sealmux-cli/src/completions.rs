//! Dynamic shell completion script generator & installer for PowerShell, bash, zsh, and fish.
//! Supports dynamic completion of live vault handles and provider IDs (never touches secrets).

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sealmux_policy::ShellKind;
use serde::Serialize;

const MARKER_START: &str = "# >>> sealmux completions >>>";
const MARKER_END: &str = "# <<< sealmux completions <<<";

/// Result emitted by `sealmux completions install [--json]`.
#[derive(Debug, Clone, Serialize)]
pub struct CompletionInstallReport {
    pub schema_version: &'static str,
    pub shell: String,
    pub target_path: String,
    pub dry_run: bool,
    pub installed: bool,
}

/// Generate a shell completion script from the live `clap::Command` tree with dynamic
/// handle and provider completion hooks (`sealmux __complete-dynamic handles|providers`).
pub fn render_completion_script(root: &clap::Command, shell: ShellKind) -> String {
    let mut subcommands: Vec<String> = root
        .get_subcommands()
        .filter(|c| !c.is_hide_set() && c.get_name() != "help")
        .map(|c| c.get_name().to_string())
        .collect();
    subcommands.sort();
    let subs_space = subcommands.join(" ");
    let subs_ps = subcommands
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(", ");

    match shell {
        ShellKind::PowerShell => format!(
            "# SealMux PowerShell completions (static + dynamic handles & providers)\n\
Register-ArgumentCompleter -Native -CommandName sealmux -ScriptBlock {{\n\
    param($wordToComplete, $commandAst, $cursorPosition)\n\
    $tokens = $commandAst.CommandElements | ForEach-Object {{ $_.Extent.Text }}\n\
    $subcommands = @({subs_ps})\n\
    $candidates = @()\n\
    if ($tokens.Count -le 2) {{\n\
        $candidates = $subcommands\n\
    }} else {{\n\
        $sub = $tokens[1]\n\
        if ($sub -in @('test', 'rm', 'rotate')) {{\n\
            $candidates = (& sealmux __complete-dynamic handles 2>$null)\n\
        }} elseif ($sub -in @('add', 'login')) {{\n\
            $candidates = (& sealmux __complete-dynamic providers 2>$null)\n\
        }} elseif ($sub -eq 'providers' -and $tokens.Count -ge 3 -and $tokens[2] -eq 'show') {{\n\
            $candidates = (& sealmux __complete-dynamic providers 2>$null)\n\
        }} elseif ($sub -eq 'providers') {{\n\
            $candidates = @('list', 'show', 'search')\n\
        }} elseif ($sub -eq 'completions') {{\n\
            $candidates = @('powershell', 'bash', 'zsh', 'fish', 'install')\n\
        }}\n\
    }}\n\
    $candidates | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n\
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n\
    }}\n\
}}\n"
        ),
        ShellKind::Bash => format!(
            "# SealMux bash completions (static + dynamic handles & providers)\n\
_sealmux_completions() {{\n\
    local cur prev sub\n\
    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n\
    prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"\n\
    sub=\"${{COMP_WORDS[1]}}\"\n\
    if [ \"$COMP_CWORD\" -eq 1 ]; then\n\
        COMPREPLY=( $(compgen -W \"{subs_space}\" -- \"$cur\") )\n\
        return 0\n\
    fi\n\
    case \"$sub\" in\n\
        test|rm|rotate)\n\
            COMPREPLY=( $(compgen -W \"$(sealmux __complete-dynamic handles 2>/dev/null)\" -- \"$cur\") )\n\
            ;;\n\
        add|login)\n\
            COMPREPLY=( $(compgen -W \"$(sealmux __complete-dynamic providers 2>/dev/null)\" -- \"$cur\") )\n\
            ;;\n\
        providers)\n\
            if [ \"$prev\" = \"show\" ]; then\n\
                COMPREPLY=( $(compgen -W \"$(sealmux __complete-dynamic providers 2>/dev/null)\" -- \"$cur\") )\n\
            else\n\
                COMPREPLY=( $(compgen -W \"list show search\" -- \"$cur\") )\n\
            fi\n\
            ;;\n\
        completions)\n\
            COMPREPLY=( $(compgen -W \"powershell bash zsh fish install\" -- \"$cur\") )\n\
            ;;\n\
    esac\n\
}}\n\
complete -F _sealmux_completions sealmux\n"
        ),
        ShellKind::Zsh => format!(
            "#compdef sealmux\n\
# SealMux zsh completions (static + dynamic handles & providers)\n\
_sealmux() {{\n\
    local -a subcmds items\n\
    subcmds=({subs_space})\n\
    if (( CURRENT == 2 )); then\n\
        _describe 'command' subcmds\n\
        return\n\
    fi\n\
    case \"$words[2]\" in\n\
        test|rm|rotate)\n\
            items=(${{(f)\"$(sealmux __complete-dynamic handles 2>/dev/null)\"}})\n\
            _describe 'handle' items\n\
            ;;\n\
        add|login)\n\
            items=(${{(f)\"$(sealmux __complete-dynamic providers 2>/dev/null)\"}})\n\
            _describe 'provider' items\n\
            ;;\n\
        providers)\n\
            if [[ \"$words[3]\" == \"show\" ]]; then\n\
                items=(${{(f)\"$(sealmux __complete-dynamic providers 2>/dev/null)\"}})\n\
                _describe 'provider' items\n\
            else\n\
                items=(list show search)\n\
                _describe 'action' items\n\
            fi\n\
            ;;\n\
    esac\n\
}}\n\
compdef _sealmux sealmux\n"
        ),
        ShellKind::Fish => {
            let mut lines = String::from(
                "# SealMux fish completions (static + dynamic handles & providers)\n\
complete -c sealmux -f\n",
            );
            for sub in &subcommands {
                lines.push_str(&format!(
                    "complete -c sealmux -n '__fish_use_subcommand' -a '{sub}'\n"
                ));
            }
            lines.push_str(
                "complete -c sealmux -n '__fish_seen_subcommand_from test rm rotate' -a '(sealmux __complete-dynamic handles 2>/dev/null)'\n\
complete -c sealmux -n '__fish_seen_subcommand_from add login' -a '(sealmux __complete-dynamic providers 2>/dev/null)'\n\
complete -c sealmux -n '__fish_seen_subcommand_from providers; and __fish_seen_subcommand_from show' -a '(sealmux __complete-dynamic providers 2>/dev/null)'\n",
            );
            lines
        }
    }
}

/// Resolve the standard user completion target path for `shell` under `home_dir`.
pub fn completion_install_path(home_dir: &Path, shell: ShellKind) -> PathBuf {
    match shell {
        ShellKind::PowerShell => home_dir
            .join("Documents")
            .join("PowerShell")
            .join("Microsoft.PowerShell_profile.ps1"),
        ShellKind::Bash => home_dir.join(".bashrc"),
        ShellKind::Zsh => home_dir.join(".zshrc"),
        ShellKind::Fish => home_dir
            .join(".config")
            .join("fish")
            .join("completions")
            .join("sealmux.fish"),
    }
}

/// Install or preview (`dry_run == true`) completions for `shell`.
pub fn install_completions(
    root: &clap::Command,
    home_dir: &Path,
    shell: ShellKind,
    dry_run: bool,
) -> Result<CompletionInstallReport> {
    let target = completion_install_path(home_dir, shell);
    let script = render_completion_script(root, shell);

    if !dry_run {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        if shell == ShellKind::Fish {
            fs::write(&target, script.as_bytes())
                .with_context(|| format!("failed to write {}", target.display()))?;
        } else {
            let block = format!("{MARKER_START}\n{}\n{MARKER_END}\n", script.trim_end());
            let existing = fs::read_to_string(&target).unwrap_or_default();
            let updated = if let (Some(s), Some(e)) =
                (existing.find(MARKER_START), existing.find(MARKER_END))
                && s < e
            {
                let after = e + MARKER_END.len();
                format!(
                    "{}{}{}",
                    &existing[..s],
                    block,
                    existing[after..].trim_start_matches('\n')
                )
            } else if existing.is_empty() {
                block
            } else {
                format!("{}\n\n{block}", existing.trim_end())
            };
            fs::write(&target, updated.as_bytes())
                .with_context(|| format!("failed to write {}", target.display()))?;
        }
    }

    Ok(CompletionInstallReport {
        schema_version: "1",
        shell: shell.as_str().to_string(),
        target_path: target.display().to_string(),
        dry_run,
        installed: !dry_run,
    })
}
