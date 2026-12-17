//! Introspect `clap::Command` metadata to export a single-source-of-truth CLI schema.

use clap::ArgAction;
use serde::{Deserialize, Serialize};

/// Versioned root CLI schema generated directly from `clap` definitions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliSchema {
    pub schema_version: &'static str,
    pub binary: String,
    pub version: String,
    pub about: String,
    pub global_flags: Vec<CliArgSchema>,
    pub commands: Vec<CliCommandSchema>,
}

/// Individual CLI subcommand metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliCommandSchema {
    pub name: String,
    pub full_command: String,
    pub about: String,
    pub args: Vec<CliArgSchema>,
    pub subcommands: Vec<CliCommandSchema>,
    pub examples: Vec<String>,
}

/// Individual flag or positional argument metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliArgSchema {
    pub id: String,
    pub long: Option<String>,
    pub short: Option<char>,
    pub positional: bool,
    pub required: bool,
    pub global: bool,
    pub value_type: String,
    pub default_value: Option<String>,
    pub help: String,
}

/// Recursively convert a `clap::Command` tree into a sorted deterministic [`CliSchema`].
pub fn export_cli_schema(root: &clap::Command) -> CliSchema {
    let mut global_flags: Vec<CliArgSchema> = root
        .get_arguments()
        .filter(|a| {
            !a.is_hide_set() && a.get_id().as_str() != "help" && a.get_id().as_str() != "version"
        })
        .map(map_arg)
        .collect();
    global_flags.sort_by(|a, b| a.id.cmp(&b.id));

    let commands = collect_subcommands(root, root.get_name());
    CliSchema {
        schema_version: "1",
        binary: root.get_name().to_string(),
        version: root
            .get_version()
            .unwrap_or(env!("CARGO_PKG_VERSION"))
            .to_string(),
        about: root.get_about().map(|s| s.to_string()).unwrap_or_default(),
        global_flags,
        commands,
    }
}

fn collect_subcommands(parent: &clap::Command, prefix: &str) -> Vec<CliCommandSchema> {
    let mut cmds: Vec<CliCommandSchema> = parent
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .map(|sub| {
            let full = format!("{prefix} {}", sub.get_name());
            let mut args: Vec<CliArgSchema> = sub
                .get_arguments()
                .filter(|a| {
                    !a.is_hide_set()
                        && !a.is_global_set()
                        && a.get_id().as_str() != "help"
                        && a.get_id().as_str() != "version"
                })
                .map(map_arg)
                .collect();
            args.sort_by(|a, b| {
                b.positional
                    .cmp(&a.positional)
                    .then_with(|| a.id.cmp(&b.id))
            });
            let subcommands = collect_subcommands(sub, &full);
            let examples = examples_for_command(&full);
            CliCommandSchema {
                name: sub.get_name().to_string(),
                full_command: full,
                about: sub.get_about().map(|s| s.to_string()).unwrap_or_default(),
                args,
                subcommands,
                examples,
            }
        })
        .collect();
    cmds.sort_by(|a, b| a.name.cmp(&b.name));
    cmds
}

fn map_arg(arg: &clap::Arg) -> CliArgSchema {
    let positional = arg.is_positional();
    let value_type = match arg.get_action() {
        ArgAction::SetTrue | ArgAction::SetFalse | ArgAction::Count => "boolean".to_string(),
        _ => {
            if let Some(names) = arg.get_value_names()
                && let Some(first) = names.first()
            {
                first.to_string().to_ascii_lowercase()
            } else {
                "string".to_string()
            }
        }
    };
    let default_val = arg
        .get_default_values()
        .first()
        .map(|v| v.to_string_lossy().into_owned())
        .filter(|s| s != "false");

    CliArgSchema {
        id: arg.get_id().to_string(),
        long: arg.get_long().map(str::to_string),
        short: arg.get_short(),
        positional,
        required: arg.is_required_set(),
        global: arg.is_global_set(),
        value_type,
        default_value: default_val,
        help: arg.get_help().map(|s| s.to_string()).unwrap_or_default(),
    }
}

fn examples_for_command(full: &str) -> Vec<String> {
    match full {
        "sealmux init" => vec![
            "sealmux init".into(),
            "sealmux init --headless --no-service --json".into(),
        ],
        "sealmux add" => vec![
            "sealmux add".into(),
            "sealmux add stripe".into(),
            "sealmux add --from-clipboard".into(),
        ],
        "sealmux login" => vec![
            "sealmux login github".into(),
            "sealmux login google --scopes gmail-read,calendar".into(),
        ],
        "sealmux test" => vec!["sealmux test github_personal".into()],
        "sealmux rotate" => vec!["sealmux rotate openai_personal".into()],
        "sealmux status" => vec!["sealmux status".into(), "sealmux status --json".into()],
        "sealmux doctor" => vec!["sealmux doctor".into(), "sealmux doctor --fix".into()],
        "sealmux connect" => vec![
            "sealmux connect --all --with-skill".into(),
            "sealmux connect --agent cursor --dry-run".into(),
        ],
        "sealmux disconnect" => vec!["sealmux disconnect --agent cursor --restore".into()],
        "sealmux providers list" => vec!["sealmux providers list --json".into()],
        "sealmux providers show" => vec!["sealmux providers show stripe --json".into()],
        "sealmux providers search" => vec!["sealmux providers search supabase --json".into()],
        "sealmux howto" => vec!["sealmux howto \"add my stripe key\" --shell powershell".into()],
        "sealmux explain" => vec!["sealmux explain SMX-E0006".into()],
        "sealmux schema" => vec!["sealmux schema --json".into()],
        "sealmux approve" => vec!["sealmux approve req_1234abcd".into()],
        "sealmux panic" => vec!["sealmux panic".into()],
        "sealmux resume" => vec!["sealmux resume".into()],
        "sealmux recovery export" => vec!["sealmux recovery export ~/sealmux-recovery.kit".into()],
        "sealmux recovery restore" => {
            vec!["sealmux recovery restore ~/sealmux-recovery.kit".into()]
        }
        "sealmux run" => {
            vec!["sealmux run --env OPENAI_API_KEY=smx:openai_personal -- python app.py".into()]
        }
        _ => vec![full.to_string()],
    }
}

/// Render a human/LLM-readable Markdown command reference strictly from a [`CliSchema`].
pub fn render_commands_markdown(schema: &CliSchema) -> String {
    let mut out = String::from(
        "# SealMux CLI Command Reference (Generated from clap)\n\n\
         > Auto-generated from live `clap` command definitions. Do not edit manually; verify with `sealmux agent-docs generate --check`.\n\n\
         ## Global Flags\n\n\
         | Flag | Type | Description |\n\
         | :--- | :--- | :--- |\n",
    );
    for g in &schema.global_flags {
        let flag = g
            .long
            .as_ref()
            .map(|l| format!("`--{l}`"))
            .unwrap_or_else(|| format!("`{}`", g.id));
        out.push_str(&format!("| {flag} | `{}` | {} |\n", g.value_type, g.help));
    }

    out.push_str("\n## Commands\n\n");
    for cmd in &schema.commands {
        append_command_md(&mut out, cmd);
    }
    out
}

fn append_command_md(out: &mut String, cmd: &CliCommandSchema) {
    out.push_str(&format!("### `{}`\n\n{}\n\n", cmd.full_command, cmd.about));
    if !cmd.args.is_empty() {
        out.push_str("| Argument / Flag | Required | Default | Description |\n| :--- | :--- | :--- | :--- |\n");
        for arg in &cmd.args {
            let label = if let Some(l) = &arg.long {
                if let Some(s) = arg.short {
                    format!("`-{s}, --{l}`")
                } else {
                    format!("`--{l}`")
                }
            } else {
                format!("`<{}>`", arg.id)
            };
            let req = if arg.required { "yes" } else { "no" };
            let def = arg.default_value.as_deref().unwrap_or("-");
            out.push_str(&format!("| {label} | {req} | `{def}` | {} |\n", arg.help));
        }
        out.push('\n');
    }
    if !cmd.examples.is_empty() {
        out.push_str("**Examples:**\n```bash\n");
        for ex in &cmd.examples {
            out.push_str(ex);
            out.push('\n');
        }
        out.push_str("```\n\n");
    }
    for sub in &cmd.subcommands {
        append_command_md(out, sub);
    }
}
