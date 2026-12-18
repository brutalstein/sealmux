use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

fn locate_sealmux_binary() -> anyhow::Result<PathBuf> {
    if let Some(p) = std::env::var_os("SEALMUX_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Ok(pb);
        }
    }

    let output = Command::new("cargo")
        .args([
            "build",
            "-p",
            "sealmux-cli",
            "--bin",
            "sealmux",
            "--message-format=json",
        ])
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "cargo build -p sealmux-cli failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if msg.get("reason").and_then(Value::as_str) == Some("compiler-artifact")
            && msg
                .get("target")
                .and_then(|t| t.get("name"))
                .and_then(Value::as_str)
                == Some("sealmux")
            && let Some(exe) = msg.get("executable").and_then(Value::as_str)
        {
            let pb = PathBuf::from(exe);
            if pb.is_file() {
                return Ok(pb);
            }
        }
    }

    anyhow::bail!("could not locate compiled sealmux binary from cargo build JSON output");
}

fn run_cli(
    bin: &PathBuf,
    vault_dir: &PathBuf,
    home_dir: &PathBuf,
    app_data: &PathBuf,
    args: &[&str],
    stdin_data: Option<&str>,
) -> anyhow::Result<String> {
    let mut cmd = Command::new(bin);
    cmd.env("SEALMUX_HOME", vault_dir)
        .env("SEALMUX_TEST_HOME", home_dir)
        .env("HOME", home_dir)
        .env("APPDATA", app_data)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }

    let mut child = cmd.spawn()?;
    if let Some(input) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(input.as_bytes())?;
    }

    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    anyhow::ensure!(
        output.status.success(),
        "sealmux {:?} failed (code={:?}):\nstdout: {}\nstderr: {}",
        args,
        output.status.code(),
        stdout,
        stderr
    );
    Ok(stdout)
}

#[test]
fn e2e_compiled_binary_lifecycle_smoke_test() -> anyhow::Result<()> {
    let bin = locate_sealmux_binary()?;
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let app_data = tmp.path().join("appdata");
    let vault_dir = tmp.path().join("sealmux_vault");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&app_data)?;

    // 1. Version
    let ver_out = run_cli(&bin, &vault_dir, &home, &app_data, &["--version"], None)?;
    assert!(ver_out.to_lowercase().contains("sealmux"));

    // 2. Init headless; recovery export is refused from captured (agent-like) output
    let recovery_path = tmp.path().join("recovery.kit");
    let recovery_str = recovery_path.to_string_lossy().into_owned();
    let refused = run_cli(
        &bin,
        &vault_dir,
        &home,
        &app_data,
        &[
            "init",
            "--headless",
            "--no-service",
            "--export-recovery",
            &recovery_str,
            "--json",
        ],
        None,
    )
    .expect_err("init --export-recovery must refuse non-interactive output");
    assert!(refused.to_string().contains("SMX-E0023"), "{refused}");
    assert!(!vault_dir.join("vault.db").exists());

    let init_out = run_cli(
        &bin,
        &vault_dir,
        &home,
        &app_data,
        &["init", "--headless", "--no-service", "--json"],
        None,
    )?;
    let init_json: Value = serde_json::from_str(&init_out)?;
    assert_eq!(init_json["initialized"], true);
    assert_eq!(init_json["unsealer"], "machine-keyfile");

    let refused = run_cli(
        &bin,
        &vault_dir,
        &home,
        &app_data,
        &["recovery", "export", &recovery_str, "--json"],
        Some(""),
    )
    .expect_err("recovery export must refuse non-interactive output");
    assert!(refused.to_string().contains("SMX-E0023"), "{refused}");
    assert!(!recovery_path.exists());

    // 3. Add API key via --from-stdin
    let secret_str = "sk-e2e-smoke-secret-778899";
    run_cli(
        &bin,
        &vault_dir,
        &home,
        &app_data,
        &[
            "add",
            "openai_smoke",
            "--kind",
            "api_key",
            "--domains",
            "api.openai.com",
            "--from-stdin",
        ],
        Some(secret_str),
    )?;

    // 3b. `sealmux run` gives the child placeholders plus proxy settings real clients honour
    let printenv: &[&str] = if cfg!(windows) {
        &["cmd", "/c", "set"]
    } else {
        &["env"]
    };
    let mut run_args = vec!["run", "--env", "OPENAI_API_KEY=smx:openai_smoke", "--"];
    run_args.extend_from_slice(printenv);
    let child_env = run_cli(&bin, &vault_dir, &home, &app_data, &run_args, None)?;
    assert!(child_env.contains("OPENAI_API_KEY=__smx_ref_openai_smoke__"));
    assert!(
        !child_env.contains(secret_str),
        "child env leaked the secret"
    );
    assert!(
        child_env.contains("NODE_USE_ENV_PROXY=1"),
        "Node fetch would bypass the proxy"
    );
    if cfg!(windows) {
        let curlrc = fs::read_to_string(vault_dir.join("ca").join("curl").join(".curlrc"))?;
        assert!(child_env.contains("CURL_HOME="));
        assert!(curlrc.contains("cacert = ") && curlrc.contains("ssl-revoke-best-effort"));
    }

    // 4. Import .env file
    let env_file = tmp.path().join(".env");
    fs::write(
        &env_file,
        "ANTHROPIC_API_KEY=sk-ant-smoke-4455\nGITHUB_TOKEN=ghp_smoke_6677\n",
    )?;
    let env_str = env_file.to_string_lossy().into_owned();
    let import_out = run_cli(
        &bin,
        &vault_dir,
        &home,
        &app_data,
        &["import", &env_str, "--format", "dotenv", "--json"],
        None,
    )?;
    let import_json: Value = serde_json::from_str(&import_out)?;
    assert_eq!(import_json["created"], 2);

    // 5. List --json -> contains handles, ZERO plaintext secrets!
    let list_out = run_cli(
        &bin,
        &vault_dir,
        &home,
        &app_data,
        &["list", "--json"],
        None,
    )?;
    assert!(!list_out.contains(secret_str));
    assert!(!list_out.contains("sk-ant-smoke-4455"));
    let list_json: Value = serde_json::from_str(&list_out)?;
    let arr = list_json.as_array().expect("list array");
    assert_eq!(arr.len(), 3);

    // 5b. Provider add prints a `sealmux run` hint that actually works as written
    let wizard_out = run_cli(
        &bin,
        &vault_dir,
        &home,
        &app_data,
        &[
            "add",
            "openai",
            "--handle",
            "openai_wizard",
            "--from-stdin",
            "--yes",
            "--no-verify",
        ],
        Some("sk-e2e-wizard-secret-112233"),
    )?;
    assert!(
        wizard_out.contains("sealmux run --env OPENAI_API_KEY=smx:openai_wizard -- "),
        "{wizard_out}"
    );
    assert!(!wizard_out.contains("sk-e2e-wizard-secret-112233"));

    // 6. Connect --all --dry-run (with mocked detected Cursor config)
    fs::create_dir_all(home.join(".cursor"))?;
    fs::write(home.join(".cursor").join("mcp.json"), "{}\n")?;
    let conn_out = run_cli(
        &bin,
        &vault_dir,
        &home,
        &app_data,
        &["connect", "--all", "--dry-run", "--json"],
        None,
    )?;
    let conn_json: Value = serde_json::from_str(&conn_out)?;
    assert_eq!(conn_json[0]["agent"], "cursor");
    assert_eq!(conn_json[0]["changed"], true);

    // 7. Doctor --json -> exit 0, valid JSON, all health checks green
    let doc_out = run_cli(
        &bin,
        &vault_dir,
        &home,
        &app_data,
        &["doctor", "--json"],
        None,
    )?;
    let doc_json: Value = serde_json::from_str(&doc_out)?;
    assert_eq!(doc_json["overall_healthy"], true);
    assert!(
        !doc_json["storage_cipher_mode"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );

    Ok(())
}
