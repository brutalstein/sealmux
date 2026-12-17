use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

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

    anyhow::bail!("could not locate compiled sealmux binary");
}

struct CliEnv<'a> {
    bin: &'a Path,
    vault_dir: &'a Path,
    home_dir: &'a Path,
    app_data: &'a Path,
    provider_dir: Option<&'a Path>,
    clipboard_file: Option<&'a Path>,
}

fn run_cli_raw(
    env: &CliEnv<'_>,
    args: &[&str],
    stdin_data: Option<&str>,
) -> anyhow::Result<(bool, String, String)> {
    let mut cmd = Command::new(env.bin);
    cmd.env("SEALMUX_HOME", env.vault_dir)
        .env("SEALMUX_TEST_HOME", env.home_dir)
        .env("HOME", env.home_dir)
        .env("APPDATA", env.app_data)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(pdir) = env.provider_dir {
        cmd.env("SEALMUX_PROVIDER_DIR", pdir);
    }
    if let Some(cfile) = env.clipboard_file {
        cmd.env("SEALMUX_TEST_CLIPBOARD_FILE", cfile);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn()?;
    if let Some(input) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(input.as_bytes())?;
    }

    let output = child.wait_with_output()?;
    Ok((
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wizard_shortcuts_clipboard_test_and_status_work_end_to_end() -> anyhow::Result<()> {
    let bin = locate_sealmux_binary()?;
    let tmp = TempDir::new()?;
    let home_dir = tmp.path().join("home");
    let app_data = tmp.path().join("appdata");
    let vault_dir = tmp.path().join("vault");
    let provider_dir = tmp.path().join("providers");
    let clipboard_file = tmp.path().join("clipboard.txt");
    fs::create_dir_all(&home_dir)?;
    fs::create_dir_all(&app_data)?;
    fs::create_dir_all(&provider_dir)?;

    let valid_gh_secret = "ghp_FakeMockGitHubToken1234567890abcdefghij";
    let bad_gh_secret = "ghp_InvalidMockToken1234567890abcdefghijklm";

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let expected_auth = format!("Bearer {valid_gh_secret}");

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = axum::Router::new().route(
        "/user",
        axum::routing::get(move |headers: HeaderMap| {
            let expected = expected_auth.clone();
            let hits = Arc::clone(&hits_c);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let got = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if got == expected {
                    (
                        StatusCode::OK,
                        axum::Json(json!({ "login": "octocat", "name": "The Octocat" })),
                    )
                } else {
                    (
                        StatusCode::UNAUTHORIZED,
                        axum::Json(json!({ "message": "Bad credentials" })),
                    )
                }
            }
        }),
    );
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    // Override `github` provider verify URL to local mock server for live CLI verification.
    fs::write(
        provider_dir.join("github.yaml"),
        format!(
            r#"id: github
display_name: GitHub
kind: api_key
default_handle: github_personal
docs_url: https://github.com/settings/tokens
allowed_domains:
  - 127.0.0.1
key_patterns:
  - regex: "^ghp_[A-Za-z0-9]{{30,}}$"
    confidence: high
    description: GitHub classic personal access token (ghp_*)
inject:
  - "header:Authorization: Bearer {{secret}}"
verify:
  method: GET
  url: http://127.0.0.1:{}/user
  expected_status: [200]
  identity_fields:
    - login
"#,
            addr.port()
        ),
    )?;

    let env = CliEnv {
        bin: &bin,
        vault_dir: &vault_dir,
        home_dir: &home_dir,
        app_data: &app_data,
        provider_dir: Some(&provider_dir),
        clipboard_file: Some(&clipboard_file),
    };

    // Init headless vault
    let (ok, out, err) = run_cli_raw(&env, &["init", "--headless", "--no-service"], None)?;
    anyhow::ensure!(ok, "init failed: {out}\n{err}");

    // 1. Wizard accept-defaults path + live mock verification
    let wizard_accept_input = format!("{valid_gh_secret}\n\n\n\n");
    let (ok, out, err) = run_cli_raw(
        &env,
        &["add", "--allow-loopback-for-tests"],
        Some(&wizard_accept_input),
    )?;
    anyhow::ensure!(ok, "wizard accept failed:\nstdout: {out}\nstderr: {err}");
    assert!(out.contains("github_personal"));
    assert!(out.contains("{{smx:github_personal}}"));
    assert!(
        err.contains("Works. GitHub account: octocat"),
        "expected verify identity in stderr, got:\nstdout: {out}\nstderr: {err}"
    );
    assert!(!out.contains(valid_gh_secret));
    assert!(!err.contains(valid_gh_secret));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Wizard edit path (customize domain & handle, skip verification)
    let edit_secret = "ghp_EditedFakeToken1234567890abcdefghijklmno";
    let wizard_edit_input = format!("{edit_secret}\n127.0.0.1,api.github.com\ngithub_work\nn\n");
    let (ok, out, err) = run_cli_raw(&env, &["add"], Some(&wizard_edit_input))?;
    anyhow::ensure!(ok, "wizard edit failed:\nstdout: {out}\nstderr: {err}");
    assert!(out.contains("github_work"));
    assert!(!out.contains(edit_secret));
    assert!(!err.contains(edit_secret));

    // 3. Wizard no-match path
    let unknown_secret = "UnrecognizedCustomHighEntropyToken_9988776655";
    let wizard_nomatch_input = format!("{unknown_secret}\napi.custom.example\ncustom_api\n");
    let (ok, out, err) = run_cli_raw(&env, &["add"], Some(&wizard_nomatch_input))?;
    anyhow::ensure!(ok, "wizard no-match failed:\nstdout: {out}\nstderr: {err}");
    assert!(out.contains("custom_api"));
    assert!(out.contains("api.custom.example"));
    assert!(!out.contains(unknown_secret));
    assert!(!err.contains(unknown_secret));

    // 4. --from-stdin / --from-clipboard / --yes / --json parity + clipboard clearing
    let stdin_secret = "ghp_StdinParityToken1234567890abcdefghijklm";
    let (ok, stdin_json_out, err) = run_cli_raw(
        &env,
        &["add", "--from-stdin", "--yes", "--json"],
        Some(stdin_secret),
    )?;
    anyhow::ensure!(ok, "--from-stdin --yes --json failed: {err}");
    assert!(!stdin_json_out.contains(stdin_secret));
    let stdin_val: Value = serde_json::from_str(&stdin_json_out)?;
    assert_eq!(stdin_val["provider_id"], "github");
    assert_eq!(stdin_val["handle"], "github_personal_2");

    let clip_secret = "ghp_ClipboardParityToken1234567890abcdefghi";
    fs::write(&clipboard_file, clip_secret)?;
    let (ok, clip_json_out, err) =
        run_cli_raw(&env, &["add", "--from-clipboard", "--yes", "--json"], None)?;
    anyhow::ensure!(ok, "--from-clipboard --yes --json failed: {err}");
    assert!(!clip_json_out.contains(clip_secret));
    let clip_val: Value = serde_json::from_str(&clip_json_out)?;
    assert_eq!(clip_val["provider_id"], "github");
    assert_eq!(clip_val["allowed_domains"], stdin_val["allowed_domains"]);
    assert_eq!(clip_val["kind"], stdin_val["kind"]);
    assert_eq!(clip_val["handle"], "github_personal_3");
    assert_eq!(
        fs::read_to_string(&clipboard_file)?,
        "",
        "clipboard must be cleared after reading secret"
    );

    // 5. `sealmux add <provider>` shortcut (`sealmux add openai --from-stdin --yes --json`)
    let openai_fake = "sk-proj-ShortcutFakeOpenAiKey1234567890abcdef";
    let (ok, shortcut_out, err) = run_cli_raw(
        &env,
        &["add", "openai", "--from-stdin", "--yes", "--json"],
        Some(openai_fake),
    )?;
    anyhow::ensure!(ok, "provider shortcut failed: {err}");
    assert!(!shortcut_out.contains(openai_fake));
    let shortcut_val: Value = serde_json::from_str(&shortcut_out)?;
    assert_eq!(shortcut_val["provider_id"], "openai");
    assert_eq!(shortcut_val["handle"], "openai_personal");
    assert_eq!(shortcut_val["allowed_domains"][0], "api.openai.com");

    // 6. `sealmux test <handle>` (success and 401 failure) & `sealmux status --json`
    let (ok, test_out, err) = run_cli_raw(
        &env,
        &[
            "test",
            "github_personal",
            "--allow-loopback-for-tests",
            "--json",
        ],
        None,
    )?;
    anyhow::ensure!(ok, "sealmux test failed: {err}");
    let test_val: Value = serde_json::from_str(&test_out)?;
    assert_eq!(test_val["verified"], true);
    assert_eq!(test_val["identity"], "octocat");

    let (ok, _, err) = run_cli_raw(
        &env,
        &[
            "add",
            "--handle",
            "github_bad",
            "--from-stdin",
            "--yes",
            "--json",
        ],
        Some(bad_gh_secret),
    )?;
    anyhow::ensure!(ok, "add bad key failed: {err}");

    let (bad_ok, bad_out, _) = run_cli_raw(
        &env,
        &["test", "github_bad", "--allow-loopback-for-tests", "--json"],
        None,
    )?;
    assert!(!bad_ok, "expected 401 test to exit non-zero");
    assert!(!bad_out.contains(bad_gh_secret));
    let bad_val: Value = serde_json::from_str(&bad_out)?;
    assert_eq!(bad_val["verified"], false);
    assert_eq!(bad_val["status_code"], 401);

    let (ok, status_out, err) = run_cli_raw(&env, &["status", "--json"], None)?;
    anyhow::ensure!(ok, "sealmux status failed: {err}");
    assert!(!status_out.contains(valid_gh_secret));
    assert!(!status_out.contains(openai_fake));
    let status_val: Value = serde_json::from_str(&status_out)?;
    assert_eq!(status_val["vault_integrity_ok"], true);
    let creds = status_val["credentials"]
        .as_array()
        .expect("credentials array");
    let gh_entry = creds
        .iter()
        .find(|c| c["handle"] == "github_personal")
        .expect("github_personal present");
    assert_eq!(gh_entry["provider_id"], "github");
    assert_eq!(gh_entry["account_label"], "octocat");

    server_task.abort();
    Ok(())
}

#[test]
fn doctor_fix_repairs_broken_and_healthy_setup() -> anyhow::Result<()> {
    let bin = locate_sealmux_binary()?;
    let tmp = TempDir::new()?;
    let home_dir = tmp.path().join("home");
    let app_data = tmp.path().join("appdata");
    let vault_dir = tmp.path().join("vault");
    fs::create_dir_all(&home_dir)?;
    fs::create_dir_all(&app_data)?;

    // Seed an unpatched detected Claude Code config (`~/.claude.json`)
    fs::write(home_dir.join(".claude.json"), "{}\n")?;

    let env = CliEnv {
        bin: &bin,
        vault_dir: &vault_dir,
        home_dir: &home_dir,
        app_data: &app_data,
        provider_dir: None,
        clipboard_file: None,
    };

    // Broken setup: vault does not exist yet and Claude Code is not patched
    let (ok, fix_out, err) =
        run_cli_raw(&env, &["doctor", "--fix", "--no-daemon", "--json"], None)?;
    anyhow::ensure!(
        ok,
        "doctor --fix failed on broken setup:\nstdout: {fix_out}\nstderr: {err}"
    );
    let fix_json: Value = serde_json::from_str(&fix_out)?;
    assert_eq!(fix_json["overall_healthy"], true);
    let fixes = fix_json["applied_fixes"].as_array().expect("applied_fixes");
    assert!(!fixes.is_empty(), "expected doctor --fix to apply repairs");

    // Verify Claude Code config got patched with SealMux MCP server
    let claude_after = fs::read_to_string(home_dir.join(".claude.json"))?;
    assert!(
        claude_after.contains("sealmux"),
        "expected doctor --fix to patch ~/.claude.json: {claude_after}"
    );

    // Healthy setup: idempotent rerun stays healthy cleanly
    let (ok, healthy_out, err) =
        run_cli_raw(&env, &["doctor", "--fix", "--no-daemon", "--json"], None)?;
    anyhow::ensure!(ok, "doctor --fix failed on healthy setup: {err}");
    let healthy_json: Value = serde_json::from_str(&healthy_out)?;
    assert_eq!(healthy_json["overall_healthy"], true);

    Ok(())
}

#[test]
fn guided_init_connects_detected_agent_and_capture_prompts_when_sidecar_missing()
-> anyhow::Result<()> {
    let bin = locate_sealmux_binary()?;
    let tmp = TempDir::new()?;
    let home_dir = tmp.path().join("home");
    let app_data = tmp.path().join("appdata");
    let vault_dir = tmp.path().join("vault");
    let isolated_bin_dir = tmp.path().join("isolated-bin");
    fs::create_dir_all(&home_dir)?;
    fs::create_dir_all(&app_data)?;
    fs::create_dir_all(&isolated_bin_dir)?;

    // Seed an unconnected detected Claude Code config so guided `init` offers to connect it.
    fs::write(home_dir.join(".claude.json"), "{}\n")?;

    let env = CliEnv {
        bin: &bin,
        vault_dir: &vault_dir,
        home_dir: &home_dir,
        app_data: &app_data,
        provider_dir: None,
        clipboard_file: None,
    };

    let (ok, init_out, init_err) = run_cli_raw(
        &env,
        &["init", "--headless", "--no-service", "--guided"],
        Some("y\nskip\n"),
    )?;
    anyhow::ensure!(
        ok,
        "guided init failed:\nstdout: {init_out}\nstderr: {init_err}"
    );
    assert!(
        init_out.contains("Connected") && init_out.contains("Next steps:"),
        "expected guided init summary:\n{init_out}"
    );
    let claude_after = fs::read_to_string(home_dir.join(".claude.json"))?;
    assert!(
        claude_after.contains("sealmux"),
        "expected guided init to patch ~/.claude.json: {claude_after}"
    );

    // Copy binary into an isolated directory without `sidecar-browser/` to simulate prebuilt install.
    let isolated_bin = isolated_bin_dir.join(bin.file_name().expect("binary filename"));
    fs::copy(&bin, &isolated_bin)?;

    let json_capture_out = Command::new(&isolated_bin)
        .current_dir(tmp.path())
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_TEST_HOME", &home_dir)
        .env("HOME", &home_dir)
        .env("APPDATA", &app_data)
        .env_remove("SEALMUX_SIDECAR_PATH")
        .env_remove("SEALMUX_SIDECAR_SOURCE_DIR")
        .args([
            "capture",
            "https://example.com",
            "--handle",
            "test_portal",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()?;
    assert!(
        !json_capture_out.status.success(),
        "capture without sidecar must fail fast instead of succeeding or hanging"
    );
    let json_cap_err = String::from_utf8_lossy(&json_capture_out.stderr);
    assert!(
        json_cap_err.contains("Optional Playwright browser sidecar is not installed")
            && json_cap_err.contains("--yes"),
        "unexpected missing-sidecar message:\n{json_cap_err}"
    );

    let yes_capture_out = Command::new(&isolated_bin)
        .current_dir(tmp.path())
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_TEST_HOME", &home_dir)
        .env("HOME", &home_dir)
        .env("APPDATA", &app_data)
        .env_remove("SEALMUX_SIDECAR_PATH")
        .env_remove("SEALMUX_SIDECAR_SOURCE_DIR")
        .args([
            "capture",
            "https://example.com",
            "--handle",
            "test_portal",
            "--yes",
        ])
        .stdin(Stdio::null())
        .output()?;
    assert!(!yes_capture_out.status.success());
    let yes_cap_err = String::from_utf8_lossy(&yes_capture_out.stderr);
    assert!(
        yes_cap_err.contains("sidecar-browser/package.json") || yes_cap_err.contains("Node.js"),
        "expected helpful sidecar-source diagnostic:\n{yes_cap_err}"
    );

    Ok(())
}
