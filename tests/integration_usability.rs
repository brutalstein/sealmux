use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicUsize, Ordering},
};

use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

/// Build once per test process. On macOS every `cargo build` deletes and copies the binary
/// again, so a parallel test could find it missing.
fn locate_sealmux_binary() -> anyhow::Result<PathBuf> {
    static BINARY: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    BINARY
        .get_or_init(|| build_sealmux_binary().map_err(|e| format!("{e:#}")))
        .clone()
        .map_err(anyhow::Error::msg)
}

fn build_sealmux_binary() -> anyhow::Result<PathBuf> {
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

    let valid_gh_secret = concat!("ghp", "_FakeMockGitHubToken1234567890abcdefghij");
    let bad_gh_secret = concat!("ghp", "_InvalidMockToken1234567890abcdefghijklm");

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
override_builtin: true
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
    let edit_secret = concat!("ghp", "_EditedFakeToken1234567890abcdefghijklmno");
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
    let stdin_secret = concat!("ghp", "_StdinParityToken1234567890abcdefghijklm");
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

    let clip_secret = concat!("ghp", "_ClipboardParityToken1234567890abcdefghi");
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

    // Without Node.js on PATH the install stops before it downloads anything.
    let path_without_node = std::env::join_paths(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .filter(|dir| !dir.join("node").exists() && !dir.join("node.exe").exists()),
    )?;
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
        .env("PATH", path_without_node)
        .stdin(Stdio::null())
        .output()?;
    assert!(!yes_capture_out.status.success());
    let yes_cap_err = String::from_utf8_lossy(&yes_capture_out.stderr);
    assert!(
        yes_cap_err.contains("Node.js"),
        "expected a helpful Node.js diagnostic:\n{yes_cap_err}"
    );

    Ok(())
}

#[test]
fn agent_docs_generate_check_detects_drift() -> anyhow::Result<()> {
    let bin = locate_sealmux_binary()?;
    let tmp = TempDir::new()?;

    // Initial generate into isolated root directory
    let gen_out = Command::new(&bin)
        .args([
            "agent-docs",
            "generate",
            "--root",
            tmp.path().to_str().unwrap(),
        ])
        .output()?;
    assert!(
        gen_out.status.success(),
        "generate failed: {}",
        String::from_utf8_lossy(&gen_out.stderr)
    );

    // Immediate --check must succeed
    let check_ok = Command::new(&bin)
        .args([
            "agent-docs",
            "generate",
            "--check",
            "--root",
            tmp.path().to_str().unwrap(),
        ])
        .output()?;
    assert!(
        check_ok.status.success(),
        "--check should pass right after generate: {}",
        String::from_utf8_lossy(&check_ok.stderr)
    );

    // Mutate generated command schema & AGENTS.md to simulate drift
    let schema_path = tmp
        .path()
        .join("crates/sealmux-mcp/src/generated_cli_schema.json");
    let agents_md_path = tmp.path().join("AGENTS.md");
    fs::write(&schema_path, "{\"stale\":true}\n")?;
    fs::write(&agents_md_path, "# drifted\n")?;

    let check_fail = Command::new(&bin)
        .args([
            "agent-docs",
            "generate",
            "--check",
            "--root",
            tmp.path().to_str().unwrap(),
            "--json",
        ])
        .output()?;
    assert!(
        !check_fail.status.success(),
        "--check MUST fail when generated files drift"
    );
    let report: Value = serde_json::from_slice(&check_fail.stdout)?;
    assert_eq!(report["ok"].as_bool(), Some(false));
    let stale = report["stale_files"]
        .as_array()
        .expect("stale_files array")
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    assert!(
        stale.contains(&"AGENTS.md")
            && stale.contains(&"crates/sealmux-mcp/src/generated_cli_schema.json"),
        "expected both drifted files in stale_files: {stale:?}"
    );

    // Re-running generate heals drift cleanly
    let regen = Command::new(&bin)
        .args([
            "agent-docs",
            "generate",
            "--root",
            tmp.path().to_str().unwrap(),
        ])
        .output()?;
    assert!(regen.status.success());
    let recheck = Command::new(&bin)
        .args([
            "agent-docs",
            "generate",
            "--check",
            "--root",
            tmp.path().to_str().unwrap(),
        ])
        .output()?;
    assert!(recheck.status.success());
    Ok(())
}

#[test]
fn no_arg_rotate_completions_did_you_mean_and_localization_work() -> anyhow::Result<()> {
    let bin = locate_sealmux_binary()?;
    let tmp = TempDir::new()?;
    let vault_dir = tmp.path().join("vault");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir)?;

    // 1. No-arg on uninitialized vault in EN vs TR
    let no_arg_en = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_LANG", "en")
        .output()?;
    assert!(no_arg_en.status.success());
    let out_en = String::from_utf8_lossy(&no_arg_en.stdout);
    assert!(out_en.contains("sealmux init"), "EN output: {out_en}");

    let no_arg_tr = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_LANG", "tr")
        .output()?;
    assert!(no_arg_tr.status.success());
    let out_tr = String::from_utf8_lossy(&no_arg_tr.stdout);
    assert_ne!(out_en, out_tr, "SEALMUX_LANG=tr must localize messages");
    assert!(
        out_tr.contains("sealmux init"),
        "CLI command must remain untranslated in TR: {out_tr}"
    );

    // 2. Init vault & verify no-arg status + backup reminder
    let init_out = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_LANG", "en")
        .args(["init", "--headless", "--no-service", "--no-guided"])
        .output()?;
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    assert!(
        init_stdout.contains("sealmux recovery export"),
        "expected backup reminder after init: {init_stdout}"
    );

    let no_arg_json = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_LANG", "en")
        .arg("--json")
        .output()?;
    assert!(no_arg_json.status.success());
    let overview: Value = serde_json::from_slice(&no_arg_json.stdout)?;
    assert_eq!(overview["schema_version"], "1");
    assert_eq!(overview["next_command"], "sealmux add");

    // 3. Add a fake Stripe key, then rotate it while preserving handle & narrow domain
    let old_secret = "sk_test_fakeOldStripeSecret9876543210abcdef";
    let new_secret = "sk_test_fakeNewStripeSecret1234567890fedcba";

    let mut add_child = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .args([
            "add",
            "stripe",
            "--handle",
            "stripe_prod",
            "--from-stdin",
            "--yes",
            "--no-verify",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    add_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(old_secret.as_bytes())?;
    let add_out = add_child.wait_with_output()?;
    assert!(
        add_out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    let mut rot_child = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .args(["rotate", "stripe_prod", "--from-stdin", "--yes", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    rot_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(new_secret.as_bytes())?;
    let rot_out = rot_child.wait_with_output()?;
    assert!(
        rot_out.status.success(),
        "rotate failed: {}",
        String::from_utf8_lossy(&rot_out.stderr)
    );
    let rot_stdout = String::from_utf8_lossy(&rot_out.stdout);
    let rot_stderr = String::from_utf8_lossy(&rot_out.stderr);
    assert!(!rot_stdout.contains(old_secret) && !rot_stdout.contains(new_secret));
    assert!(!rot_stderr.contains(old_secret) && !rot_stderr.contains(new_secret));
    let rot_json: Value = serde_json::from_str(&rot_stdout)?;
    assert_eq!(rot_json["schema_version"], "1");
    assert_eq!(rot_json["rotated"], true);
    assert_eq!(rot_json["version"], 2);
    assert_eq!(rot_json["allowed_domains"], json!(["api.stripe.com"]));

    // 4. "Did you mean" on mistyped handle & mistyped provider (EN & TR, keeping SMX-E####)
    let typo_handle_tr = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_LANG", "tr")
        .args(["rm", "stripe_prdo"])
        .output()?;
    assert!(!typo_handle_tr.status.success());
    let typo_err = String::from_utf8_lossy(&typo_handle_tr.stderr);
    assert!(
        typo_err.contains("stripe_prod")
            && typo_err.contains("Bunu mu demek istediniz")
            && typo_err.contains("[SMX-E0003]"),
        "expected localized Did-you-mean + SMX-E0003: {typo_err}"
    );

    let typo_run = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_LANG", "en")
        .args(["run", "--env", "KEY=smx:stripe_prdo", "--"])
        .arg(&bin)
        .arg("--version")
        .output()?;
    assert!(!typo_run.status.success());
    assert!(
        typo_run.stdout.is_empty(),
        "the command must not start when its handle is missing"
    );
    let run_err = String::from_utf8_lossy(&typo_run.stderr);
    assert!(
        run_err.contains("--env KEY=smx:stripe_prod") && run_err.contains("[SMX-E0003]"),
        "expected a Did-you-mean for run: {run_err}"
    );

    let typo_prov_en = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_LANG", "en")
        .args(["providers", "show", "strpe"])
        .output()?;
    assert!(!typo_prov_en.status.success());
    let prov_err = String::from_utf8_lossy(&typo_prov_en.stderr);
    assert!(
        prov_err.contains("stripe")
            && prov_err.contains("Did you mean")
            && prov_err.contains("[SMX-E0019]"),
        "expected Did-you-mean provider + SMX-E0019: {prov_err}"
    );

    // 5. Shell completions + dynamic handles & providers
    for shell in ["powershell", "bash", "zsh", "fish"] {
        let comp = Command::new(&bin)
            .env("SEALMUX_HOME", &vault_dir)
            .args(["completions", shell])
            .output()?;
        assert!(comp.status.success(), "completions {shell} failed");
        let text = String::from_utf8_lossy(&comp.stdout);
        assert!(
            text.contains("__complete-dynamic handles")
                && text.contains("__complete-dynamic providers"),
            "completions {shell} missing dynamic hooks:\n{text}"
        );
    }

    let dyn_handles = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .args(["__complete-dynamic", "handles"])
        .output()?;
    assert!(dyn_handles.status.success());
    let handles_text = String::from_utf8_lossy(&dyn_handles.stdout);
    assert!(handles_text.lines().any(|l| l == "stripe_prod"));
    assert!(!handles_text.contains(new_secret));

    let dyn_provs = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .args(["__complete-dynamic", "providers"])
        .output()?;
    assert!(dyn_provs.status.success());
    let provs_text = String::from_utf8_lossy(&dyn_provs.stdout);
    assert!(provs_text.lines().any(|l| l == "stripe"));
    assert!(provs_text.lines().any(|l| l == "google_business"));

    let install_dry = Command::new(&bin)
        .env("SEALMUX_HOME", &vault_dir)
        .env("SEALMUX_TEST_HOME", &home_dir)
        .env("HOME", &home_dir)
        .args([
            "completions",
            "install",
            "--shell",
            "bash",
            "--dry-run",
            "--json",
        ])
        .output()?;
    assert!(install_dry.status.success());
    let install_json: Value = serde_json::from_slice(&install_dry.stdout)?;
    assert_eq!(install_json["schema_version"], "1");
    assert_eq!(install_json["shell"], "bash");
    assert_eq!(install_json["dry_run"], true);

    Ok(())
}

#[test]
fn recovery_kit_of_another_vault_does_not_replace_the_master_key() -> anyhow::Result<()> {
    let bin = locate_sealmux_binary()?;
    let tmp = TempDir::new()?;
    let vault_dir = tmp.path().join("vault");
    let sealmux = |args: &[&str], input: &str| -> anyhow::Result<std::process::Output> {
        let mut child = Command::new(&bin)
            .env("SEALMUX_HOME", &vault_dir)
            .env("SEALMUX_TEST_HOME", tmp.path())
            .env("SEALMUX_LANG", "en")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .expect("stdin is piped")
            .write_all(input.as_bytes())?;
        Ok(child.wait_with_output()?)
    };
    let rotate = ["rotate", "demo", "--from-stdin", "--yes"];
    assert!(
        sealmux(&["init", "--headless", "--no-service", "--no-guided"], "")?
            .status
            .success()
    );
    let add = [
        "add",
        "demo",
        "--kind",
        "api_key",
        "--domains",
        "api.example.com",
        "--from-stdin",
        "--yes",
    ];
    assert!(sealmux(&add, "fake-value-12345")?.status.success());

    let kit = tmp.path().join("foreign.kit");
    let passphrase = "correct horse battery";
    sealmux_core::export_recovery_kit(
        &sealmux_core::MasterKey::generate()?,
        &kit,
        Some(passphrase),
    )?;
    let kit = kit.display().to_string();
    let restore = [
        "recovery",
        "restore",
        &kit,
        "--headless",
        "--key",
        passphrase,
    ];
    let out = sealmux(&restore, "")?;
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("belongs to a different vault"), "{err}");
    assert!(
        sealmux(&rotate, "fake-value-67890")?.status.success(),
        "the vault must stay usable after a refused restore"
    );
    Ok(())
}

#[test]
fn daemon_waits_for_the_previous_process_to_release_its_ports() -> anyhow::Result<()> {
    let bin = locate_sealmux_binary()?;
    let tmp = TempDir::new()?;
    let envs = [
        ("SEALMUX_HOME", tmp.path().join("vault")),
        ("SEALMUX_TEST_HOME", tmp.path().to_path_buf()),
    ];
    let init = Command::new(&bin)
        .envs(envs.clone())
        .args(["init", "--headless", "--no-service", "--no-guided"])
        .stdin(Stdio::null())
        .output()?;
    assert!(init.status.success());

    let old_http = std::net::TcpListener::bind("127.0.0.1:0")?;
    let old_proxy = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = old_http.local_addr()?;
    let mut daemon = Command::new(&bin)
        .envs(envs)
        .args(["daemon", "--headless", "--port", &addr.port().to_string()])
        .args(["--proxy-port", &old_proxy.local_addr()?.port().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    std::thread::sleep(std::time::Duration::from_secs(2));
    drop((old_http, old_proxy));

    let mut reachable = false;
    for _ in 0..100 {
        if daemon.try_wait()?.is_some() {
            break;
        }
        if std::net::TcpStream::connect(addr).is_ok() {
            reachable = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = daemon.kill();
    let _ = daemon.wait();
    assert!(reachable, "the daemon must start once the ports are free");
    Ok(())
}
