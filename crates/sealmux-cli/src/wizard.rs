//! Guided `sealmux add` wizard, `<provider>` shortcut, non-interactive parity, and `sealmux status`.

use std::collections::HashMap;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use sealmux_connectors::{ConnectorRegistry, DiscoveryContext};
use sealmux_core::VaultRepository;
use sealmux_core::models::{
    AuditDecision, AuditQuery, CredentialKind, CredentialPayload, InjectionPolicy, NewAuditEvent,
    NewCredential, SessionStatus, validate_handle_name,
};
use sealmux_policy::{
    Confidence, DlpEngine, DomainPolicy, ProviderRegistry, ProviderSpec, SupportLevel,
    propose_handle, validate_domain_pattern,
};
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::json;

use crate::clipboard::{clear_clipboard, read_clipboard};
use crate::i18n::Localizer;
use crate::paths::{open_vault, resolve_app_data_dir, resolve_home_dir};
use crate::verify::{VerifyOutcome, verify_secret_against_provider};

/// Arguments parsed for `sealmux add`.
#[derive(Debug, Clone)]
pub struct AddCommandArgs {
    /// Optional positional target: either a handle name OR a provider ID shortcut (`github`, `openai`).
    pub target: Option<String>,
    /// Explicit `--handle` override.
    pub handle: Option<String>,
    /// Explicit `--provider` override.
    pub provider: Option<String>,
    /// Explicit `--kind` override (None if user did not pass `--kind`).
    pub kind: Option<String>,
    /// Explicit `--domains` patterns.
    pub domains: Vec<String>,
    /// Read secret from stdin instead of interactive prompt.
    pub from_stdin: bool,
    /// Read secret from clipboard once and offer to clear it.
    pub from_clipboard: bool,
    /// Inline `--secret` flag (discouraged vs interactive/stdin/clipboard).
    pub secret: Option<String>,
    /// Optional username for login/session credentials.
    pub username: Option<String>,
    /// Optional TOTP URI or Base32 secret.
    pub totp: Option<String>,
    /// Tags to attach.
    pub tags: Vec<String>,
    /// Verify the credential against the provider endpoint before completing.
    pub verify: bool,
    /// Skip interactive verification prompt.
    pub no_verify: bool,
    /// Accept detected/default settings without interactive confirmation prompts.
    pub yes: bool,
    /// Explicit opt-in allowing request body placeholder injection (prints security warning).
    pub allow_body_injection: bool,
    /// Emit machine-readable JSON output (zero secrets).
    pub json_mode: bool,
    /// Allow loopback targets during verification (test suites only).
    pub allow_loopback_for_tests: bool,
}

/// Locate the active provider directory for CLI and MCP sessions.
pub fn provider_dir(vault_dir: &Path) -> std::path::PathBuf {
    if let Ok(override_dir) = std::env::var("SEALMUX_PROVIDER_DIR")
        && !override_dir.trim().is_empty()
    {
        return override_dir.trim().into();
    }
    vault_dir.join("providers")
}

/// Load the bundled registry and the active local recipes.
pub fn load_provider_registry(vault_dir: &Path) -> ProviderRegistry {
    let (reg, warnings) = ProviderRegistry::load_with_diagnostics(Some(&provider_dir(vault_dir)));
    emit_registry_warnings(&warnings);
    reg
}

fn emit_registry_warnings(warnings: &[sealmux_policy::ProviderLoadWarning]) {
    for w in warnings {
        match w.line {
            Some(line) => eprintln!(
                "warning: provider YAML {}:{}: {}",
                w.file.display(),
                line,
                w.message
            ),
            None => eprintln!("warning: provider YAML {}: {}", w.file.display(), w.message),
        }
    }
}

/// Entrypoint for `sealmux add`.
pub async fn run_add(vault_dir: &Path, args: AddCommandArgs) -> Result<i32> {
    let registry = load_provider_registry(vault_dir);
    let (vault, _, _) = open_vault(vault_dir, false, false)?;

    if args.allow_body_injection && !args.json_mode {
        eprintln!(
            "WARNING: `--allow-body-injection` is enabled. Agents will be allowed to place this credential inside HTTP request bodies (higher exfiltration risk)."
        );
    }

    if let Some(id) = args.provider.as_deref()
        && registry.get(id).is_none()
    {
        bail!(
            "Unknown provider `{id}`. Find its ID with `sealmux providers search {id}`, or leave out --provider and pass --domains. [SMX-E0019]"
        );
    }

    let provider_shortcut = args.target.as_deref().and_then(|t| registry.get(t));

    // Preserve 100% backward-compatible direct CLI behavior when explicit handle + flags are supplied.
    let is_explicit_legacy = args.kind.is_some()
        || !args.domains.is_empty()
        || args.username.is_some()
        || args.totp.is_some()
        || (args.target.is_some()
            && provider_shortcut.is_none()
            && (args.from_stdin || args.secret.is_some())
            && !args.yes);

    let code = if is_explicit_legacy {
        run_explicit_add(vault.as_ref(), &registry, &args).await?
    } else {
        let stdin_is_tty = io::stdin().is_terminal();
        let stdin = io::stdin();
        let mut reader = io::BufReader::new(stdin.lock());
        let mut stderr = io::stderr();
        let mut stdout = io::stdout();

        run_add_wizard_with_io(
            vault.as_ref(),
            &registry,
            &args,
            stdin_is_tty,
            &mut reader,
            &mut stderr,
            &mut stdout,
        )
        .await?
    };

    if code == 0
        && !args.json_mode
        && vault.list_credentials().map(|c| c.len()).unwrap_or(0) >= 3
        && vault.get_meta_flag("recovery_exported_at")?.is_none()
        && vault.get_meta_flag("backup_reminded_at")?.is_none()
    {
        let loc = Localizer::load(Some(vault_dir));
        println!("\n{}", loc.t("backup.reminder"));
        let now = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1".to_string());
        let _ = vault.set_meta_flag("backup_reminded_at", &now);
    }

    Ok(code)
}

async fn run_explicit_add(
    vault: &dyn VaultRepository,
    registry: &ProviderRegistry,
    args: &AddCommandArgs,
) -> Result<i32> {
    let handle = args
        .handle
        .as_deref()
        .or(args.target.as_deref())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Missing credential handle. Run `sealmux add` for the interactive wizard or pass a handle: `sealmux add <handle> --domains <domain>`."
            )
        })?;
    validate_handle_name(handle)?;

    let kind_str = args.kind.as_deref().unwrap_or("api_key");
    let kind: CredentialKind = kind_str.parse()?;

    let mut normalized_domains = Vec::with_capacity(args.domains.len());
    for d in &args.domains {
        if !d.trim().is_empty() {
            normalized_domains.push(validate_domain_pattern(d)?);
        }
    }

    let raw_input = if args.from_stdin {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        Zeroizing::new(buf.trim().to_string())
    } else if args.from_clipboard {
        let clip = read_clipboard()?;
        let val = Zeroizing::new(clip.expose_secret().trim().to_string());
        let _ = clear_clipboard();
        val
    } else if let Some(ref s) = args.secret {
        Zeroizing::new(s.clone())
    } else if io::stdin().is_terminal() {
        Zeroizing::new(
            rpassword::prompt_password(format!("Secret value for '{handle}' ({kind_str}): "))?
                .trim()
                .to_string(),
        )
    } else {
        eprint!("Secret value for '{handle}' ({kind_str}): ");
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        Zeroizing::new(line.trim().to_string())
    };

    if raw_input.is_empty() {
        bail!("Secret value cannot be empty.");
    }

    let detected_provider = args
        .provider
        .as_deref()
        .and_then(|p| registry.get(p))
        .map(|p| p.id.clone())
        .or_else(|| {
            if kind == CredentialKind::ApiKey && !raw_input.starts_with('{') {
                let sec = SecretString::from(raw_input.as_str().to_owned());
                let res = registry.detect(&sec);
                res.candidates
                    .into_iter()
                    .find(|c| c.confidence == Confidence::High)
                    .map(|c| c.provider_id)
            } else {
                None
            }
        });

    let payload = if raw_input.starts_with('{') {
        let obj: serde_json::Value = serde_json::from_str(&raw_input)
            .context("invalid JSON secret payload supplied to --from-stdin")?;
        CredentialPayload::from_kind_and_json(kind, obj)?
    } else {
        match kind {
            CredentialKind::ApiKey => CredentialPayload::ApiKey {
                value: raw_input.as_str().to_string(),
                header_template: None,
            },
            CredentialKind::TotpSecret => CredentialPayload::TotpSecret {
                totp: raw_input.as_str().to_string(),
            },
            CredentialKind::LoginPassword => CredentialPayload::LoginPassword {
                username: args.username.clone().unwrap_or_default(),
                password: raw_input.as_str().to_string(),
                totp: args.totp.clone(),
                login_url: None,
            },
            CredentialKind::WebSession => CredentialPayload::WebSession {
                login_url: String::new(),
                username: args.username.clone(),
                password: Some(raw_input.as_str().to_string()),
                totp: args.totp.clone(),
                recipe: None,
                keepalive_url: None,
            },
            _ => bail!(
                "for kind '{}', provide structured JSON payload matching `docs/API.md` via --from-stdin",
                kind.as_str()
            ),
        }
    };

    let mut verify_outcome: Option<VerifyOutcome> = None;
    let mut account_label: Option<String> = None;
    if args.verify
        && let Some(ref pid) = detected_provider
        && let Some(spec) = registry.get(pid)
    {
        let dlp = DlpEngine::new();
        let _ = dlp.rebuild_from_vault(vault);
        let policy = DomainPolicy::with_loopback_for_tests(args.allow_loopback_for_tests);
        let outcome = verify_secret_against_provider(
            vault,
            &dlp,
            handle,
            &payload,
            spec,
            &normalized_domains,
            &InjectionPolicy::default(),
            &policy,
            "cli",
        )
        .await?;
        account_label = outcome.identity.clone();
        verify_outcome = Some(outcome);
    }

    let meta = vault.upsert_credential(NewCredential {
        handle: handle.to_string(),
        allowed_domains: normalized_domains,
        injection_policy: InjectionPolicy {
            allow_body_injection: args.allow_body_injection,
            allowed_headers: detected_provider
                .as_deref()
                .and_then(|id| registry.get(id))
                .and_then(ProviderSpec::enrollment_headers),
            allowed_query_params: detected_provider
                .as_deref()
                .and_then(|id| registry.get(id))
                .map(ProviderSpec::enrollment_query_params)
                .unwrap_or_default(),
            ..Default::default()
        },
        tags: args.tags.clone(),
        provider_id: detected_provider,
        account_label,
        payload,
    })?;

    let _ = vault.append_audit(NewAuditEvent {
        agent_name: "cli".to_string(),
        action: "credential_add".to_string(),
        handle: Some(meta.handle.clone()),
        target_host: None,
        decision: AuditDecision::Allow,
        reason: format!("stored {} credential v{}", meta.kind.as_str(), meta.version),
    });

    if args.json_mode {
        println!(
            "{}",
            json!({
                "id": meta.id,
                "handle": meta.handle,
                "kind": meta.kind,
                "allowed_domains": meta.allowed_domains,
                "tags": meta.tags,
                "provider_id": meta.provider_id,
                "account_label": meta.account_label,
                "version": meta.version,
                "created_at": meta.created_at,
                "updated_at": meta.updated_at,
                "verification": verify_outcome,
            })
        );
    } else {
        println!(
            "Saved handle '{}' ({}, version {}, domains={:?})",
            meta.handle,
            meta.kind.as_str(),
            meta.version,
            meta.allowed_domains
        );
        if let Some(v) = verify_outcome {
            println!("  Verify: {}", v.message);
        }
    }

    Ok(0)
}

/// Interactive (or `--yes` non-interactive) guided add wizard testable with custom I/O streams.
pub async fn run_add_wizard_with_io(
    vault: &dyn VaultRepository,
    registry: &ProviderRegistry,
    args: &AddCommandArgs,
    stdin_is_tty: bool,
    reader: &mut dyn BufRead,
    prompt_out: &mut dyn Write,
    stdout: &mut dyn Write,
) -> Result<i32> {
    let existing_creds = vault.list_credentials()?;
    let existing_handles: Vec<String> = existing_creds.iter().map(|c| c.handle.clone()).collect();
    let existing_refs: Vec<&str> = existing_handles.iter().map(String::as_str).collect();

    let fixed_provider: Option<ProviderSpec> = args
        .provider
        .as_deref()
        .and_then(|p| registry.get(p))
        .or_else(|| args.target.as_deref().and_then(|t| registry.get(t)))
        .cloned();

    if let Some(ref p) = fixed_provider
        && !args.json_mode
    {
        let _ = writeln!(prompt_out, "Provider selected: {}", p.display_name);
        if let Some(ref docs) = p.docs_url {
            let _ = writeln!(prompt_out, "  Create or manage keys at: {docs}");
        }
        if let Some(ref basic) = p.basic_auth {
            let _ = writeln!(prompt_out, "  Secret to paste: {}", basic.password_label);
        }
    }

    loop {
        // 1. Read secret from clipboard, stdin, inline, or hidden prompt
        let secret = if args.from_clipboard {
            let clip = read_clipboard()?;
            if args.yes {
                let _ = clear_clipboard();
            } else {
                let ans = prompt_line(
                    prompt_out,
                    reader,
                    "Clear clipboard now so the secret does not stay in clipboard history? [Y/n]: ",
                )?;
                if ans.is_empty()
                    || ans.eq_ignore_ascii_case("y")
                    || ans.eq_ignore_ascii_case("yes")
                {
                    let _ = clear_clipboard();
                }
            }
            clip
        } else if args.from_stdin {
            let mut raw = String::new();
            reader.read_to_string(&mut raw)?;
            let trimmed = Zeroizing::new(raw.trim().to_string());
            if trimmed.is_empty() {
                bail!("No secret read from stdin.");
            }
            SecretString::from(trimmed.as_str().to_owned())
        } else if let Some(ref inline) = args.secret {
            let trimmed = Zeroizing::new(inline.trim().to_string());
            if trimmed.is_empty() {
                bail!("Secret value cannot be empty.");
            }
            SecretString::from(trimmed.as_str().to_owned())
        } else if stdin_is_tty {
            let pasted = rpassword::prompt_password("Paste your secret (input hidden): ")?;
            let trimmed = Zeroizing::new(pasted.trim().to_string());
            if trimmed.is_empty() {
                bail!("No secret entered. Cancelled without saving.");
            }
            SecretString::from(trimmed.as_str().to_owned())
        } else {
            let _ = write!(prompt_out, "Paste your secret (input hidden): ");
            let _ = prompt_out.flush();
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                bail!("No secret entered (EOF). Cancelled without saving.");
            }
            let trimmed = Zeroizing::new(line.trim().to_string());
            if trimmed.is_empty() {
                bail!("No secret entered. Cancelled without saving.");
            }
            SecretString::from(trimmed.as_str().to_owned())
        };

        // 2. Local detection & non-secret entropy/format warning
        let det = registry.detect(&secret);
        if let Some(ref warn) = det.non_secret_warning {
            if args.yes {
                bail!(
                    "{warn} Use an explicit --domains flag if you intentionally want to store this value."
                );
            }
            let _ = writeln!(prompt_out, "Warning: {warn}");
            let proceed = prompt_line(prompt_out, reader, "Continue anyway? [y/N]: ")?;
            if !proceed.eq_ignore_ascii_case("y") && !proceed.eq_ignore_ascii_case("yes") {
                if !args.from_stdin && !args.from_clipboard {
                    let retry =
                        prompt_line(prompt_out, reader, "Paste a different secret? [Y/n]: ")?;
                    if retry.is_empty() || retry.eq_ignore_ascii_case("y") {
                        continue;
                    }
                }
                bail!("Cancelled without modifying the vault.");
            }
        }

        let chosen_provider: Option<ProviderSpec> = if let Some(ref fixed) = fixed_provider {
            Some(fixed.clone())
        } else if det.candidates.len() == 1 && det.candidates[0].confidence == Confidence::High {
            let cand = &det.candidates[0];
            if !args.json_mode {
                let _ = writeln!(
                    prompt_out,
                    "Detected: {} ({})",
                    cand.display_name, cand.reason
                );
            }
            registry.get(&cand.provider_id).cloned()
        } else if !det.candidates.is_empty() {
            if args.yes {
                registry.get(&det.candidates[0].provider_id).cloned()
            } else {
                let _ = writeln!(prompt_out, "Possible provider matches:");
                for (i, c) in det.candidates.iter().enumerate() {
                    let _ = writeln!(
                        prompt_out,
                        "  [{}] {} — {}",
                        i + 1,
                        c.display_name,
                        c.reason
                    );
                }
                let other_idx = det.candidates.len() + 1;
                let _ = writeln!(prompt_out, "  [{other_idx}] Other / custom domain");
                let choice = prompt_line(
                    prompt_out,
                    reader,
                    &format!("Choose provider [1-{other_idx}] [1]: "),
                )?;
                let idx = if choice.is_empty() {
                    1usize
                } else {
                    choice.parse::<usize>().unwrap_or(1)
                };
                if idx >= 1 && idx <= det.candidates.len() {
                    registry.get(&det.candidates[idx - 1].provider_id).cloned()
                } else {
                    None
                }
            }
        } else {
            if args.yes && args.domains.is_empty() {
                bail!(
                    "Could not detect provider automatically. Pass --domains <domain> or omit --yes to use the interactive wizard."
                );
            }
            if !args.json_mode {
                let _ = writeln!(
                    prompt_out,
                    "Could not match a known provider format automatically."
                );
            }
            None
        };

        if let Some(ref spec) = chosen_provider
            && spec.support == SupportLevel::Unsupported
            && !args.json_mode
        {
            let _ = writeln!(
                prompt_out,
                "Note: SealMux cannot inject {} credentials into requests ({}). The secret can still be stored for `sealmux run --env`.",
                spec.display_name,
                spec.limitations.join(" ")
            );
        }

        // Determine default domains
        let default_domains: Vec<String> = if !args.domains.is_empty() {
            args.domains
                .iter()
                .filter(|d| !d.trim().is_empty())
                .map(|d| validate_domain_pattern(d))
                .collect::<std::result::Result<Vec<_>, _>>()?
        } else if let Some(ref spec) = chosen_provider {
            let mut domains = spec.allowed_domains.clone();
            if !spec.domain_templates.is_empty() {
                if args.yes {
                    if domains.is_empty() {
                        bail!(
                            "{} hosts are per tenant ({}). Pass --domains with your exact host.",
                            spec.display_name,
                            spec.domain_templates
                                .iter()
                                .map(|t| t.template.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                    }
                } else {
                    for host in
                        prompt_template_domains(prompt_out, reader, spec, domains.is_empty())?
                    {
                        if !domains.contains(&host) {
                            domains.push(host);
                        }
                    }
                }
            }
            domains
        } else {
            Vec::new()
        };

        let final_domains = if args.yes {
            default_domains
        } else if default_domains.is_empty() {
            prompt_required_domains(prompt_out, reader)?
        } else {
            let display = default_domains.join(", ");
            let input = prompt_line(
                prompt_out,
                reader,
                &format!("Allowed domain(s) [{display}]: "),
            )?;
            if input.is_empty() {
                default_domains
            } else {
                parse_and_validate_domains(&input)?
            }
        };

        // Determine proposed handle
        let explicit_non_provider_target = args
            .handle
            .as_deref()
            .or_else(|| args.target.as_deref().filter(|t| registry.get(t).is_none()));
        let raw_base_handle = if let Some(h) = explicit_non_provider_target {
            h.to_string()
        } else if let Some(ref spec) = chosen_provider {
            spec.base_handle()
        } else if let Some(first_dom) = final_domains.first() {
            format!("{}_key", first_dom.trim_start_matches("*."))
        } else {
            "custom_secret".to_string()
        };

        let proposed_handle = if explicit_non_provider_target.is_some() {
            validate_handle_name(&raw_base_handle)?;
            raw_base_handle
        } else {
            propose_handle(&raw_base_handle, &existing_refs)
        };

        let final_handle = if args.yes {
            proposed_handle
        } else {
            loop {
                let ans = prompt_line(
                    prompt_out,
                    reader,
                    &format!("Handle name [{proposed_handle}]: "),
                )?;
                let candidate = if ans.is_empty() {
                    proposed_handle.clone()
                } else {
                    ans
                };
                match validate_handle_name(&candidate) {
                    Ok(()) => break candidate,
                    Err(err) => {
                        let _ = writeln!(prompt_out, "Invalid handle: {err}");
                    }
                }
            }
        };

        let cleaned_secret = Zeroizing::new(secret.expose_secret().trim().to_string());
        let payload = build_provider_payload(
            prompt_out,
            reader,
            args,
            chosen_provider.as_ref(),
            cleaned_secret.as_str(),
        )?;

        // 3. Optional live verification
        let mut verify_outcome: Option<VerifyOutcome> = None;
        let mut account_label: Option<String> = None;

        if let Some(ref spec) = chosen_provider
            && spec.verify.is_some()
            && !args.no_verify
        {
            let should_verify = if args.verify {
                true
            } else if args.yes {
                false
            } else {
                let ans = prompt_line(
                    prompt_out,
                    reader,
                    &format!("Verify key with {} now? [Y/n]: ", spec.display_name),
                )?;
                ans.is_empty() || ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes")
            };

            if should_verify {
                let dlp = DlpEngine::new();
                let _ = dlp.rebuild_from_vault(vault);
                let policy = DomainPolicy::with_loopback_for_tests(args.allow_loopback_for_tests);
                let outcome = verify_secret_against_provider(
                    vault,
                    &dlp,
                    &final_handle,
                    &payload,
                    spec,
                    &final_domains,
                    &InjectionPolicy::default(),
                    &policy,
                    "cli",
                )
                .await?;

                if !args.json_mode {
                    let _ = writeln!(prompt_out, "  {}", outcome.message);
                }

                if outcome.verified {
                    account_label = outcome.identity.clone();
                    verify_outcome = Some(outcome);
                } else if !outcome.skipped {
                    if args.yes {
                        bail!("Credential verification failed: {}", outcome.message);
                    }
                    let decision = prompt_line(
                        prompt_out,
                        reader,
                        "Choose [r]etry key, [s]ave anyway, or [c]ancel [s]: ",
                    )?;
                    if decision.eq_ignore_ascii_case("r") || decision.eq_ignore_ascii_case("retry")
                    {
                        continue;
                    }
                    if decision.eq_ignore_ascii_case("c") || decision.eq_ignore_ascii_case("cancel")
                    {
                        bail!("Cancelled without saving credential.");
                    }
                    verify_outcome = Some(outcome);
                }
            }
        }

        // 4. Save credential & emit copy-ready instructions
        let meta = vault.upsert_credential(NewCredential {
            handle: final_handle.clone(),
            allowed_domains: final_domains,
            injection_policy: InjectionPolicy {
                allow_body_injection: args.allow_body_injection,
                allowed_headers: chosen_provider
                    .as_ref()
                    .and_then(ProviderSpec::enrollment_headers),
                allowed_query_params: chosen_provider
                    .as_ref()
                    .map(ProviderSpec::enrollment_query_params)
                    .unwrap_or_default(),
                ..Default::default()
            },
            tags: args.tags.clone(),
            provider_id: chosen_provider.as_ref().map(|p| p.id.clone()),
            account_label,
            payload,
        })?;

        let _ = vault.append_audit(NewAuditEvent {
            agent_name: "cli".to_string(),
            action: "credential_add".to_string(),
            handle: Some(meta.handle.clone()),
            target_host: None,
            decision: AuditDecision::Allow,
            reason: format!("stored {} credential v{}", meta.kind.as_str(), meta.version),
        });

        let placeholder = format!("{{{{smx:{}}}}}", meta.handle);
        if args.json_mode {
            let payload_json = json!({
                "id": meta.id,
                "handle": meta.handle,
                "kind": meta.kind,
                "provider_id": meta.provider_id,
                "account_label": meta.account_label,
                "allowed_domains": meta.allowed_domains,
                "tags": meta.tags,
                "version": meta.version,
                "placeholder": placeholder,
                "verification": verify_outcome,
            });
            writeln!(stdout, "{}", serde_json::to_string_pretty(&payload_json)?)?;
        } else {
            writeln!(
                stdout,
                "Saved handle '{}' (provider={}, domains={})",
                meta.handle,
                meta.provider_id.as_deref().unwrap_or("custom"),
                meta.allowed_domains.join(", ")
            )?;
            writeln!(stdout, "  Placeholder : {placeholder}")?;
            writeln!(stdout, "  Verify later: sealmux test {}", meta.handle)?;
            let env_var = chosen_provider
                .as_ref()
                .map(|spec| spec.primary_env_var())
                .unwrap_or_else(|| "<ENV_VAR>".to_string());
            writeln!(
                stdout,
                "  Run command : sealmux run --env {env_var}=smx:{} -- <your-command>",
                meta.handle
            )?;
        }

        return Ok(0);
    }
}

/// Build the stored payload for a provider: `login_password` recipes with `basic_auth` pair the
/// pasted secret (the Basic password) with a documented fixed username or a prompted one.
fn build_provider_payload(
    out: &mut dyn Write,
    reader: &mut dyn BufRead,
    args: &AddCommandArgs,
    spec: Option<&ProviderSpec>,
    secret: &str,
) -> Result<CredentialPayload> {
    let Some(basic) = spec
        .filter(|s| s.kind == CredentialKind::LoginPassword)
        .and_then(|s| s.basic_auth.as_ref())
    else {
        return Ok(CredentialPayload::ApiKey {
            value: secret.to_string(),
            header_template: None,
        });
    };
    let username = if let Some(fixed) = &basic.fixed_username {
        fixed.clone()
    } else if let Some(user) = args.username.as_deref().filter(|u| !u.trim().is_empty()) {
        user.trim().to_string()
    } else if args.yes {
        bail!(
            "This provider uses HTTP Basic auth: pass --username <{}>.",
            basic.username_label
        );
    } else {
        let user = prompt_line(out, reader, &format!("{}: ", basic.username_label))?;
        if user.is_empty() {
            bail!(
                "{} is required. Cancelled without saving.",
                basic.username_label
            );
        }
        user
    };
    if username.contains(':') {
        bail!("HTTP Basic usernames cannot contain ':'.");
    }
    Ok(CredentialPayload::LoginPassword {
        username,
        password: secret.to_string(),
        totp: None,
        login_url: None,
    })
}

/// Ask for tenant identifiers and resolve the provider's domain templates into exact hosts.
/// Each answer must be a single DNS label, so it can never widen the Domain-Lock.
fn prompt_template_domains(
    out: &mut dyn Write,
    reader: &mut dyn BufRead,
    spec: &ProviderSpec,
    required: bool,
) -> Result<Vec<String>> {
    let mut values: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut hosts = Vec::new();
    for tpl in &spec.domain_templates {
        let _ = writeln!(
            out,
            "{} (host pattern {}, e.g. {})",
            tpl.prompt, tpl.template, tpl.example
        );
        for var in tpl.variables() {
            if values.contains_key(var) {
                continue;
            }
            let suffix = if required {
                ""
            } else {
                " (leave empty to skip)"
            };
            let answer = prompt_line(out, reader, &format!("  <{var}>{suffix}: "))?;
            if answer.is_empty() {
                if required {
                    bail!(
                        "<{var}> is required to build the {} host.",
                        spec.display_name
                    );
                }
                return Ok(hosts);
            }
            values.insert(var.to_string(), answer);
        }
        let host = tpl.resolve(&values).map_err(|e| anyhow::anyhow!(e))?;
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    Ok(hosts)
}

fn prompt_line(out: &mut dyn Write, reader: &mut dyn BufRead, prompt: &str) -> Result<String> {
    write!(out, "{prompt}")?;
    out.flush()?;
    let mut line = String::new();
    let _ = reader.read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn prompt_required_domains(out: &mut dyn Write, reader: &mut dyn BufRead) -> Result<Vec<String>> {
    loop {
        let input = prompt_line(
            out,
            reader,
            "Target domain(s) to lock this key to (e.g. api.example.com): ",
        )?;
        if input.is_empty() {
            writeln!(
                out,
                "Please enter at least one allowed hostname or wildcard (e.g. api.example.com)."
            )?;
            continue;
        }
        match parse_and_validate_domains(&input) {
            Ok(domains) => return Ok(domains),
            Err(err) => writeln!(out, "Invalid domain pattern: {err}")?,
        }
    }
}

fn parse_and_validate_domains(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            out.push(validate_domain_pattern(trimmed)?);
        }
    }
    if out.is_empty() {
        bail!("at least one valid domain pattern is required");
    }
    Ok(out)
}

/// Complete single-screen status view returned by `sealmux status`.
#[derive(Debug, Clone, Serialize)]
pub struct StatusReport {
    pub daemon_reachable: bool,
    pub daemon_url: String,
    pub kill_switch_active: bool,
    pub vault_dir: String,
    pub storage_cipher_mode: String,
    pub unsealer: String,
    pub vault_integrity_ok: bool,
    pub audit_entries: usize,
    pub detected_agents: usize,
    pub connected_agents: usize,
    pub agent_names: Vec<String>,
    pub credentials: Vec<CredentialStatusRow>,
}

/// Per-credential row rendered by `sealmux status`.
#[derive(Debug, Clone, Serialize)]
pub struct CredentialStatusRow {
    pub handle: String,
    pub kind: CredentialKind,
    pub provider_id: Option<String>,
    pub account_label: Option<String>,
    pub allowed_domains: Vec<String>,
    pub last_used_at: Option<String>,
    pub health: String,
}

/// Gather and optionally print `sealmux status`.
pub async fn run_status(
    vault_dir: &Path,
    port: u16,
    proxy_port: u16,
    json_mode: bool,
) -> Result<i32> {
    let (vault, unsealer, _) = open_vault(vault_dir, false, false)?;
    let vault_integrity_ok = vault.check_integrity()?;
    let kill_switch_active = vault.get_kill_switch()?;
    let creds = vault.list_credentials()?;
    let sessions = vault.list_sessions()?;
    let (_, audit_entries) = vault.query_audit(&AuditQuery {
        limit: 1,
        ..Default::default()
    })?;
    let (recent_audits, _) = vault.query_audit(&AuditQuery {
        limit: 500,
        ..Default::default()
    })?;

    let mut last_use_by_handle: HashMap<String, String> = HashMap::new();
    for entry in recent_audits {
        if let Some(h) = entry.handle
            && entry.action != "credential_add"
            && !last_use_by_handle.contains_key(&h)
        {
            last_use_by_handle.insert(h, entry.timestamp);
        }
    }

    let mut session_status_by_id: HashMap<String, SessionStatus> = HashMap::new();
    for (_h, _k, sess) in sessions {
        session_status_by_id.insert(sess.credential_id, sess.status);
    }

    let credentials: Vec<CredentialStatusRow> = creds
        .into_iter()
        .map(|meta| {
            let health = match session_status_by_id.get(&meta.id) {
                Some(SessionStatus::Active) => "active".to_string(),
                Some(SessionStatus::Refreshing) | Some(SessionStatus::Healing) => {
                    "refreshing".to_string()
                }
                Some(SessionStatus::Expired) => "expired".to_string(),
                Some(SessionStatus::NeedsHuman) => "needs_login".to_string(),
                None if meta.allowed_domains.is_empty() => "no_domain_lock".to_string(),
                None => "ready".to_string(),
            };
            let last_used_at = last_use_by_handle.get(&meta.handle).cloned();
            CredentialStatusRow {
                handle: meta.handle,
                kind: meta.kind,
                provider_id: meta.provider_id,
                account_label: meta.account_label,
                allowed_domains: meta.allowed_domains,
                last_used_at,
                health,
            }
        })
        .collect();

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let daemon_url = format!("http://127.0.0.1:{port}");
    let daemon_reachable = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(500))
        .build()
    {
        Ok(client) => client
            .get(format!("{daemon_url}/api/v1/session"))
            .send()
            .await
            .is_ok(),
        Err(_) => false,
    };

    let discovery_ctx = DiscoveryContext {
        home_dir: resolve_home_dir(),
        app_data_dir: resolve_app_data_dir(),
        project_dir: None,
        mcp_url: format!("{daemon_url}/mcp"),
        proxy_url: format!("http://127.0.0.1:{proxy_port}"),
        ca_path: vault_dir.join("ca").join("sealmux-root-ca.pem"),
        binary_path: std::env::current_exe().unwrap_or_else(|_| vault_dir.join("sealmux")),
    };
    let connectors = ConnectorRegistry::new();
    let agent_statuses = connectors.discover_all(&discovery_ctx, Some(vault.as_ref()));
    let detected_agents = agent_statuses.iter().filter(|s| s.detected).count();
    let connected_agents = agent_statuses.iter().filter(|s| s.connected).count();
    let agent_names = agent_statuses
        .into_iter()
        .filter(|s| s.connected)
        .map(|s| s.name)
        .collect::<Vec<_>>();

    let report = StatusReport {
        daemon_reachable,
        daemon_url: daemon_url.clone(),
        kill_switch_active,
        vault_dir: vault_dir.display().to_string(),
        storage_cipher_mode: vault.storage_cipher_mode().to_string(),
        unsealer: unsealer.name().to_string(),
        vault_integrity_ok,
        audit_entries,
        detected_agents,
        connected_agents,
        agent_names,
        credentials,
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("SealMux Status");
        println!(
            "  Daemon     : {} ({})",
            if report.daemon_reachable {
                "RUNNING"
            } else {
                "STOPPED — start with `sealmux daemon` or `sealmux doctor --fix`"
            },
            report.daemon_url
        );
        println!(
            "  Kill-Switch: {}",
            if report.kill_switch_active {
                "ACTIVE (blocked — run `sealmux resume` to restore)"
            } else {
                "OFF"
            }
        );
        println!(
            "  Vault      : {} (integrity={}, cipher={}, unsealer={}, audit_entries={})",
            report.vault_dir,
            if report.vault_integrity_ok {
                "ok"
            } else {
                "FAILED"
            },
            report.storage_cipher_mode,
            report.unsealer,
            report.audit_entries
        );
        println!(
            "  Agents     : {}/{} connected{}",
            report.connected_agents,
            report.detected_agents,
            if report.agent_names.is_empty() {
                String::new()
            } else {
                format!(" ({})", report.agent_names.join(", "))
            }
        );
        println!("  Credentials: {}", report.credentials.len());
        if report.credentials.is_empty() {
            println!("    (none — run `sealmux add` to store your first key)");
        } else {
            for row in &report.credentials {
                let acct = row
                    .account_label
                    .as_deref()
                    .map(|a| format!(" ({a})"))
                    .unwrap_or_default();
                let provider = row.provider_id.as_deref().unwrap_or("-");
                let domains = if row.allowed_domains.is_empty() {
                    "-".to_string()
                } else {
                    row.allowed_domains.join(",")
                };
                let last_use = row.last_used_at.as_deref().unwrap_or("never");
                println!(
                    "    - {}{}  [{}]  provider={}  domains={}  last_use={}  health={}",
                    row.handle,
                    acct,
                    row.kind.as_str(),
                    provider,
                    domains,
                    last_use,
                    row.health
                );
            }
        }
    }

    Ok(0)
}
