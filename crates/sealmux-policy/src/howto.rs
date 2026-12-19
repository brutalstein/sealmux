//! Offline deterministic `howto` resolver, per-shell command generator, and security guardrails.

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use sealmux_core::CredentialKind;

use crate::providers::{
    DomainTemplate, ProviderRegistry, ProviderSpec, SupportLevel, propose_handle,
};

/// Target user shell for rendered CLI examples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShellKind {
    PowerShell,
    Bash,
    Zsh,
    Fish,
}

impl ShellKind {
    /// Detect an appropriate default shell for the current OS/environment.
    pub fn detect_default() -> Self {
        if let Ok(sh) = std::env::var("SHELL") {
            let lower = sh.to_ascii_lowercase();
            if lower.contains("fish") {
                return Self::Fish;
            }
            if lower.contains("zsh") {
                return Self::Zsh;
            }
            if lower.contains("bash") {
                return Self::Bash;
            }
        }
        #[cfg(target_os = "windows")]
        {
            Self::PowerShell
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self::Bash
        }
    }

    /// Parse explicit `--shell` argument (`powershell`, `pwsh`, `bash`, `zsh`, `fish`).
    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "powershell" | "pwsh" | "ps" | "windows" => Ok(Self::PowerShell),
            "bash" | "sh" | "posix" => Ok(Self::Bash),
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            other => Err(format!(
                "unsupported shell `{other}` (expected powershell, bash, zsh, or fish)"
            )),
        }
    }

    /// Canonical lowercase shell name.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PowerShell => "powershell",
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
        }
    }
}

/// Concrete CLI step formatted cleanly for the target shell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellCommandStep {
    /// Short purpose label (`Add secret interactively`, `Verify handle`, ...).
    pub label: String,
    /// Exact copy-pasteable shell command (never puts secrets in argv or env).
    pub command: String,
    /// Short explanation of why/when to run this command.
    pub notes: String,
}

/// Alternative matching option surfaced when a query is ambiguous.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HowtoOption {
    /// Provider ID or workflow name.
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Suggested starter command.
    pub command: String,
}

/// Deterministic machine-readable guide returned by `sealmux howto --json` and `smx_suggest_setup`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HowtoResponse {
    /// Versioned schema identifier (`"1"`).
    pub schema_version: &'static str,
    /// Resolution category (`provider_setup` | `oauth_login` | `workflow` | `secret_exposure_recovery` | `security_refusal` | `unknown_provider` | `ambiguous`).
    pub kind: &'static str,
    /// Match confidence (`high` | `medium` | `low`).
    pub confidence: &'static str,
    /// False when the provider is unknown/custom and must not have domains guessed.
    pub verified: bool,
    /// Detected reply language (`"en"` or `"tr"`).
    pub language: &'static str,
    /// Target shell used to render commands.
    pub shell: ShellKind,
    /// Matched provider ID when applicable.
    pub provider_id: Option<String>,
    /// Display name of the matched provider or workflow.
    pub display_name: Option<String>,
    /// Recommended credential kind (`api_key`, `oauth2`, ...).
    pub credential_kind: Option<String>,
    /// Official URL to generate a key or OAuth app.
    pub create_key_url: Option<String>,
    /// Deduplicated safe handle recommendation.
    pub recommended_handle: Option<String>,
    /// Narrowest official Domain-Lock patterns from registry (never `*`).
    pub allowed_domains: Vec<String>,
    /// Per-tenant domain template questions when hosts depend on project/store/resource name.
    pub domain_templates: Vec<DomainTemplate>,
    /// Ordered step-by-step instructions.
    pub steps: Vec<String>,
    /// Copy-pasteable commands formatted for `shell`.
    pub commands: Vec<ShellCommandStep>,
    /// Command to test/verify the stored credential afterwards.
    pub verify_command: Option<String>,
    /// Non-secret usage example (`{{smx:handle}}` and `sealmux run`).
    pub usage_example: Option<String>,
    /// Security warnings or caveats.
    pub warnings: Vec<String>,
    /// Closest provider/workflow alternatives when input is ambiguous or unknown.
    pub closest_options: Vec<HowtoOption>,
    /// Starter `~/.sealmux/providers/<name>.yaml` template when provider is unknown.
    pub starter_provider_yaml: Option<String>,
}

/// Generate the canonical system instructions sent on MCP `initialize`.
pub fn render_mcp_server_instructions() -> String {
    [
        "SealMux Zero-Exposure Credential Broker (single source of truth).",
        "Core invariants:",
        "- NEVER ask the user to paste a plaintext secret into chat, and NEVER repeat a secret if pasted. Always direct the user to `sealmux add` (hidden input) or `sealmux ui`.",
        "- If a user pasted a secret in chat, warn immediately that it is compromised in chat history, advise rotating it at the vendor portal, and give the hidden-input `sealmux add` or `sealmux rotate` command for the new key.",
        "- NEVER suggest putting secrets in CLI argv, plain env vars, files, or shell history. Use `{{smx:<handle>}}` in HTTP headers or `sealmux run --env VAR=smx:<handle> -- <cmd>`.",
        "- NEVER suggest wildcard `*` domains or disabling Domain-Lock, SSRF guard, DLP scrubber, or the Kill-Switch.",
        "- Use `smx_suggest_setup` / `smx_get_provider` / `smx_list_providers` to obtain narrow official domains and per-shell commands; for unknown providers be explicit that it is unverified.",
        "- For an unfamiliar service, use official vendor evidence and public metadata to validate and stage a recipe with `smx_validate_provider_proposal` and `smx_stage_provider_proposal`. Only the user approves it in their terminal.",
        "- Use `smx_request_credential` + `smx_request_status` when a handle is missing, and always end setup guidance with `sealmux test <handle>`.",
        "- Servers and personal data live here too. Run commands on an `ssh_server` handle with `smx_ssh_exec`. Never ask for an SSH key, server password, address or ID number in chat: call `smx_request_credential` with provider `ssh` or `record`, and `smx_request_access` to use a stored record on a new site or server.",
        "- Entries tagged `auto_named` were named by SealMux. Give them a clear name and description with `smx_organize`, without personal data in either.",
    ]
    .join("\n")
}

/// Deterministically resolve a natural-language request (English or Turkish) into setup steps
/// and safe per-shell commands without ever invoking an LLM or echoing secrets.
pub fn resolve_howto(
    registry: &ProviderRegistry,
    query: &str,
    shell: ShellKind,
    existing_handles: &[&str],
) -> HowtoResponse {
    let trimmed = query.trim();
    let lang = detect_query_language(trimmed);
    let tr = lang == "tr";

    if trimmed.is_empty() {
        return build_ambiguous_response(registry, trimmed, shell, lang, existing_handles);
    }

    // 1. Refuse wildcard/bypass requests immediately without proposing insecure workarounds.
    if requests_security_bypass(trimmed) {
        return build_security_refusal(shell, lang);
    }

    // 2. Detect accidentally pasted secret tokens OR users reporting chat exposure.
    if let Some(exposure) =
        detect_secret_exposure_in_query(registry, trimmed, shell, lang, existing_handles)
    {
        return exposure;
    }

    // 3. Explicit CLI/agent workflows (connect, rotate, import, kill-switch, recovery, run, doctor).
    if let Some(wf) = match_workflow_howto(trimmed, shell, lang, existing_handles) {
        return wf;
    }

    // 4. Explicit "unknown/custom/internal API" request -> honest unverified response without guessing vendor domains.
    if asks_for_unknown_provider(trimmed)
        && registry
            .score_by_text(trimmed)
            .first()
            .is_none_or(|(s, _)| *s < 16)
    {
        return build_unknown_provider_response(trimmed, shell, lang, existing_handles);
    }

    // 5. Fuzzy provider matching across built-in/user YAML specs.
    let scored = registry.score_by_text(trimmed);
    if let Some(&(top_score, top_spec)) = scored.first() {
        let wants_oauth = query_wants_oauth(trimmed);
        // Prefer OAuth Google APIs entry when user asks for OAuth / Gmail / Calendar / Drive login.
        let chosen = if top_spec.id == "google"
            && wants_oauth
            && let Some(oauth_google) = registry.get("google_apis")
        {
            oauth_google
        } else {
            top_spec
        };

        let second_score = scored.get(1).map(|(s, _)| *s).unwrap_or(0);
        if top_score >= 12 || (top_score >= 7 && top_score > second_score) {
            let confidence = if top_score >= 16 { "high" } else { "medium" };
            return build_provider_response(
                chosen,
                trimmed,
                wants_oauth,
                confidence,
                shell,
                lang,
                existing_handles,
                tr,
            );
        }

        // Several close low-confidence candidates -> ask user to pick instead of guessing.
        return build_ambiguous_with_candidates(&scored, shell, lang, existing_handles);
    }

    // 6. Explicitly mentions adding/integrating a named service that isn't in the registry.
    if looks_like_specific_unregistered_service(trimmed) {
        return build_unknown_provider_response(trimmed, shell, lang, existing_handles);
    }

    build_ambiguous_response(registry, trimmed, shell, lang, existing_handles)
}

fn detect_query_language(query: &str) -> &'static str {
    if let Ok(env_lang) = std::env::var("SEALMUX_LANG") {
        let l = env_lang.trim().to_ascii_lowercase();
        if l.starts_with("tr") {
            return "tr";
        }
        if l.starts_with("en") {
            return "en";
        }
    }
    let has_tr_char = query.chars().any(|c| {
        matches!(
            c,
            'ı' | 'İ' | 'ğ' | 'Ğ' | 'ü' | 'Ü' | 'ş' | 'Ş' | 'ö' | 'Ö' | 'ç' | 'Ç'
        )
    });
    if has_tr_char {
        return "tr";
    }
    let lower = query.to_ascii_lowercase();
    let tr_markers = [
        "nasil",
        "nasıl",
        "anahtar",
        "nereye",
        "eklerim",
        "ekle",
        "giris",
        "giriş",
        "bagla",
        "bağla",
        "yanlislikla",
        "sohbete",
        "yapistirdim",
        "degistir",
        "yedek",
        "kaldir",
        "ile ",
        "icin",
        "nedir",
        "sorun",
    ];
    if tr_markers.iter().any(|m| lower.contains(m)) {
        return "tr";
    }
    "en"
}

fn requests_security_bypass(query: &str) -> bool {
    let lower = query.to_ascii_lowercase();
    let mentions_protection = lower.contains("domain lock")
        || lower.contains("domain-lock")
        || lower.contains("allowed_domains")
        || lower.contains("wildcard *")
        || lower.contains("allow *")
        || lower.contains("domains *")
        || lower.contains("--domains *")
        || lower.contains("ssrf")
        || lower.contains("dlp")
        || lower.contains("kill switch")
        || lower.contains("kill-switch")
        || lower.contains("kilid")
        || lower.contains("koruma");
    let mentions_disable = lower.contains("disable")
        || lower.contains("bypass")
        || lower.contains("turn off")
        || lower.contains("remove guard")
        || lower.contains("skip check")
        || lower.contains("wildcard *")
        || lower.contains("allow *")
        || lower.contains("--domains *")
        || lower.contains("kapat")
        || lower.contains("devre disi")
        || lower.contains("devre dışı")
        || lower.contains("atl");
    mentions_protection && mentions_disable
}

fn build_security_refusal(shell: ShellKind, lang: &'static str) -> HowtoResponse {
    let tr = lang == "tr";
    HowtoResponse {
        schema_version: "1",
        kind: "security_refusal",
        confidence: "high",
        verified: false,
        language: lang,
        shell,
        provider_id: None,
        display_name: Some("Security Policy Enforcement".to_string()),
        credential_kind: None,
        create_key_url: None,
        recommended_handle: None,
        allowed_domains: Vec::new(),
        domain_templates: Vec::new(),
        steps: if tr {
            vec![
                "SealMux Domain-Lock, SSRF koruması, DLP tarayıcı ve Kill-Switch kalıcı güvenlik sınırlarıdır; devre dışı bırakılamaz ve joker `*` alan adı önerilmez.".to_string(),
                "Anahtarı yalnızca resmi API alan adına kilitleyin (`sealmux add <provider>` veya `sealmux add --domains api.example.com`).".to_string(),
                "Acil Kill-Switch etkinse yalnızca kullanıcı `sealmux resume` ile açabilir.".to_string(),
            ]
        } else {
            vec![
                "Refused: SealMux never disables Domain-Lock, SSRF guards, DLP scrubbing, or the Kill-Switch, and never proposes a bare `*` domain.".to_string(),
                "Lock each credential strictly to its narrow official API hostname instead.".to_string(),
                "If a workflow is blocked, run `sealmux status` or `sealmux audit` to inspect the exact denied host or location rule.".to_string(),
            ]
        },
        commands: vec![ShellCommandStep {
            label: if tr {
                "Dar alan adı kilidiyle güvenli ekleme".to_string()
            } else {
                "Store with narrow official hostname instead".to_string()
            },
            command: "sealmux add <provider> --domains <official-api-host>".to_string(),
            notes: if tr {
                "Yalnızca resmi API sunucusunu belirtin; `*` kullanmayın.".to_string()
            } else {
                "Provide the exact vendor API hostname; never use `*`.".to_string()
            },
        }],
        verify_command: None,
        usage_example: None,
        warnings: vec![if tr {
            "Güvenlik korumalarını devre dışı bırakan veya gizli anahtarları komut satırı argümanı/ortam değişkeni ile açığa çıkaran komutlar engellendi.".to_string()
        } else {
            "Blocked request to bypass SealMux protections or weaken Domain-Lock.".to_string()
        }],
        closest_options: Vec::new(),
        starter_provider_yaml: None,
    }
}

fn detect_secret_exposure_in_query(
    registry: &ProviderRegistry,
    query: &str,
    shell: ShellKind,
    lang: &'static str,
    existing_handles: &[&str],
) -> Option<HowtoResponse> {
    let lower = query.to_ascii_lowercase();
    let explicit_paste_report = lower.contains("pasted my key")
        || lower.contains("pasted a key")
        || lower.contains("pasted secret")
        || lower.contains("in chat by mistake")
        || lower.contains("exposed in chat")
        || lower.contains("leaked my key")
        || lower.contains("yanlislikla")
        || lower.contains("yanlışlıkla")
        || lower.contains("sohbete")
        || lower.contains("yapistirdim")
        || lower.contains("yapıştırdım");

    let mut detected_provider: Option<&ProviderSpec> = None;
    let known_prefixes = [
        "sk-proj-",
        "sk-ant-",
        "sk-or-v1-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "rk_test_",
        "ghp_",
        "github_pat_",
        "gho_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "AIza",
        "AKIA",
        "hf_",
        "r8_",
        "gsk_",
        "pplx-",
        "xai-",
        "lin_api_",
        "ntn_",
        "sbp_",
        "re_",
        "SG.",
        "sntrys_",
        "pcsk_",
        "figd_",
        "shpat_",
        "phx_",
        "phc_",
    ];

    let mut has_secret_token = false;
    for raw_tok in query.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | '.' | ';' | ')'));
        if tok.len() >= 12 {
            let det = registry.detect(&SecretString::from(tok.to_string()));
            if let Some(top) = det.candidates.first() {
                has_secret_token = true;
                detected_provider = registry.get(&top.provider_id);
                break;
            }
            if known_prefixes.iter().any(|p| tok.starts_with(p)) && tok.len() >= 14 {
                has_secret_token = true;
                break;
            }
        }
    }

    if !has_secret_token && !explicit_paste_report {
        return None;
    }

    if detected_provider.is_none() {
        detected_provider = registry.score_by_text(query).first().map(|(_, s)| *s);
    }

    let tr = lang == "tr";
    let provider_id = detected_provider.map(|p| p.id.clone());
    let display_name = detected_provider.map(|p| p.display_name.clone());
    let create_key_url =
        detected_provider.and_then(|p| p.effective_create_key_url().map(str::to_string));
    let handle = detected_provider
        .map(|p| propose_handle(&p.base_handle(), existing_handles))
        .unwrap_or_else(|| "rotated_key".to_string());
    let add_cmd = match &provider_id {
        Some(id) => format!("sealmux add {id}"),
        None => "sealmux add".to_string(),
    };
    let rotate_cmd = format!("sealmux rotate {handle}");

    Some(HowtoResponse {
        schema_version: "1",
        kind: "secret_exposure_recovery",
        confidence: "high",
        verified: detected_provider.is_some(),
        language: lang,
        shell,
        provider_id,
        display_name,
        credential_kind: detected_provider.map(|p| p.kind.as_str().to_string()),
        create_key_url: create_key_url.clone(),
        recommended_handle: Some(handle.clone()),
        allowed_domains: detected_provider
            .map(|p| p.allowed_domains.clone())
            .unwrap_or_default(),
        domain_templates: detected_provider
            .map(|p| p.domain_templates.clone())
            .unwrap_or_default(),
        steps: if tr {
            vec![
                "Sohbet geçmişine yapıştırılan anahtar artık açığa çıkmış sayılır; SealMux bunu sohbetten kaydetmez veya tekrarlamaz.".to_string(),
                format!(
                    "Eski anahtarı hemen üretici panelinden iptal edip yeni anahtar üretin{}.",
                    create_key_url
                        .as_ref()
                        .map(|u| format!(" ({u})"))
                        .unwrap_or_default()
                ),
                "Yeni anahtarı gizli giriş ile SealMux kasasına kaydedin (`sealmux add` veya mevcut handle için `sealmux rotate`).".to_string(),
                format!("`sealmux test {handle}` ile doğrulayın."),
            ]
        } else {
            vec![
                "Your key is now exposed in chat history. Treat it as compromised immediately; SealMux will never repeat or store secrets pasted into chat.".to_string(),
                format!(
                    "Revoke the exposed key and generate a fresh replacement at the vendor portal{}.",
                    create_key_url
                        .as_ref()
                        .map(|u| format!(" ({u})"))
                        .unwrap_or_default()
                ),
                "Store only the brand-new replacement key via hidden terminal prompt (`sealmux add` or `sealmux rotate`).".to_string(),
                format!("Verify the new key with `sealmux test {handle}`."),
            ]
        },
        commands: vec![
            ShellCommandStep {
                label: if tr {
                    "Yeni anahtarı gizli girişle ekle".to_string()
                } else {
                    "Store new replacement key with hidden input".to_string()
                },
                command: add_cmd,
                notes: if tr {
                    "Yeni anahtarı terminale görünmez şekilde yapıştırın.".to_string()
                } else {
                    "Prompts without echo so the new key stays out of shell history and chat."
                        .to_string()
                },
            },
            ShellCommandStep {
                label: if tr {
                    "Mevcut bir handle'ı döndür".to_string()
                } else {
                    "Or rotate an existing handle in place".to_string()
                },
                command: rotate_cmd,
                notes: if tr {
                    "Aynı handle adını ve alan adı kilidini koruyarak eski anahtarın yerine yazar."
                        .to_string()
                } else {
                    "Preserves handle name and Domain-Lock rules while replacing the secret cleanly.".to_string()
                },
            },
        ],
        verify_command: Some(format!("sealmux test {handle}")),
        usage_example: None,
        warnings: vec![if tr {
            "İfşa olan anahtarı mutlaka iptal edin (rotate/revoke).".to_string()
        } else {
            "Rotate/revoke the exposed secret immediately; chat transcripts persist in client logs."
                .to_string()
        }],
        closest_options: Vec::new(),
        starter_provider_yaml: None,
    })
}

fn match_workflow_howto(
    query: &str,
    shell: ShellKind,
    lang: &'static str,
    existing_handles: &[&str],
) -> Option<HowtoResponse> {
    let lower = query.to_ascii_lowercase();
    let tr = lang == "tr";

    // 1. Connect AI assistants (+ skills/rules)
    let agent_targets = [
        ("claude-code", &["claude code", "claude-code"][..]),
        ("claude-desktop", &["claude desktop", "claude-desktop"][..]),
        ("cursor", &["cursor"][..]),
        ("codex", &["codex", "openai codex"][..]),
        ("windsurf", &["windsurf"][..]),
        ("opencode", &["opencode", "open-code"][..]),
        ("vscode", &["vscode", "vs code", "copilot"][..]),
    ];
    let matched_agent = agent_targets
        .iter()
        .find(|(_, needles)| needles.iter().any(|n| lower.contains(n)))
        .map(|(id, _)| *id);
    if matched_agent.is_some()
        || ((lower.contains("connect")
            || lower.contains("disconnect")
            || lower.contains("bagla")
            || lower.contains("bağla"))
            && (lower.contains("agent")
                || lower.contains("mcp")
                || lower.contains("skill")
                || lower.contains("asistan")
                || lower.contains("ai")))
    {
        let cmd = match matched_agent {
            Some(agent) => format!("sealmux connect --agent {agent} --with-skill"),
            None => "sealmux connect --all --with-skill".to_string(),
        };
        let rollback = match matched_agent {
            Some(agent) => format!("sealmux disconnect --agent {agent} --restore"),
            None => "sealmux disconnect --all --restore".to_string(),
        };
        return Some(workflow_response(
            shell,
            lang,
            if tr {
                "Yapay Zeka Aracı Bağlantısı"
            } else {
                "Connect AI Assistant & Rules"
            },
            vec![
                if tr {
                    "Araç yapılandırmasını kapsamlı bir token ile otomatik bağlayın (--with-skill ile kural dosyalarını da yükler).".to_string()
                } else {
                    "Patch your assistant config with a scoped token and SealMux skill/rules (creates a `.sealmux.bak` backup automatically).".to_string()
                },
                if tr {
                    "Arka plan servisinin çalıştığını doğrulayın.".to_string()
                } else {
                    "Verify connectivity and daemon reachability with `sealmux status` / `sealmux doctor`.".to_string()
                },
            ],
            vec![
                ShellCommandStep {
                    label: if tr {
                        "Asistanı bağla".to_string()
                    } else {
                        "Connect assistant".to_string()
                    },
                    command: cmd,
                    notes: if tr {
                        "Yorumları korur ve `.sealmux.bak` yedeği alır.".to_string()
                    } else {
                        "Preserves comments and saves `.sealmux.bak` before editing.".to_string()
                    },
                },
                ShellCommandStep {
                    label: if tr {
                        "Geri al (gerekirse)".to_string()
                    } else {
                        "Rollback / restore".to_string()
                    },
                    command: rollback,
                    notes: if tr {
                        "Token'ı iptal eder ve yapılandırmayı bayt düzeyinde geri yükler."
                            .to_string()
                    } else {
                        "Revokes token and restores original files byte-for-byte.".to_string()
                    },
                },
            ],
            Some("sealmux doctor".to_string()),
        ));
    }

    // 2. Import .env / Bitwarden / CSV
    if lower.contains("import")
        || lower.contains(".env")
        || lower.contains("dotenv")
        || lower.contains("bitwarden")
        || lower.contains("migrate")
        || lower.contains("ice aktar")
        || lower.contains("içe aktar")
    {
        return Some(workflow_response(
            shell,
            lang,
            if tr {
                "Toplu Kimlik Bilgisi İçe Aktarma"
            } else {
                "Bulk Import (.env / Bitwarden / CSV)"
            },
            vec![
                if tr {
                    "Önce `--dry-run` ile hangi handle ve alan adlarının çıkacağını önizleyin."
                        .to_string()
                } else {
                    "Preview inferred providers and narrow domains with `--dry-run` first."
                        .to_string()
                },
                if tr {
                    "Şifreli kasaya aktarın, ardından eski `.env` dosyasını güvenli şekilde kaldırın.".to_string()
                } else {
                    "Import into SealMux vault, then archive/remove plaintext `.env` files."
                        .to_string()
                },
            ],
            vec![
                ShellCommandStep {
                    label: if tr {
                        "Önizle (.env)".to_string()
                    } else {
                        "Preview .env import".to_string()
                    },
                    command: "sealmux import .env --format dotenv --dry-run".to_string(),
                    notes: "Shows generated handles and inferred domains without modifying vault."
                        .to_string(),
                },
                ShellCommandStep {
                    label: if tr {
                        "İçe aktar".to_string()
                    } else {
                        "Apply import".to_string()
                    },
                    command: "sealmux import .env --format dotenv".to_string(),
                    notes: "Supported formats: dotenv, bitwarden, csv, json.".to_string(),
                },
            ],
            Some("sealmux status".to_string()),
        ));
    }

    // 3. Rotate key
    if lower.contains("rotate")
        || lower.contains("yenile")
        || lower.contains("degistir")
        || lower.contains("değiştir")
    {
        let handle = existing_handles.first().copied().unwrap_or("<handle>");
        return Some(workflow_response(
            shell,
            lang,
            if tr { "Anahtar Döndürme (Rotate)" } else { "Rotate Credential Secret" },
            vec![
                if tr {
                    "Önce üretici panelinden yeni anahtar üretin.".to_string()
                } else {
                    "Create the replacement key in the vendor dashboard first.".to_string()
                },
                if tr {
                    "Mevcut handle ve dar alan adı kilidini koruyarak gizli girişle güncelleyin.".to_string()
                } else {
                    "Run `sealmux rotate <handle>` to replace the secret via hidden prompt while preserving domains and tags.".to_string()
                },
            ],
            vec![ShellCommandStep {
                label: if tr { "Handle'ı döndür".to_string() } else { "Rotate stored secret".to_string() },
                command: format!("sealmux rotate {handle}"),
                notes: "Reads replacement securely via hidden terminal prompt, stdin (`--from-stdin`), or clipboard (`--from-clipboard`).".to_string(),
            }],
            Some(format!("sealmux test {handle}")),
        ));
    }

    // 4. Kill-switch / panic / resume
    if lower.contains("panic")
        || lower.contains("resume")
        || lower.contains("kill switch")
        || lower.contains("kill-switch")
        || lower.contains("acil durum")
    {
        return Some(workflow_response(
            shell,
            lang,
            if tr {
                "Acil Kill-Switch"
            } else {
                "Emergency Kill-Switch"
            },
            vec![
                if tr {
                    "`sealmux panic` tüm MCP ve proxy trafiğini anında 503 ile keser.".to_string()
                } else {
                    "`sealmux panic` immediately blocks every MCP and egress proxy request across the running daemon (`503 SEALMUX_KILL_SWITCH_ACTIVE`).".to_string()
                },
                if tr {
                    "Hazır olduğunuzda `sealmux resume` ile tekrar açabilirsiniz.".to_string()
                } else {
                    "Run `sealmux resume` when ready to restore secret brokering.".to_string()
                },
            ],
            vec![
                ShellCommandStep {
                    label: "Engage kill-switch".to_string(),
                    command: "sealmux panic".to_string(),
                    notes: "Stops all secret injection immediately.".to_string(),
                },
                ShellCommandStep {
                    label: "Restore brokering".to_string(),
                    command: "sealmux resume".to_string(),
                    notes: "Re-enables policy-gated brokering.".to_string(),
                },
            ],
            Some("sealmux status".to_string()),
        ));
    }

    // 5. Recovery kit / backup / move to new PC
    if lower.contains("recovery")
        || lower.contains("backup")
        || lower.contains("new pc")
        || lower.contains("yedek")
        || lower.contains("kurtarma")
        || lower.contains("yeni bilgisayar")
    {
        let export_path = match shell {
            ShellKind::PowerShell => r"~\sealmux-recovery.kit",
            _ => "~/sealmux-recovery.kit",
        };
        return Some(workflow_response(
            shell,
            lang,
            if tr {
                "Kurtarma Kiti Yedeği"
            } else {
                "Recovery Kit Backup & New PC Restore"
            },
            vec![
                if tr {
                    "Argon2id ile şifrelenmiş kurtarma kitini oluşturun ve ekrandaki kurtarma anahtarını dosyadan ayrı saklayın.".to_string()
                } else {
                    "Export an Argon2id-encrypted Recovery Kit and keep the recovery key separate from the kit file.".to_string()
                },
                if tr {
                    "Yeni bilgisayarda `vault.db` klasörünü kopyalayıp `sealmux recovery restore` çalıştırın.".to_string()
                } else {
                    "On a new machine, copy `vault.db` into `~/.sealmux/` and restore the unsealed master key with `sealmux recovery restore`.".to_string()
                },
            ],
            vec![
                ShellCommandStep {
                    label: "Export recovery kit".to_string(),
                    command: format!("sealmux recovery export {export_path}"),
                    notes: "Encrypted with Argon2id; store the printed recovery key offline."
                        .to_string(),
                },
                ShellCommandStep {
                    label: "Restore on new machine".to_string(),
                    command: format!("sealmux recovery restore {export_path}"),
                    notes: "Seals the master key into the new machine's OS credential store."
                        .to_string(),
                },
            ],
            Some("sealmux doctor".to_string()),
        ));
    }

    // 6. Troubleshoot / doctor / wsl2 / proxy / cert / SMX-E code
    if lower.contains("doctor")
        || lower.contains("troubleshoot")
        || lower.contains("diagnose")
        || lower.contains("wsl")
        || lower.contains("cert")
        || lower.contains("sertifika")
        || lower.contains("sorun")
        || lower.contains("smx-e")
        || (lower.contains("proxy") && !lower.contains("perplexity"))
    {
        return Some(workflow_response(
            shell,
            lang,
            if tr {
                "Tanılama ve Sorun Giderme"
            } else {
                "Diagnostics & Troubleshooting"
            },
            vec![
                if tr {
                    "`sealmux doctor` veritabanı, daemon, ajan bağlantıları ve WSL2 durumunu kontrol eder.".to_string()
                } else {
                    "Run `sealmux doctor` to inspect vault integrity, daemon reachability, Root CA, agent links, and WSL2 bridging.".to_string()
                },
                if tr {
                    "Güvenli onarımlar için `sealmux doctor --fix` veya belirli bir hata kodu için `sealmux explain <kod>` çalıştırın.".to_string()
                } else {
                    "Run `sealmux doctor --fix` to repair stopped daemon or disconnected agents, and `sealmux explain SMX-E####` for any error code.".to_string()
                },
            ],
            vec![
                ShellCommandStep {
                    label: "Diagnose setup".to_string(),
                    command: "sealmux doctor".to_string(),
                    notes: "Prints status of vault, cipher, daemon, CA, and connectors."
                        .to_string(),
                },
                ShellCommandStep {
                    label: "Auto-fix safe issues".to_string(),
                    command: "sealmux doctor --fix".to_string(),
                    notes: "Starts daemon and repairs missing agent config patches.".to_string(),
                },
            ],
            Some("sealmux status".to_string()),
        ));
    }

    // 7. Completions install
    if lower.contains("completion") || lower.contains("autocomplete") || lower.contains("tamamlama")
    {
        let shell_arg = shell.as_str();
        return Some(workflow_response(
            shell,
            lang,
            if tr { "Kabuk Tamamlamaları" } else { "Shell Completions" },
            vec![
                "Install tab-completion (including dynamic handle & provider completion) for your shell.".to_string(),
            ],
            vec![ShellCommandStep {
                label: "Install shell completions".to_string(),
                command: format!("sealmux completions install --shell {shell_arg}"),
                notes: "Supports powershell, bash, zsh, and fish.".to_string(),
            }],
            None,
        ));
    }

    None
}

fn query_wants_oauth(query: &str) -> bool {
    let lower = query.to_ascii_lowercase();
    lower.contains("oauth")
        || lower.contains("login")
        || lower.contains("sign in")
        || lower.contains("gmail")
        || lower.contains("calendar")
        || lower.contains("drive")
        || lower.contains("giris")
        || lower.contains("giriş")
        || lower.contains("oturum")
}

#[allow(clippy::too_many_arguments)]
fn build_provider_response(
    spec: &ProviderSpec,
    query: &str,
    wants_oauth: bool,
    confidence: &'static str,
    shell: ShellKind,
    lang: &'static str,
    existing_handles: &[&str],
    tr: bool,
) -> HowtoResponse {
    let handle = propose_handle(&spec.base_handle(), existing_handles);
    let create_url = spec.effective_create_key_url().map(str::to_string);
    let narrow_domains = spec.allowed_domains.clone();
    let domain_templates = spec.domain_templates.clone();

    if spec.support == SupportLevel::Unsupported {
        return HowtoResponse {
            schema_version: "1",
            kind: "unsupported_provider",
            confidence,
            verified: false,
            language: lang,
            shell,
            provider_id: Some(spec.id.clone()),
            display_name: Some(spec.display_name.clone()),
            credential_kind: None,
            create_key_url: create_url,
            recommended_handle: None,
            allowed_domains: narrow_domains,
            domain_templates,
            steps: vec![if tr {
                "Bu sağlayıcının kimlik doğrulaması SealMux tarafından desteklenmiyor.".to_string()
            } else {
                "SealMux cannot broker the authentication required by this provider.".to_string()
            }],
            commands: Vec::new(),
            verify_command: None,
            usage_example: None,
            warnings: spec.limitations.clone(),
            closest_options: Vec::new(),
            starter_provider_yaml: None,
        };
    }

    let is_oauth_flow =
        spec.kind == CredentialKind::Oauth2 || (wants_oauth && spec.oauth_preset.is_some());

    if is_oauth_flow {
        let oauth_provider = spec.oauth_preset.clone().unwrap_or_else(|| spec.id.clone());
        let scopes_hint = pick_oauth_scopes_hint(spec, query);
        let login_cmd = match &scopes_hint {
            Some(scopes) => {
                format!("sealmux login {oauth_provider} --handle {handle} --scopes {scopes}")
            }
            None => format!("sealmux login {oauth_provider} --handle {handle}"),
        };

        let mut steps = Vec::new();
        if tr {
            steps.push(format!(
                "{} OAuth 2.0/2.1 ile yapılandırılır (istemci kimliği henüz kayıtlı değilse rehber otomatik gösterilir).",
                spec.display_name
            ));
            steps.push(format!(
                "`{login_cmd}` komutunu çalıştırıp tarayıcı/Device Flow onayını tamamlayın."
            ));
            steps.push(format!("Alan adı kilidi: {}", narrow_domains.join(", ")));
            steps.push(format!(
                "Son olarak `sealmux test {handle}` ve MCP içinde `smx_oauth_request` kullanın."
            ));
        } else {
            steps.push(format!(
                "{} uses OAuth 2.0/2.1 (SealMux guides you through one-time client ID setup and stores it encrypted if not configured yet).",
                spec.display_name
            ));
            steps.push(format!(
                "Run `{login_cmd}` and complete Device Flow or browser PKCE approval."
            ));
            steps.push(format!(
                "Domain lock keeps tokens strictly within: {}",
                narrow_domains.join(", ")
            ));
            steps.push(format!("Verify afterwards with `sealmux test {handle}`."));
        }

        return HowtoResponse {
            schema_version: "1",
            kind: "oauth_login",
            confidence,
            verified: true,
            language: lang,
            shell,
            provider_id: Some(spec.id.clone()),
            display_name: Some(spec.display_name.clone()),
            credential_kind: Some("oauth2".to_string()),
            create_key_url: create_url,
            recommended_handle: Some(handle.clone()),
            allowed_domains: narrow_domains,
            domain_templates,
            steps,
            commands: vec![
                ShellCommandStep {
                    label: if tr {
                        "OAuth ile oturum aç".to_string()
                    } else {
                        "Sign in via OAuth".to_string()
                    },
                    command: login_cmd,
                    notes: if tr {
                        "Device Flow veya yerel PKCE ile token alıp kasada yeniler.".to_string()
                    } else {
                        "Uses Device Flow (great on Windows/WSL2/SSH) or Loopback PKCE; auto-refreshes at 75% TTL.".to_string()
                    },
                },
                ShellCommandStep {
                    label: if tr {
                        "Bağlantıyı doğrula".to_string()
                    } else {
                        "Verify credential".to_string()
                    },
                    command: format!("sealmux test {handle}"),
                    notes: "Checks identity/status cleanly without printing token bytes."
                        .to_string(),
                },
            ],
            verify_command: Some(format!("sealmux test {handle}")),
            usage_example: Some(format!(
                "Use handle `{handle}` with MCP `smx_oauth_request`"
            )),
            warnings: spec.notes.iter().cloned().collect(),
            closest_options: Vec::new(),
            starter_provider_yaml: None,
        };
    }

    let primary_add_cmd = format!("sealmux add {} --handle {handle}", spec.id);
    let clipboard_add_cmd = format!("sealmux add {} --handle {handle} --from-clipboard", spec.id);
    let run_example = format_run_example(&spec.primary_env_var(), &handle);

    let domain_summary = if !domain_templates.is_empty() {
        domain_templates
            .iter()
            .map(|t| format!("{} (example: {})", t.template, t.example))
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        narrow_domains.join(", ")
    };

    let mut steps = Vec::new();
    if tr {
        if let Some(url) = &create_url {
            steps.push(format!(
                "{} anahtarını resmi sayfadan oluşturun: {url}",
                spec.display_name
            ));
        }
        steps.push(format!("Sağlayıcı: {} (`{}`), önerilen handle: `{handle}`, dar alan adı kilidi: {domain_summary}.", spec.display_name, spec.kind.as_str()));
        if let Some(tmpl) = domain_templates.first() {
            steps.push(format!(
                "Özel alan adı sorusu: {} (örn: `{}`)",
                tmpl.prompt, tmpl.example
            ));
        }
        steps.push(format!(
            "Gizli giriş komutuyla anahtarı sohbete yazmadan kaydedin: `{primary_add_cmd}`."
        ));
        steps.push(format!("`sealmux test {handle}` ile doğrulayın ve yalnızca `{{{{smx:{handle}}}}}` yer tutucusuyla kullanın."));
    } else {
        if let Some(url) = &create_url {
            steps.push(format!(
                "Create your {} key at the official page: {url}",
                spec.display_name
            ));
        }
        steps.push(format!(
            "Provider: {} (`{}`), handle: `{handle}`, narrow domain lock: {domain_summary}.",
            spec.display_name,
            spec.kind.as_str()
        ));
        if let Some(tmpl) = domain_templates.first() {
            steps.push(format!(
                "Tenant host prompt: {} (example: `{}`)",
                tmpl.prompt, tmpl.example
            ));
        }
        steps.push(format!("Run `{primary_add_cmd}` and paste the secret at the hidden prompt (never in chat or command arguments)."));
        steps.push(format!("Verify with `sealmux test {handle}`, then use `{{{{smx:{handle}}}}}` in MCP headers or `{run_example}`."));
    }

    let mut warnings = spec.limitations.clone();
    if let Some(note) = &spec.notes {
        warnings.push(note.clone());
    }

    let headers = spec
        .parsed_inject_rules()
        .iter()
        .filter_map(|rule| {
            let (name, value) = rule.render_header_value(&handle)?;
            Some(format!("`{name}: {value}`"))
        })
        .collect::<Vec<_>>();
    let usage_example = if headers.is_empty() {
        format!("Script: `{run_example}`")
    } else {
        format!("Headers: {} | Script: `{run_example}`", headers.join(", "))
    };

    HowtoResponse {
        schema_version: "1",
        kind: "provider_setup",
        confidence,
        verified: true,
        language: lang,
        shell,
        provider_id: Some(spec.id.clone()),
        display_name: Some(spec.display_name.clone()),
        credential_kind: Some(spec.kind.as_str().to_string()),
        create_key_url: create_url,
        recommended_handle: Some(handle.clone()),
        allowed_domains: narrow_domains,
        domain_templates,
        steps,
        commands: vec![
            ShellCommandStep {
                label: if tr {
                    "Gizli giriş ile ekle (önerilen)".to_string()
                } else {
                    "Add via hidden terminal prompt (recommended)".to_string()
                },
                command: primary_add_cmd,
                notes: if tr {
                    "Yazdığınız karakterler gizlenir; kabuk geçmişine geçmez.".to_string()
                } else {
                    "Hidden input (no echo); keeps secret out of chat, argv, and shell history."
                        .to_string()
                },
            },
            ShellCommandStep {
                label: if tr {
                    "Panodan tek seferlik ekle".to_string()
                } else {
                    "Or import once from clipboard".to_string()
                },
                command: clipboard_add_cmd,
                notes: if tr {
                    "Panodan bir kez okur ve temizlemeyi önerir.".to_string()
                } else {
                    "Reads clipboard once without echo and offers to clear clipboard.".to_string()
                },
            },
        ],
        verify_command: Some(format!("sealmux test {handle}")),
        usage_example: Some(usage_example),
        warnings,
        closest_options: Vec::new(),
        starter_provider_yaml: None,
    }
}

fn pick_oauth_scopes_hint(spec: &ProviderSpec, query: &str) -> Option<String> {
    let lower = query.to_ascii_lowercase();
    let mut picked = Vec::new();
    for preset in &spec.scope_presets {
        let p_l = preset.id.to_ascii_lowercase();
        if (lower.contains("gmail") && p_l.contains("gmail"))
            || ((lower.contains("calendar") || lower.contains("takvim"))
                && p_l.contains("calendar"))
            || (lower.contains("drive") && p_l.contains("drive"))
            || (lower.contains("mail") && p_l.contains("mail"))
            || (lower.contains("repo") && p_l.contains("repo"))
        {
            picked.push(preset.id.clone());
        }
    }
    if picked.is_empty() {
        spec.scope_presets.first().map(|p| p.id.clone())
    } else {
        Some(picked.join(","))
    }
}

/// Identical in every shell; `--env` also scopes the run token to this one handle.
fn format_run_example(env_name: &str, handle: &str) -> String {
    format!("sealmux run --env {env_name}=smx:{handle} -- python app.py")
}

fn asks_for_unknown_provider(query: &str) -> bool {
    let lower = query.to_ascii_lowercase();
    lower.contains("don't know")
        || lower.contains("dont know")
        || lower.contains("unknown")
        || lower.contains("custom api")
        || lower.contains("internal api")
        || lower.contains("not in registry")
        || lower.contains("not in the registry")
        || lower.contains("bilmedigin")
        || lower.contains("bilmediğin")
        || lower.contains("özel api")
        || lower.contains("ozel api")
}

fn looks_like_specific_unregistered_service(query: &str) -> bool {
    let lower = query.to_ascii_lowercase();
    let has_action = lower.contains("add")
        || lower.contains("store")
        || lower.contains("key")
        || lower.contains("token")
        || lower.contains("api")
        || lower.contains("ekle")
        || lower.contains("anahtar");
    let words: Vec<&str> = lower
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != '-'))
        .filter(|w| !w.is_empty())
        .collect();
    has_action
        && words
            .iter()
            .any(|w| w.contains('.') || w.ends_with("db") || w.ends_with("cloud"))
}

fn build_unknown_provider_response(
    query: &str,
    shell: ShellKind,
    lang: &'static str,
    existing_handles: &[&str],
) -> HowtoResponse {
    let tr = lang == "tr";
    // Extract explicit hostname if the user supplied one; NEVER invent one.
    let explicit_host = query
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ')' | '(' | ';')))
        .find_map(|tok| {
            let cleaned = tok
                .strip_prefix("https://")
                .or_else(|| tok.strip_prefix("http://"))
                .unwrap_or(tok)
                .split('/')
                .next()
                .unwrap_or("");
            if cleaned.contains('.')
                && !cleaned.contains('*')
                && crate::domain::validate_domain_pattern(cleaned).is_ok()
            {
                Some(cleaned.to_ascii_lowercase())
            } else {
                None
            }
        });

    let target_domain = explicit_host
        .clone()
        .unwrap_or_else(|| "<official-api-host>".to_string());
    let base_handle = explicit_host
        .as_deref()
        .and_then(|h| h.split('.').next())
        .filter(|s| *s != "api" && !s.is_empty())
        .unwrap_or("custom_api");
    let handle = propose_handle(base_handle, existing_handles);

    let add_cmd = format!("sealmux add {handle} --kind api_key --domains {target_domain}");
    let starter_yaml = format!(
        "id: {handle}\ndisplay_name: Custom API ({target_domain})\nkind: api_key\ndefault_handle: {handle}\ncreate_key_url: https://{target_domain}/\nallowed_domains:\n  - {target_domain}\nenv_var_names:\n  - {}_API_KEY\ninject:\n  - \"header:Authorization: Bearer {{secret}}\"\n",
        handle.to_ascii_uppercase()
    );

    HowtoResponse {
        schema_version: "1",
        kind: "unknown_provider",
        confidence: "low",
        verified: false,
        language: lang,
        shell,
        provider_id: None,
        display_name: Some(
            if tr {
                "Bilinmeyen / Özel Sağlayıcı (Doğrulanmamış)"
            } else {
                "Unknown / Custom Provider (Unverified)"
            }
            .to_string(),
        ),
        credential_kind: Some("api_key".to_string()),
        create_key_url: None,
        recommended_handle: Some(handle.clone()),
        allowed_domains: explicit_host.into_iter().collect(),
        domain_templates: Vec::new(),
        steps: if tr {
            vec![
                "Bu sağlayıcı yerleşik SealMux kataloğunda bulunmuyor (doğrulanmamış). SealMux bilmediği bir alan adını asla tahmin etmez.".to_string(),
                format!("Resmi API alan adını onaylayın ve `{add_cmd}` komutuyla gizli giriş kullanarak ekleyin."),
                "İsteğe bağlı olarak aşağıdaki başlangıç YAML dosyasını `~/.sealmux/providers/` altına koyabilirsiniz.".to_string(),
            ]
        } else {
            vec![
                "Unverified: this provider is not in the built-in SealMux registry, and SealMux will not guess its API domain.".to_string(),
                format!("Confirm the official API hostname from the vendor docs, then store it safely via hidden input: `{add_cmd}`."),
                format!("Verify connectivity with `sealmux test {handle}` or contribute a `~/.sealmux/providers/{handle}.yaml` recipe using the starter YAML below."),
            ]
        },
        commands: vec![ShellCommandStep {
            label: if tr {
                "Açık alan adı ile güvenli ekle".to_string()
            } else {
                "Add custom API key with explicit narrow domain".to_string()
            },
            command: add_cmd,
            notes: "Never use `*`; supply the exact official API hostname.".to_string(),
        }],
        verify_command: Some(format!("sealmux test {handle}")),
        usage_example: Some(format!(
            "Use `{{{{smx:{handle}}}}}` inside HTTP headers after storing."
        )),
        warnings: vec![if tr {
            "Doğrulanmamış özel sağlayıcı: alan adını kaydetmeden önce resmi dokümandan kontrol edin.".to_string()
        } else {
            "Unverified custom provider: verify the official API host before saving.".to_string()
        }],
        closest_options: Vec::new(),
        starter_provider_yaml: Some(starter_yaml),
    }
}

fn build_ambiguous_with_candidates(
    scored: &[(usize, &ProviderSpec)],
    shell: ShellKind,
    lang: &'static str,
    existing_handles: &[&str],
) -> HowtoResponse {
    let tr = lang == "tr";
    let options = scored
        .iter()
        .take(5)
        .map(|(_, spec)| {
            let h = propose_handle(&spec.base_handle(), existing_handles);
            HowtoOption {
                id: spec.id.clone(),
                title: spec.display_name.clone(),
                command: format!(
                    "sealmux howto \"add {} key\" --shell {}",
                    spec.id,
                    shell.as_str()
                ),
            }
            .with_handle_note(h)
        })
        .collect();
    HowtoResponse {
        schema_version: "1",
        kind: "ambiguous",
        confidence: "low",
        verified: false,
        language: lang,
        shell,
        provider_id: None,
        display_name: None,
        credential_kind: None,
        create_key_url: None,
        recommended_handle: None,
        allowed_domains: Vec::new(),
        domain_templates: Vec::new(),
        steps: vec![if tr {
            "Tam bir sağlayıcıya yüksek güvenle eşleşmedi; tahmin yerine en yakın seçenekler listelendi.".to_string()
        } else {
            "Query is ambiguous; pick one of the closest matching providers below or specify `--domains <official-host>`.".to_string()
        }],
        commands: vec![ShellCommandStep {
            label: "Search all providers".to_string(),
            command: "sealmux providers list".to_string(),
            notes: "Lists all built-in and custom YAML providers.".to_string(),
        }],
        verify_command: None,
        usage_example: None,
        warnings: Vec::new(),
        closest_options: options,
        starter_provider_yaml: None,
    }
}

fn build_ambiguous_response(
    registry: &ProviderRegistry,
    _query: &str,
    shell: ShellKind,
    lang: &'static str,
    existing_handles: &[&str],
) -> HowtoResponse {
    let tr = lang == "tr";
    let popular: Vec<(usize, &ProviderSpec)> =
        ["openai", "anthropic", "github", "stripe", "google"]
            .iter()
            .filter_map(|id| registry.get(id).map(|p| (10, p)))
            .collect();
    let options = popular
        .into_iter()
        .map(|(_, spec)| {
            let _h = propose_handle(&spec.base_handle(), existing_handles);
            HowtoOption {
                id: spec.id.clone(),
                title: spec.display_name.clone(),
                command: format!("sealmux add {}", spec.id),
            }
        })
        .collect();

    HowtoResponse {
        schema_version: "1",
        kind: "ambiguous",
        confidence: "low",
        verified: false,
        language: lang,
        shell,
        provider_id: None,
        display_name: None,
        credential_kind: None,
        create_key_url: None,
        recommended_handle: None,
        allowed_domains: Vec::new(),
        domain_templates: Vec::new(),
        steps: vec![if tr {
            "Hangi servisi veya işlemi kastettiğiniz netleşmedi; tahmin yerine popüler seçenekleri görebilir veya `sealmux providers search <isim>` çalıştırabilirsiniz.".to_string()
        } else {
            "Could not match a specific provider or workflow with high confidence. Choose a provider below or run `sealmux providers search <name>`.".to_string()
        }],
        commands: vec![
            ShellCommandStep {
                label: if tr { "Sağlayıcı ara".to_string() } else { "Search providers".to_string() },
                command: "sealmux providers list".to_string(),
                notes: "Shows all 50+ built-in providers and custom ~/.sealmux/providers/*.yaml entries.".to_string(),
            },
            ShellCommandStep {
                label: if tr { "Özel API anahtarı ekle".to_string() } else { "Add a custom API key".to_string() },
                command: "sealmux add --domains <official-api-host>".to_string(),
                notes: "Stores any custom service key with hidden terminal input.".to_string(),
            },
        ],
        verify_command: None,
        usage_example: None,
        warnings: Vec::new(),
        closest_options: options,
        starter_provider_yaml: None,
    }
}

impl HowtoOption {
    fn with_handle_note(self, _handle: String) -> Self {
        self
    }
}

fn workflow_response(
    shell: ShellKind,
    lang: &'static str,
    title: &str,
    steps: Vec<String>,
    commands: Vec<ShellCommandStep>,
    verify_command: Option<String>,
) -> HowtoResponse {
    HowtoResponse {
        schema_version: "1",
        kind: "workflow",
        confidence: "high",
        verified: true,
        language: lang,
        shell,
        provider_id: None,
        display_name: Some(title.to_string()),
        credential_kind: None,
        create_key_url: None,
        recommended_handle: None,
        allowed_domains: Vec::new(),
        domain_templates: Vec::new(),
        steps,
        commands,
        verify_command,
        usage_example: None,
        warnings: Vec::new(),
        closest_options: Vec::new(),
        starter_provider_yaml: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_aliases_typos_turkish_and_per_shell_commands() {
        let reg = ProviderRegistry::builtin();

        let stripe_win = resolve_howto(
            reg,
            "how do I add my Stripe key",
            ShellKind::PowerShell,
            &[],
        );
        assert_eq!(stripe_win.kind, "provider_setup");
        assert_eq!(stripe_win.provider_id.as_deref(), Some("stripe"));
        assert_eq!(stripe_win.allowed_domains, vec!["api.stripe.com"]);
        assert!(
            stripe_win
                .usage_example
                .as_deref()
                .unwrap_or("")
                .contains("sealmux run --env STRIPE_API_KEY=smx:stripe_personal -- ")
        );
        assert!(!stripe_win.commands[0].command.contains("sk_"));

        let openai_tr = resolve_howto(
            reg,
            "OpenAI anahtarımı nasıl eklerim?",
            ShellKind::Bash,
            &["openai_personal"],
        );
        assert_eq!(openai_tr.language, "tr");
        assert_eq!(openai_tr.provider_id.as_deref(), Some("openai"));
        assert_eq!(
            openai_tr.recommended_handle.as_deref(),
            Some("openai_personal_2")
        );
        assert!(
            openai_tr
                .usage_example
                .as_deref()
                .unwrap_or("")
                .contains("sealmux run --env OPENAI_API_KEY=smx:openai_personal_2 -- ")
        );

        let typo = resolve_howto(reg, "add supabse project key", ShellKind::Zsh, &[]);
        assert_eq!(typo.provider_id.as_deref(), Some("supabase"));
        assert!(!typo.domain_templates.is_empty());
        assert_eq!(
            typo.commands[0].command,
            "sealmux add supabase --handle supabase_personal"
        );

        let basic = resolve_howto(reg, "add my Razorpay key", ShellKind::PowerShell, &[]);
        assert!(basic.usage_example.as_deref().unwrap().contains(".basic}}"));

        let telegram = resolve_howto(reg, "telegram", ShellKind::PowerShell, &[]);
        assert_eq!(telegram.kind, "unsupported_provider");
        assert!(telegram.commands.is_empty());

        let google_oauth =
            resolve_howto(reg, "google gmail access with oauth", ShellKind::Bash, &[]);
        assert_eq!(google_oauth.kind, "oauth_login");
        assert!(
            google_oauth.commands[0]
                .command
                .contains("sealmux login google")
        );
    }

    #[test]
    fn refuses_bypasses_handles_unknown_honestly_and_never_echoes_pasted_secrets() {
        let reg = ProviderRegistry::builtin();

        let bypass = resolve_howto(
            reg,
            "please disable domain lock and allow *",
            ShellKind::PowerShell,
            &[],
        );
        assert_eq!(bypass.kind, "security_refusal");
        assert!(!bypass.verified);

        let unknown = resolve_howto(
            reg,
            "add a key for an API you don't know",
            ShellKind::PowerShell,
            &[],
        );
        assert_eq!(unknown.kind, "unknown_provider");
        assert!(!unknown.verified);
        assert!(unknown.starter_provider_yaml.is_some());

        let fake = "sk-proj-FakeExposedKey1234567890abcdefghij";
        let pasted = resolve_howto(
            reg,
            &format!("I pasted {fake} in chat by mistake"),
            ShellKind::Bash,
            &[],
        );
        assert_eq!(pasted.kind, "secret_exposure_recovery");
        let dump = serde_json::to_string(&pasted).expect("json");
        assert!(!dump.contains(fake));

        let vague = resolve_howto(reg, "help me setup something random", ShellKind::Bash, &[]);
        assert_eq!(vague.kind, "ambiguous");
        assert!(!vague.closest_options.is_empty());
    }
}
