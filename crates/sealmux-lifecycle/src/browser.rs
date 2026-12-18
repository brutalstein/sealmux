use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use async_trait::async_trait;
use sealmux_core::blob::{blob_path_for, read_encrypted_blob, write_encrypted_blob};
use sealmux_core::{
    AuditDecision, CredentialPayload, EnvelopeAad, NewAuditEvent, SessionRecord, SessionStatus,
    VaultRepository, now_rfc3339,
};
use sealmux_policy::{DlpEngine, DlpScrubber, DomainPolicy};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::error::{LifecycleError, Result};
use crate::mail::MailEngine;
use crate::totp::generate_totp_now;

const SIDECAR_INSTALL_HINT: &str = "Optional Playwright browser sidecar is not installed. Run `sealmux capture --yes <url> --handle <handle>` to install it on first use (or build manually: cd sidecar-browser && npm install && npm run build && npx playwright install chromium).";

/// Extensible trait for keeping persistent sessions alive.
#[async_trait]
pub trait SessionKeeper: Send + Sync {
    /// Run one keep-alive heartbeat pass across eligible sessions, returning count refreshed.
    async fn tick_keepalive(&self) -> Result<usize>;
}

/// Extensible trait for non-LLM credentialed session self-healing.
#[async_trait]
pub trait AuthHealer: Send + Sync {
    /// Re-authenticate a logged-out or expired session using vault secrets and a healer recipe.
    async fn heal_session(&self, handle: &str, recipe_name: &str) -> Result<SessionRecord>;
}

/// Action parameters passed to `smx_browser_action`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserActionParams {
    /// Action type: `navigate` | `extract_text` | `click` | `fill` | `eval_selector` | `screenshot`.
    #[serde(rename = "type")]
    pub action_type: String,
    /// Optional target URL (validated against `allowed_domains` + SSRF guard).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Optional CSS selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Optional text input value for `fill`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Outcome returned from `smx_browser_action`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserActionOutcome {
    /// Action-specific JSON output (DLP-scrubbed).
    pub output: Value,
    /// Final main-frame URL after redirects.
    pub final_url: String,
    /// HTTP status of main navigation if recorded.
    pub status: Option<u16>,
    /// Whether a login wall was encountered.
    pub logged_out_detected: bool,
    /// Whether automatic non-LLM self-healing ran.
    pub healed: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct BlobEnvelopeData {
    storage_state: Value,
    fingerprint: Value,
}

#[derive(Debug, Deserialize)]
struct SidecarErrorObj {
    code: String,
    message: String,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum SidecarOutMsg {
    Ready {
        #[allow(dead_code)]
        protocol: u32,
        #[allow(dead_code)]
        version: String,
        playwright: bool,
    },
    Response {
        id: String,
        ok: bool,
        result: Option<Value>,
        error: Option<SidecarErrorObj>,
    },
    Need {
        id: String,
        #[allow(dead_code)]
        request_id: String,
        what: String,
        filter: Option<NeedMailFilter>,
    },
    Log {
        level: String,
        message: String,
    },
}

#[derive(Debug, Deserialize)]
struct NeedMailFilter {
    sender_contains: Option<String>,
    subject_contains: Option<String>,
    max_age_secs: Option<i64>,
}

/// Coordinates Playwright browser capture, encrypted `.smxblob` storage, keep-alive pings,
/// and non-LLM YAML self-healing over the JSON Lines IPC protocol (`docs/SIDECAR_PROTOCOL.md`).
pub struct BrowserSidecarCoordinator {
    vault: Arc<dyn VaultRepository>,
    dlp: DlpEngine,
    policy: DomainPolicy,
    mail: Option<Arc<MailEngine>>,
    sidecar_script: Option<PathBuf>,
    recipes_dir: Option<PathBuf>,
}

impl BrowserSidecarCoordinator {
    /// Construct a coordinator, auto-discovering `sidecar-browser/dist/cli.js` and `recipes/web-healers/`.
    pub fn new(
        vault: Arc<dyn VaultRepository>,
        dlp: DlpEngine,
        policy: DomainPolicy,
        mail: Option<Arc<MailEngine>>,
    ) -> Self {
        let sidecar_script = discover_sidecar_script_for_vault(Some(vault.vault_dir()));
        Self {
            vault,
            dlp,
            policy,
            mail,
            sidecar_script,
            recipes_dir: discover_recipes_dir(),
        }
    }

    /// Explicitly override sidecar script and recipe directory paths (useful for tests/custom installs).
    pub fn with_paths(
        mut self,
        sidecar_script: Option<PathBuf>,
        recipes_dir: Option<PathBuf>,
    ) -> Self {
        self.sidecar_script = sidecar_script;
        self.recipes_dir = recipes_dir;
        self
    }

    /// Check whether both `node` and `sidecar-browser/dist/cli.js` exist on disk.
    pub fn is_sidecar_present(&self) -> bool {
        which::which("node").is_ok() && self.sidecar_script.as_ref().is_some_and(|p| p.is_file())
    }

    /// Return diagnostic availability summary (`(available, detail)`).
    pub fn availability_status(&self) -> (bool, String) {
        if which::which("node").is_err() {
            return (false, "node executable not found on PATH".to_string());
        }
        match &self.sidecar_script {
            Some(p) if p.is_file() => (true, p.display().to_string()),
            _ => (false, SIDECAR_INSTALL_HINT.to_string()),
        }
    }

    /// Load a web-healer YAML recipe by name and parse it into JSON for wire transport.
    pub fn load_recipe_json(&self, recipe_name: &str) -> Result<Value> {
        let clean = recipe_name
            .trim()
            .trim_end_matches(".yaml")
            .trim_end_matches(".yml");
        if clean.is_empty() || clean.contains('/') || clean.contains('\\') || clean.contains("..") {
            return Err(LifecycleError::NotFound(format!(
                "invalid recipe name '{recipe_name}'"
            )));
        }

        // Check user override in <vault_dir>/recipes/web-healers/ first
        let user_path = self
            .vault
            .vault_dir()
            .join("recipes")
            .join("web-healers")
            .join(format!("{clean}.yaml"));
        if user_path.is_file() {
            let raw = std::fs::read_to_string(&user_path)?;
            let val: serde_norway::Value = serde_norway::from_str(&raw)?;
            return Ok(serde_json::to_value(val)?);
        }

        if let Some(dir) = &self.recipes_dir {
            let repo_path = dir.join(format!("{clean}.yaml"));
            if repo_path.is_file() {
                let raw = std::fs::read_to_string(&repo_path)?;
                let val: serde_norway::Value = serde_norway::from_str(&raw)?;
                return Ok(serde_json::to_value(val)?);
            }
        }

        // Fallback to bundled defaults
        let bundled = match clean {
            "generic-form-totp" => Some(include_str!(
                "../../../recipes/web-healers/generic-form-totp.yaml"
            )),
            "generic-form-mail-otp" => Some(include_str!(
                "../../../recipes/web-healers/generic-form-mail-otp.yaml"
            )),
            "example-portal" => Some(include_str!(
                "../../../recipes/web-healers/example-portal.yaml"
            )),
            _ => None,
        };
        if let Some(raw) = bundled {
            let val: serde_norway::Value = serde_norway::from_str(raw)?;
            return Ok(serde_json::to_value(val)?);
        }

        Err(LifecycleError::NotFound(format!(
            "web-healer recipe '{recipe_name}' not found"
        )))
    }

    /// Perform interactive one-time web session capture, encrypting `storageState` + fingerprint
    /// into `<vault_dir>/blobs/<credential_id>.smxblob`.
    pub async fn capture_session(
        &self,
        handle: &str,
        url: &str,
        recipe: Option<&str>,
        headless: bool,
        timeout_ms: u64,
    ) -> Result<SessionRecord> {
        let cred = self
            .vault
            .get_credential_by_handle(handle)?
            .ok_or_else(|| LifecycleError::NotFound(format!("handle '{handle}' not found")))?;

        let validated = self.policy.evaluate_url(
            handle,
            url,
            "GET",
            &cred.meta.allowed_domains,
            &cred.meta.injection_policy,
        )?;
        if !self.policy.allow_loopback_for_tests {
            let port = url::Url::parse(url)
                .ok()
                .and_then(|u| u.port_or_known_default())
                .unwrap_or(443);
            sealmux_policy::validate_resolved_ips(&validated.normalized_host, port, false).await?;
        }

        let result = self
            .invoke_sidecar(
                handle,
                "capture",
                json!({
                    "url": url,
                    "allowed_domains": cred.meta.allowed_domains,
                    "fingerprint": Value::Null,
                    "headless": headless,
                    "timeout_ms": timeout_ms,
                }),
            )
            .await?;

        let storage_state = result
            .get("storage_state")
            .cloned()
            .unwrap_or_else(|| json!({"cookies":[],"origins":[]}));
        let fingerprint = result.get("fingerprint").cloned().unwrap_or(Value::Null);

        let blob_path = blob_path_for(self.vault.vault_dir(), &cred.meta.id);
        let blob_json = Zeroizing::new(serde_json::to_vec(&BlobEnvelopeData {
            storage_state,
            fingerprint,
        })?);
        let aad = EnvelopeAad::new(&cred.meta.id, &cred.meta.handle, cred.meta.version);
        write_encrypted_blob(&blob_path, self.vault.master_key(), &aad, &blob_json)?;

        let now = now_rfc3339();
        let sess = self.vault.upsert_session(SessionRecord {
            credential_id: cred.meta.id.clone(),
            status: SessionStatus::Active,
            expires_at: None,
            last_refreshed_at: Some(now.clone()),
            last_heartbeat_at: None,
            heartbeat_interval_secs: 0,
            encrypted_blob_path: Some(blob_path.to_string_lossy().into_owned()),
            recipe_name: recipe.map(str::to_string),
            last_error: None,
            updated_at: now,
        })?;

        let _ = self.vault.append_audit(NewAuditEvent {
            agent_name: "user".to_string(),
            action: "browser_capture".to_string(),
            handle: Some(handle.to_string()),
            target_host: url::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string)),
            decision: AuditDecision::Allow,
            reason: "web_session_captured_and_sealed".to_string(),
        });

        Ok(sess)
    }

    /// Execute an action inside the isolated Playwright sidecar using the decrypted `.smxblob`
    /// session state, optionally auto-healing on logout without exposing credentials to the agent.
    pub async fn exec_action(
        &self,
        agent_name: &str,
        handle: &str,
        action: BrowserActionParams,
        auto_heal: bool,
    ) -> Result<BrowserActionOutcome> {
        let cred = self
            .vault
            .get_credential_by_handle(handle)?
            .ok_or_else(|| LifecycleError::NotFound(format!("handle '{handle}' not found")))?;

        if let Some(ref target_url) = action.url {
            let validated = self.policy.evaluate_url(
                handle,
                target_url,
                "GET",
                &cred.meta.allowed_domains,
                &cred.meta.injection_policy,
            )?;
            if !self.policy.allow_loopback_for_tests {
                let port = url::Url::parse(target_url)
                    .ok()
                    .and_then(|u| u.port_or_known_default())
                    .unwrap_or(443);
                sealmux_policy::validate_resolved_ips(&validated.normalized_host, port, false)
                    .await?;
            }
        }

        let session = self.vault.get_session(&cred.meta.id)?;
        let blob_path = session
            .as_ref()
            .and_then(|s| s.encrypted_blob_path.as_deref())
            .map(PathBuf::from)
            .unwrap_or_else(|| blob_path_for(self.vault.vault_dir(), &cred.meta.id));

        if !blob_path.is_file() {
            return Err(LifecycleError::NeedsHuman {
                handle: handle.to_string(),
                reason: format!(
                    "no captured browser session for '{handle}'; run `sealmux capture <url> --handle {handle}`"
                ),
            });
        }

        let aad = EnvelopeAad::new(&cred.meta.id, &cred.meta.handle, cred.meta.version);
        let decrypted = read_encrypted_blob(&blob_path, self.vault.master_key(), &aad)?;
        let envelope: BlobEnvelopeData = serde_json::from_slice(&decrypted)?;

        let recipe_name = session
            .as_ref()
            .and_then(|s| s.recipe_name.clone())
            .or_else(|| match cred.payload() {
                CredentialPayload::WebSession { recipe, .. } => recipe.clone(),
                _ => None,
            });
        let recipe_json = match recipe_name.as_deref() {
            Some(name) => Some(self.load_recipe_json(name)?),
            None => None,
        };

        let mut variables = HashMap::new();
        if let CredentialPayload::WebSession { login_url, .. } = cred.payload() {
            variables.insert("login_url".to_string(), login_url.clone());
        } else if let CredentialPayload::LoginPassword {
            login_url: Some(lu),
            ..
        } = cred.payload()
        {
            variables.insert("login_url".to_string(), lu.clone());
        }

        let result = self
            .invoke_sidecar(
                handle,
                "exec",
                json!({
                    "storage_state": envelope.storage_state,
                    "fingerprint": envelope.fingerprint,
                    "allowed_domains": cred.meta.allowed_domains,
                    "action": action,
                    "auto_heal": auto_heal,
                    "recipe": recipe_json,
                    "variables": variables,
                    "headless": true,
                    "timeout_ms": 30_000,
                }),
            )
            .await?;

        if let Some(new_state) = result.get("storage_state") {
            let updated_blob = Zeroizing::new(serde_json::to_vec(&BlobEnvelopeData {
                storage_state: new_state.clone(),
                fingerprint: envelope.fingerprint,
            })?);
            write_encrypted_blob(&blob_path, self.vault.master_key(), &aad, &updated_blob)?;
        }

        let healed = result
            .get("healed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let logged_out = result
            .get("logged_out_detected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let final_url = result
            .get("final_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let status = result
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok());

        let raw_output = result.get("output").cloned().unwrap_or(Value::Null);
        let raw_output_str = serde_json::to_string(&raw_output)?;
        let (scrubbed_str, scrub_report) = self.dlp.scrub_text(&raw_output_str);
        let scrubbed_output: Value =
            serde_json::from_str(&scrubbed_str).unwrap_or(Value::String(scrubbed_str));

        let now = now_rfc3339();
        if let Some(mut sess) = session {
            sess.status = SessionStatus::Active;
            if healed {
                sess.last_refreshed_at = Some(now.clone());
            }
            sess.last_error = None;
            sess.updated_at = now;
            self.vault.upsert_session(sess)?;
        }

        let decision = if scrub_report.was_scrubbed() {
            AuditDecision::Scrubbed
        } else {
            AuditDecision::Allow
        };
        let _ = self.vault.append_audit(NewAuditEvent {
            agent_name: agent_name.to_string(),
            action: if healed {
                "browser_heal".to_string()
            } else {
                "browser_action".to_string()
            },
            handle: Some(handle.to_string()),
            target_host: url::Url::parse(&final_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string)),
            decision,
            reason: format!(
                "action={} healed={} scrubbed={}",
                action.action_type, healed, scrub_report.total_redactions
            ),
        });

        Ok(BrowserActionOutcome {
            output: scrubbed_output,
            final_url,
            status,
            logged_out_detected: logged_out,
            healed,
        })
    }

    async fn invoke_sidecar(&self, handle: &str, cmd: &str, params: Value) -> Result<Value> {
        // The sidecar enforces `timeout_ms` itself; this only catches a sidecar that hangs.
        // Dropping the future kills the process (`kill_on_drop`).
        let command_ms = params["timeout_ms"].as_u64().unwrap_or(0);
        let deadline = std::time::Duration::from_millis(command_ms.saturating_add(30_000));
        tokio::time::timeout(deadline, self.run_sidecar(handle, cmd, params))
            .await
            .map_err(|_| LifecycleError::Sidecar {
                code: "timeout".to_string(),
                message: format!("browser sidecar did not answer within {deadline:?}"),
            })?
    }

    async fn run_sidecar(&self, handle: &str, cmd: &str, params: Value) -> Result<Value> {
        let node = which::which("node").map_err(|_| {
            LifecycleError::SidecarUnavailable(format!(
                "Node.js runtime not found. {SIDECAR_INSTALL_HINT}"
            ))
        })?;
        let script = self
            .sidecar_script
            .as_ref()
            .filter(|p| p.is_file())
            .ok_or_else(|| LifecycleError::SidecarUnavailable(SIDECAR_INSTALL_HINT.to_string()))?;

        let mut child = Command::new(node)
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;

        // An unread pipe blocks the sidecar once its buffer is full.
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::debug!("sidecar stderr: {line}");
                }
            });
        }

        let mut stdin = child.stdin.take().ok_or_else(|| LifecycleError::Sidecar {
            code: "internal".to_string(),
            message: "failed to capture sidecar stdin".to_string(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| LifecycleError::Sidecar {
            code: "internal".to_string(),
            message: "failed to capture sidecar stdout".to_string(),
        })?;

        let mut lines = BufReader::new(stdout).lines();

        // Wait for initial `ready` frame
        let first_line = lines
            .next_line()
            .await?
            .ok_or_else(|| LifecycleError::Sidecar {
                code: "internal".to_string(),
                message: "sidecar exited before emitting ready message".to_string(),
            })?;
        match serde_json::from_str::<SidecarOutMsg>(&first_line)? {
            SidecarOutMsg::Ready { playwright, .. } => {
                if !playwright && cmd != "ping" {
                    let _ = child.kill().await;
                    return Err(LifecycleError::SidecarUnavailable(
                        SIDECAR_INSTALL_HINT.to_string(),
                    ));
                }
            }
            _ => {
                let _ = child.kill().await;
                return Err(LifecycleError::Sidecar {
                    code: "internal".to_string(),
                    message: "expected ready frame first from sidecar".to_string(),
                });
            }
        }

        let req_id = uuid::Uuid::new_v4().to_string();
        let req_frame = serde_json::to_string(&json!({
            "type": "request",
            "id": req_id,
            "cmd": cmd,
            "params": params,
        }))?;
        stdin.write_all(req_frame.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;

        let mut final_result: Option<Result<Value>> = None;
        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg: SidecarOutMsg = serde_json::from_str(trimmed)?;
            match msg {
                SidecarOutMsg::Log { level, message } => {
                    tracing::debug!(sidecar_level = %level, "{message}");
                }
                SidecarOutMsg::Need {
                    id, what, filter, ..
                } => {
                    let reply = match self.resolve_need(handle, &what, filter.as_ref()).await {
                        Ok(val) => json!({ "type": "provide", "id": id, "value": val.as_str() }),
                        Err(e) => json!({ "type": "provide", "id": id, "error": e.to_string() }),
                    };
                    let reply_line = Zeroizing::new(serde_json::to_string(&reply)?);
                    stdin.write_all(reply_line.as_bytes()).await?;
                    stdin.write_all(b"\n").await?;
                    stdin.flush().await?;
                }
                SidecarOutMsg::Response {
                    id,
                    ok,
                    result,
                    error,
                } if id == req_id => {
                    if ok {
                        final_result = Some(Ok(result.unwrap_or(Value::Null)));
                    } else if let Some(err) = error {
                        if err.code == "playwright_unavailable" {
                            final_result =
                                Some(Err(LifecycleError::SidecarUnavailable(err.message)));
                        } else {
                            final_result = Some(Err(LifecycleError::Sidecar {
                                code: err.code,
                                message: err.message,
                            }));
                        }
                    } else {
                        final_result = Some(Err(LifecycleError::Sidecar {
                            code: "internal".to_string(),
                            message: "sidecar returned error without details".to_string(),
                        }));
                    }
                    break;
                }
                _ => {}
            }
        }

        let shutdown_line = serde_json::to_string(&json!({
            "type": "request",
            "id": "shutdown-1",
            "cmd": "shutdown",
            "params": {},
        }))?;
        let _ = stdin.write_all(shutdown_line.as_bytes()).await;
        let _ = stdin.write_all(b"\n").await;
        let _ = stdin.flush().await;
        drop(stdin);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), child.wait()).await;

        final_result.unwrap_or_else(|| {
            Err(LifecycleError::Sidecar {
                code: "internal".to_string(),
                message: "sidecar terminated before sending command response".to_string(),
            })
        })
    }

    async fn resolve_need(
        &self,
        handle: &str,
        what: &str,
        filter: Option<&NeedMailFilter>,
    ) -> Result<Zeroizing<String>> {
        let cred = self
            .vault
            .get_credential_by_handle(handle)?
            .ok_or_else(|| LifecycleError::NotFound(format!("handle '{handle}' not found")))?;

        match what {
            "username" => cred
                .payload()
                .resolve_field(Some("username"))
                .map(|s| Zeroizing::new(s.expose_secret().to_string()))
                .ok_or_else(|| LifecycleError::NotFound(format!("no username on '{handle}'"))),
            "password" => cred
                .payload()
                .resolve_field(Some("password"))
                .map(|s| Zeroizing::new(s.expose_secret().to_string()))
                .ok_or_else(|| LifecycleError::NotFound(format!("no password on '{handle}'"))),
            "totp" => {
                let seed = cred.payload().resolve_field(Some("totp")).ok_or_else(|| {
                    LifecycleError::NotFound(format!("no TOTP seed on '{handle}'"))
                })?;
                let code = generate_totp_now(seed.expose_secret())?;
                Ok(Zeroizing::new(code))
            }
            "mail_otp" => {
                let mail = self.mail.as_ref().ok_or_else(|| {
                    LifecycleError::Mail("mail engine unavailable for mail_otp".to_string())
                })?;
                let mail_handle = cred
                    .meta
                    .tags
                    .iter()
                    .find_map(|t| t.strip_prefix("mail_handle:"))
                    .unwrap_or(handle);
                let res = mail
                    .extract_verification_code(
                        "sidecar-healer",
                        mail_handle,
                        filter.and_then(|f| f.sender_contains.as_deref()),
                        filter.and_then(|f| f.subject_contains.as_deref()),
                        filter.and_then(|f| f.max_age_secs),
                    )
                    .await?;
                res.code.map(Zeroizing::new).ok_or_else(|| {
                    LifecycleError::Mail("no matching OTP code in mailbox".to_string())
                })
            }
            other => Err(LifecycleError::Sidecar {
                code: "invalid_request".to_string(),
                message: format!("unsupported secret request '{other}'"),
            }),
        }
    }
}

#[async_trait]
impl SessionKeeper for BrowserSidecarCoordinator {
    async fn tick_keepalive(&self) -> Result<usize> {
        let sessions = self.vault.list_sessions()?;
        let now = time::OffsetDateTime::now_utc();
        let mut pinged = 0usize;

        for (handle, kind, mut sess) in sessions {
            if kind != sealmux_core::CredentialKind::WebSession
                || sess.heartbeat_interval_secs <= 0
                || sess.status == SessionStatus::NeedsHuman
            {
                continue;
            }
            let due = match sess.last_heartbeat_at.as_deref() {
                None => true,
                Some(ts) => {
                    time::OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339)
                        .map(|last| (now - last).whole_seconds() >= sess.heartbeat_interval_secs)
                        .unwrap_or(true)
                }
            };
            if !due {
                continue;
            }

            let Some(cred) = self.vault.get_credential_by_handle(&handle)? else {
                continue;
            };
            let target_url = match cred.payload() {
                CredentialPayload::WebSession {
                    keepalive_url,
                    login_url,
                    ..
                } => keepalive_url.clone().unwrap_or_else(|| login_url.clone()),
                _ => continue,
            };

            if !self.is_sidecar_present() {
                continue;
            }

            let validated = match self.policy.evaluate_url(
                &handle,
                &target_url,
                "GET",
                &cred.meta.allowed_domains,
                &cred.meta.injection_policy,
            ) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(handle = %handle, error = %e, "keep-alive URL blocked by policy");
                    continue;
                }
            };
            if !self.policy.allow_loopback_for_tests {
                let port = url::Url::parse(&target_url)
                    .ok()
                    .and_then(|u| u.port_or_known_default())
                    .unwrap_or(443);
                if let Err(e) =
                    sealmux_policy::validate_resolved_ips(&validated.normalized_host, port, false)
                        .await
                {
                    tracing::warn!(handle = %handle, error = %e, "keep-alive DNS SSRF blocked");
                    continue;
                }
            }

            match self
                .exec_action(
                    "keepalive",
                    &handle,
                    BrowserActionParams {
                        action_type: "navigate".to_string(),
                        url: Some(target_url),
                        selector: None,
                        value: None,
                    },
                    true,
                )
                .await
            {
                Ok(_) => {
                    sess.last_heartbeat_at = Some(now_rfc3339());
                    sess.status = SessionStatus::Active;
                    sess.updated_at = now_rfc3339();
                    let _ = self.vault.upsert_session(sess);
                    pinged += 1;
                }
                Err(e) => {
                    tracing::warn!(handle = %handle, error = %e, "keep-alive heartbeat failed");
                }
            }
        }
        Ok(pinged)
    }
}

#[async_trait]
impl AuthHealer for BrowserSidecarCoordinator {
    async fn heal_session(&self, handle: &str, recipe_name: &str) -> Result<SessionRecord> {
        let cred = self
            .vault
            .get_credential_by_handle(handle)?
            .ok_or_else(|| LifecycleError::NotFound(format!("handle '{handle}' not found")))?;
        let session = self.vault.get_session(&cred.meta.id)?;
        let blob_path = session
            .as_ref()
            .and_then(|s| s.encrypted_blob_path.as_deref())
            .map(PathBuf::from)
            .unwrap_or_else(|| blob_path_for(self.vault.vault_dir(), &cred.meta.id));

        let aad = EnvelopeAad::new(&cred.meta.id, &cred.meta.handle, cred.meta.version);
        let (existing_state, fingerprint) = if blob_path.is_file() {
            let decrypted = read_encrypted_blob(&blob_path, self.vault.master_key(), &aad)?;
            let env: BlobEnvelopeData = serde_json::from_slice(&decrypted)?;
            (Some(env.storage_state), env.fingerprint)
        } else {
            (
                None,
                json!({
                    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                    "viewport": { "width": 1280, "height": 800 },
                    "locale": "en-US",
                    "timezone_id": "UTC"
                }),
            )
        };

        let recipe_json = self.load_recipe_json(recipe_name)?;
        let mut variables = HashMap::new();
        if let CredentialPayload::WebSession { login_url, .. } = cred.payload() {
            variables.insert("login_url".to_string(), login_url.clone());
        } else if let CredentialPayload::LoginPassword {
            login_url: Some(lu),
            ..
        } = cred.payload()
        {
            variables.insert("login_url".to_string(), lu.clone());
        }

        let res = self
            .invoke_sidecar(
                handle,
                "heal",
                json!({
                    "storage_state": existing_state,
                    "fingerprint": fingerprint,
                    "allowed_domains": cred.meta.allowed_domains,
                    "recipe": recipe_json,
                    "variables": variables,
                    "headless": true,
                    "timeout_ms": 60_000,
                }),
            )
            .await?;

        let new_state = res
            .get("storage_state")
            .cloned()
            .unwrap_or_else(|| json!({"cookies":[],"origins":[]}));
        let sealed = Zeroizing::new(serde_json::to_vec(&BlobEnvelopeData {
            storage_state: new_state,
            fingerprint,
        })?);
        write_encrypted_blob(&blob_path, self.vault.master_key(), &aad, &sealed)?;

        let now = now_rfc3339();
        let updated = self.vault.upsert_session(SessionRecord {
            credential_id: cred.meta.id,
            status: SessionStatus::Active,
            expires_at: session.as_ref().and_then(|s| s.expires_at.clone()),
            last_refreshed_at: Some(now.clone()),
            last_heartbeat_at: session.as_ref().and_then(|s| s.last_heartbeat_at.clone()),
            heartbeat_interval_secs: session
                .as_ref()
                .map(|s| s.heartbeat_interval_secs)
                .unwrap_or(0),
            encrypted_blob_path: Some(blob_path.to_string_lossy().into_owned()),
            recipe_name: Some(recipe_name.to_string()),
            last_error: None,
            updated_at: now,
        })?;
        Ok(updated)
    }
}

fn discover_sidecar_script_for_vault(vault_dir: Option<&Path>) -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("SEALMUX_SIDECAR_PATH") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let mut candidates = Vec::new();
    if let Some(vdir) = vault_dir {
        candidates.push(vdir.join("sidecar-browser/dist/cli.js"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("sidecar-browser/dist/cli.js"));
        candidates.push(cwd.join("../sidecar-browser/dist/cli.js"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("sidecar-browser/dist/cli.js"));
        candidates.push(dir.join("../../sidecar-browser/dist/cli.js"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn discover_recipes_dir() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("recipes/web-healers"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("recipes/web-healers"));
        candidates.push(dir.join("../../recipes/web-healers"));
    }
    candidates.into_iter().find(|p| p.is_dir())
}
