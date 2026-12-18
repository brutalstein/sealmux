use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitStatus;
use std::sync::Arc;

use sealmux_core::VaultRepository;
use sealmux_policy::issue_and_store_agent_token;
use secrecy::ExposeSecret;
use tokio::process::Command;

use crate::error::{ProxyError, Result};

/// Mapping of child environment variable name to a SealMux handle reference (e.g. `smx:openai_prod`
/// or `smx:openai_prod.bearer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEnvMapping {
    /// Target environment variable name injected into child process.
    pub env_var: String,
    /// Credential handle.
    pub handle: String,
    /// Optional sub-field selector.
    pub field: Option<String>,
}

impl RunEnvMapping {
    /// Parse `VAR=smx:<handle>` or `VAR=smx:<handle>.<field>` CLI syntax.
    pub fn parse(spec: &str) -> Result<Self> {
        let Some((var, rhs)) = spec.split_once('=') else {
            return Err(ProxyError::Runner(format!(
                "invalid --env spec '{spec}'; expected VAR=smx:<handle>"
            )));
        };
        let var = var.trim();
        let rhs = rhs.trim();
        if var.is_empty() {
            return Err(ProxyError::Runner(
                "environment variable name cannot be empty".to_string(),
            ));
        }
        let target = rhs.strip_prefix("smx:").ok_or_else(|| {
            ProxyError::Runner(format!(
                "invalid --env value '{rhs}'; expected 'smx:<handle>' or 'smx:<handle>.<field>'"
            ))
        })?;
        let (handle, field) = match target.split_once('.') {
            Some((h, f)) if !h.is_empty() && !f.is_empty() => (h.to_string(), Some(f.to_string())),
            _ => (target.to_string(), None),
        };
        if handle.is_empty() {
            return Err(ProxyError::Runner(format!("empty handle in '{spec}'")));
        }
        Ok(Self {
            env_var: var.to_string(),
            handle,
            field,
        })
    }

    /// Format the placeholder string injected into the child process environment.
    pub fn placeholder_value(&self) -> String {
        match &self.field {
            Some(f) => format!("__smx_ref_{}__{}__", self.handle, f),
            None => format!("__smx_ref_{}__", self.handle),
        }
    }
}

struct RevokeTokenGuard {
    vault: Arc<dyn VaultRepository>,
    token_id: String,
}

impl Drop for RevokeTokenGuard {
    fn drop(&mut self) {
        let _ = self.vault.revoke_agent_token_by_id(&self.token_id);
    }
}

/// Execute `program` with `args` under SealMux zero-exposure egress proxy wrapping:
/// - Mints a short-lived scoped agent token covering only the mapped handles.
/// - Sets `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (and lowercase variants) with embedded proxy auth.
/// - Sets `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and `CURL_CA_BUNDLE` to `ca_pem_path`.
/// - Sets each requested environment variable to `__smx_ref_<handle>__`.
/// - Revokes the ephemeral token immediately on exit or drop.
pub async fn run_wrapped_command(
    vault: Arc<dyn VaultRepository>,
    proxy_addr: SocketAddr,
    ca_pem_path: &Path,
    mappings: &[RunEnvMapping],
    program: &str,
    args: &[String],
) -> Result<ExitStatus> {
    let allowed_handles: Vec<String> = if mappings.is_empty() {
        vec!["*".to_string()]
    } else {
        mappings.iter().map(|m| m.handle.clone()).collect()
    };

    let minted = issue_and_store_agent_token(
        vault.as_ref(),
        format!("sealmux-run:{}", program),
        allowed_handles,
        vec!["*".to_string()],
        600,
    )?;

    let _guard = RevokeTokenGuard {
        vault: Arc::clone(&vault),
        token_id: minted.record.id.clone(),
    };

    let proxy_url = format!(
        "http://sealmux:{}@{}",
        minted.token.expose_secret(),
        proxy_addr
    );
    let ca_str = ca_pem_path.to_string_lossy().into_owned();

    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url)
        // Node's built-in fetch/http ignore *_PROXY unless this is set (Node >= 22.21 / 24.5).
        .env("NODE_USE_ENV_PROXY", "1")
        .env("SSL_CERT_FILE", &ca_str)
        .env("REQUESTS_CA_BUNDLE", &ca_str)
        .env("NODE_EXTRA_CA_CERTS", &ca_str)
        .env("CURL_CA_BUNDLE", &ca_str);

    // Windows' built-in curl (Schannel) ignores CURL_CA_BUNDLE and fails revocation checks for
    // the local CA, so point it at a curlrc that trusts the CA. A user-set CURL_HOME wins.
    if cfg!(windows)
        && std::env::var_os("CURL_HOME").is_none()
        && let Some(curl_home) = ca_pem_path.parent().map(|d| d.join("curl"))
    {
        let rc = format!(
            "cacert = \"{}\"\nssl-revoke-best-effort\n",
            ca_str.replace('\\', "/")
        );
        std::fs::create_dir_all(&curl_home)
            .and_then(|_| std::fs::write(curl_home.join(".curlrc"), &rc))
            .and_then(|_| std::fs::write(curl_home.join("_curlrc"), &rc))
            .map_err(|e| ProxyError::Runner(format!("failed to write curl config: {e}")))?;
        cmd.env("CURL_HOME", &curl_home);
    }

    for mapping in mappings {
        cmd.env(&mapping.env_var, mapping.placeholder_value());
    }

    let status = cmd
        .status()
        .await
        .map_err(|e| ProxyError::Runner(format!("failed to spawn '{program}': {e}")))?;
    Ok(status)
}
