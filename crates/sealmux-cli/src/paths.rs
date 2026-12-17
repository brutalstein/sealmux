use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use sealmux_core::crypto::sha256_hex;
use sealmux_core::unsealer::{KeyUnsealer, default_unsealer_for_dir};
use sealmux_core::{MasterKey, SqliteVault};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

/// Default MCP & Web UI daemon loopback port.
pub const DEFAULT_DAEMON_PORT: u16 = 47821;
/// Default egress MITM proxy loopback port.
pub const DEFAULT_PROXY_PORT: u16 = 47822;

/// Determine the effective home directory, honoring `SEALMUX_TEST_HOME` / `HOME` overrides so
/// isolated test suites never touch the developer's real profile.
pub fn resolve_home_dir() -> PathBuf {
    if let Some(v) = std::env::var_os("SEALMUX_TEST_HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(v);
    }
    if let Some(v) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(v);
    }
    #[cfg(windows)]
    if let Some(v) = std::env::var_os("USERPROFILE").filter(|s| !s.is_empty()) {
        return PathBuf::from(v);
    }
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

/// Determine the SealMux vault directory (`--vault`, `SEALMUX_HOME`, or `~/.sealmux`).
pub fn resolve_vault_dir(override_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = override_dir {
        return dir.to_path_buf();
    }
    if let Some(env_dir) = std::env::var_os("SEALMUX_HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(env_dir);
    }
    resolve_home_dir().join(".sealmux")
}

/// Determine the optional OS roaming/config directory for connector discovery (`APPDATA` / `XDG_CONFIG_HOME`).
pub fn resolve_app_data_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    if let Some(v) = std::env::var_os("APPDATA").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(v));
    }
    #[cfg(not(windows))]
    if let Some(v) = std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(v));
    }
    dirs::config_dir()
}

/// Return true if headless file-based key sealing should be preferred for `vault_dir`.
pub fn should_use_headless(explicit_headless: bool, vault_dir: &Path) -> bool {
    explicit_headless
        || vault_dir.join("master.keyfile").exists()
        || std::env::var("SEALMUX_HEADLESS").ok().as_deref() == Some("1")
}

/// Open an initialized SealMux vault (or initialize a new one when `create_if_missing == true`).
pub fn open_vault(
    vault_dir: &Path,
    create_if_missing: bool,
    force_headless: bool,
) -> Result<(Arc<SqliteVault>, Arc<dyn KeyUnsealer>, MasterKey)> {
    let headless = should_use_headless(force_headless, vault_dir);
    let db_path = vault_dir.join("vault.db");

    if !create_if_missing && !db_path.exists() {
        bail!(
            "SealMux vault not found at '{}'. Run `sealmux init` first.",
            vault_dir.display()
        );
    }

    fs::create_dir_all(vault_dir)
        .with_context(|| format!("failed to create vault directory '{}'", vault_dir.display()))?;

    let unsealer = default_unsealer_for_dir(vault_dir, headless);
    let dek = match unsealer.unseal_dek()? {
        Some(existing) => existing,
        None => {
            if !create_if_missing {
                bail!(
                    "Master key not found in '{}' for vault '{}'. Restore with `sealmux recovery restore` or re-run `sealmux init`.",
                    unsealer.name(),
                    vault_dir.display()
                );
            }
            let fresh = MasterKey::generate()?;
            unsealer.seal_dek(&fresh)?;
            fresh
        }
    };

    let vault = Arc::new(SqliteVault::open(vault_dir, dek.clone())?);
    Ok((vault, unsealer, dek))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredBootstrapToken {
    token_hash: String,
    expires_at: String,
}

fn bootstrap_store_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("ui-bootstrap.json")
}

/// Mint a one-time high-entropy Web UI bootstrap token and record its SHA-256 hash in
/// `<vault_dir>/ui-bootstrap.json` (TTL 5 minutes). Returns the raw token for `#bootstrap=<tok>`.
pub fn mint_disk_bootstrap_token(vault_dir: &Path) -> Result<String> {
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw)?;
    let token = hex::encode(raw);
    let hash = sha256_hex(token.as_bytes());
    let expires_at = (OffsetDateTime::now_utc() + Duration::minutes(5)).format(&Rfc3339)?;

    let path = bootstrap_store_path(vault_dir);
    let now = OffsetDateTime::now_utc();
    let mut entries: Vec<StoredBootstrapToken> = if path.exists() {
        fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<StoredBootstrapToken>>(&s).ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|e| OffsetDateTime::parse(&e.expires_at, &Rfc3339).is_ok_and(|ts| ts > now))
            .collect()
    } else {
        Vec::new()
    };

    entries.push(StoredBootstrapToken {
        token_hash: hash,
        expires_at,
    });
    if entries.len() > 16 {
        let excess = entries.len() - 16;
        entries.drain(0..excess);
    }

    let json = serde_json::to_string_pretty(&entries)?;
    write_bootstrap_store_atomic(vault_dir, &path, json.as_bytes())?;
    Ok(token)
}

fn write_bootstrap_store_atomic(vault_dir: &Path, path: &Path, content: &[u8]) -> Result<()> {
    fs::create_dir_all(vault_dir)?;
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix)?;
    let tmp_path = vault_dir.join(format!("bootstrap_tokens.{}.tmp", hex::encode(suffix)));

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> Result<()> {
        let mut file = opts.open(&tmp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

/// Atomically consume a one-time disk bootstrap token, returning `true` iff valid and unconsumed.
pub fn consume_disk_bootstrap_token(vault_dir: &Path, candidate: &str) -> bool {
    let path = bootstrap_store_path(vault_dir);
    let Ok(raw) = fs::read_to_string(&path) else {
        return false;
    };
    let Ok(entries) = serde_json::from_str::<Vec<StoredBootstrapToken>>(&raw) else {
        return false;
    };
    let cand_hash = sha256_hex(candidate.as_bytes());
    let now = OffsetDateTime::now_utc();

    let mut matched = false;
    let mut remaining = Vec::with_capacity(entries.len());
    for entry in entries {
        let unexpired = OffsetDateTime::parse(&entry.expires_at, &Rfc3339).is_ok_and(|ts| ts > now);
        if !matched
            && unexpired
            && bool::from(entry.token_hash.as_bytes().ct_eq(cand_hash.as_bytes()))
        {
            matched = true;
            continue;
        }
        if unexpired {
            remaining.push(entry);
        }
    }

    if matched {
        if remaining.is_empty() {
            let _ = fs::remove_file(&path);
        } else if let Ok(json) = serde_json::to_string_pretty(&remaining) {
            let _ = write_bootstrap_store_atomic(vault_dir, &path, json.as_bytes());
        }
    }
    matched
}
