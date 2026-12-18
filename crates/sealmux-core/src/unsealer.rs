use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{
    MASTER_KEY_LEN, MasterKey, decrypt_envelope, derive_key_argon2id, encrypt_envelope,
};
use crate::error::{CoreError, Result};

const KEYRING_SERVICE: &str = "sealmux.vault.v1";
const KEYFILE_AAD: &[u8] = b"sealmux.keyfile.v1";

/// Stable identity of a vault directory for keyring accounts and keyfile key derivation.
/// The same folder spelled differently (`/` vs `\`, letter case, trailing separator, `..`,
/// symlink or junction) must map to the same key, or the vault becomes undecryptable.
/// For an ordinary absolute path this equals the plain path string, so existing vaults keep working.
pub fn vault_identity(vault_dir: &Path) -> String {
    let path = fs::canonicalize(vault_dir).unwrap_or_else(|_| vault_dir.to_path_buf());
    let text = path.to_string_lossy();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
}

/// Abstraction over secure local or hardware-backed DEK storage/unsealing.
pub trait KeyUnsealer: Send + Sync {
    /// Human-readable unsealer identifier (`os-keyring`, `machine-keyfile`, etc.).
    fn name(&self) -> &'static str;

    /// Returns `true` when operating via a headless filesystem fallback rather than OS keyring/HSM.
    fn is_headless_fallback(&self) -> bool;

    /// Persist the Data Encryption Key securely.
    fn seal_dek(&self, dek: &MasterKey) -> Result<()>;

    /// Retrieve and unseal the Data Encryption Key, returning `None` if uninitialized.
    fn unseal_dek(&self) -> Result<Option<MasterKey>>;

    /// Delete the sealed DEK entry.
    fn clear_dek(&self) -> Result<()>;
}

/// Unsealer backed by the native OS secure credential store via `keyring`.
#[derive(Debug, Clone)]
pub struct OsKeyringUnsealer {
    account: String,
}

impl OsKeyringUnsealer {
    /// Create a keyring unsealer scoped to a vault identifier/account name.
    pub fn new(account: impl Into<String>) -> Self {
        Self {
            account: account.into(),
        }
    }

    /// Check whether the native OS keyring backend initialized cleanly.
    pub fn is_available() -> bool {
        keyring::Entry::store_status().is_ok()
    }

    fn entry(&self) -> Result<keyring::Entry> {
        keyring::Entry::new(KEYRING_SERVICE, &self.account)
            .map_err(|e| CoreError::Unsealer(format!("keyring init error: {e}")))
    }
}

impl KeyUnsealer for OsKeyringUnsealer {
    fn name(&self) -> &'static str {
        "os-keyring"
    }

    fn is_headless_fallback(&self) -> bool {
        false
    }

    fn seal_dek(&self, dek: &MasterKey) -> Result<()> {
        let encoded = Zeroizing::new(B64.encode(dek.as_bytes()));
        self.entry()?
            .set_password(&encoded)
            .map_err(|e| CoreError::Unsealer(format!("failed to seal DEK in OS keyring: {e}")))
    }

    fn unseal_dek(&self) -> Result<Option<MasterKey>> {
        let entry = self.entry()?;
        match entry.get_password() {
            Ok(encoded) => {
                let encoded = Zeroizing::new(encoded);
                let decoded = Zeroizing::new(
                    B64.decode(encoded.as_bytes())
                        .map_err(|e| CoreError::Unsealer(format!("corrupt keyring DEK: {e}")))?,
                );
                MasterKey::from_slice(&decoded).map(Some)
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(CoreError::Unsealer(format!(
                "failed to read DEK from OS keyring: {e}"
            ))),
        }
    }

    fn clear_dek(&self) -> Result<()> {
        match self.entry()?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(CoreError::Unsealer(format!(
                "failed to delete DEK from OS keyring: {e}"
            ))),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyfileDocument {
    version: u32,
    salt_b64: String,
    nonce_ignored: Option<bool>,
    wrapped_dek_b64: String,
}

/// Permission-hardened machine-bound DEK unsealer for headless Linux, WSL2, and CI environments.
#[derive(Debug, Clone)]
pub struct MachineKeyfileUnsealer {
    keyfile_path: PathBuf,
}

impl MachineKeyfileUnsealer {
    /// Construct a keyfile unsealer storing sealed key material at `keyfile_path`.
    pub fn new(keyfile_path: impl Into<PathBuf>) -> Self {
        Self {
            keyfile_path: keyfile_path.into(),
        }
    }

    /// Derive the machine-bound wrapping key from OS machine UID, user identity, canonical path, and salt.
    fn derive_wrapping_key(&self, salt: &[u8; 32]) -> Result<MasterKey> {
        let uid = machine_uid::get().unwrap_or_else(|_| "sealmux-ephemeral-uid".to_string());
        let user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "sealmux-user".to_string());
        let canonical =
            vault_identity(self.keyfile_path.parent().unwrap_or_else(|| Path::new(".")));
        let material = Zeroizing::new(format!("sealmux.keyfile.v1|{uid}|{user}|{canonical}"));
        derive_key_argon2id(material.as_bytes(), salt)
    }

    fn check_permissions(&self) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(&self.keyfile_path)?;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(CoreError::Unsealer(format!(
                    "keyfile {} has overly permissive mode {mode:#o}; expected 0600",
                    self.keyfile_path.display()
                )));
            }
        }
        Ok(())
    }
}

impl KeyUnsealer for MachineKeyfileUnsealer {
    fn name(&self) -> &'static str {
        "machine-keyfile"
    }

    fn is_headless_fallback(&self) -> bool {
        true
    }

    fn seal_dek(&self, dek: &MasterKey) -> Result<()> {
        if let Some(parent) = self.keyfile_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt)
            .map_err(|e| CoreError::Unsealer(format!("salt csprng error: {e}")))?;

        let wrapping_key = self.derive_wrapping_key(&salt)?;
        let wrapped = encrypt_envelope(&wrapping_key, dek.as_bytes(), KEYFILE_AAD)?;
        let doc = KeyfileDocument {
            version: 1,
            salt_b64: B64.encode(salt),
            nonce_ignored: None,
            wrapped_dek_b64: B64.encode(&wrapped),
        };
        let bytes = serde_json::to_vec_pretty(&doc)?;

        let parent = self.keyfile_path.parent().unwrap_or_else(|| Path::new("."));
        let tmp_path = parent.join(format!(".master.keyfile.tmp.{}", uuid::Uuid::new_v4()));

        {
            let mut f = open_private_file(&tmp_path)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }

        fs::rename(&tmp_path, &self.keyfile_path)?;
        Ok(())
    }

    fn unseal_dek(&self) -> Result<Option<MasterKey>> {
        if !self.keyfile_path.exists() {
            return Ok(None);
        }
        self.check_permissions()?;
        let data = fs::read(&self.keyfile_path)?;
        let doc: KeyfileDocument = serde_json::from_slice(&data)?;
        if doc.version != 1 {
            return Err(CoreError::Unsealer(format!(
                "unsupported keyfile version {}",
                doc.version
            )));
        }
        let salt_vec = B64
            .decode(doc.salt_b64.as_bytes())
            .map_err(|e| CoreError::Unsealer(format!("invalid keyfile salt: {e}")))?;
        let salt: [u8; 32] = salt_vec
            .try_into()
            .map_err(|_| CoreError::Unsealer("keyfile salt must be 32 bytes".to_string()))?;
        let wrapped = B64
            .decode(doc.wrapped_dek_b64.as_bytes())
            .map_err(|e| CoreError::Unsealer(format!("invalid wrapped DEK: {e}")))?;

        let wrapping_key = self.derive_wrapping_key(&salt)?;
        let raw = decrypt_envelope(&wrapping_key, &wrapped, KEYFILE_AAD)?;
        if raw.len() != MASTER_KEY_LEN {
            return Err(CoreError::Unsealer(
                "unwrapped DEK has wrong length".to_string(),
            ));
        }
        MasterKey::from_slice(&raw).map(Some)
    }

    fn clear_dek(&self) -> Result<()> {
        if self.keyfile_path.exists() {
            fs::remove_file(&self.keyfile_path)?;
        }
        Ok(())
    }
}

/// Composite unsealer that prefers OS keyring and falls back to `MachineKeyfileUnsealer`.
#[derive(Debug, Clone)]
pub struct AutoUnsealer {
    keyring: OsKeyringUnsealer,
    keyfile: MachineKeyfileUnsealer,
    force_headless: bool,
}

impl AutoUnsealer {
    /// Create an `AutoUnsealer` scoped to `vault_dir` and `account`.
    pub fn new(vault_dir: &Path, account: impl Into<String>, force_headless: bool) -> Self {
        Self {
            keyring: OsKeyringUnsealer::new(account),
            keyfile: MachineKeyfileUnsealer::new(vault_dir.join("master.keyfile")),
            force_headless,
        }
    }

    fn use_keyring(&self) -> bool {
        !self.force_headless && OsKeyringUnsealer::is_available()
    }
}

impl KeyUnsealer for AutoUnsealer {
    fn name(&self) -> &'static str {
        if self.use_keyring() {
            "os-keyring"
        } else {
            "machine-keyfile"
        }
    }

    fn is_headless_fallback(&self) -> bool {
        !self.use_keyring()
    }

    fn seal_dek(&self, dek: &MasterKey) -> Result<()> {
        if self.use_keyring() {
            match self.keyring.seal_dek(dek) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "OS keyring sealing failed; falling back to permission-hardened machine keyfile"
                    );
                }
            }
        }
        self.keyfile.seal_dek(dek)
    }

    fn unseal_dek(&self) -> Result<Option<MasterKey>> {
        if self.use_keyring() {
            match self.keyring.unseal_dek() {
                Ok(Some(key)) => return Ok(Some(key)),
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "OS keyring unsealing failed; checking machine keyfile fallback"
                    );
                }
            }
        }
        self.keyfile.unseal_dek()
    }

    fn clear_dek(&self) -> Result<()> {
        let _ = self.keyring.clear_dek();
        self.keyfile.clear_dek()
    }
}

/// Ephemeral in-memory unsealer strictly for isolated test suites without touching host OS credential stores.
#[derive(Debug, Default)]
pub struct InMemoryUnsealer {
    inner: Mutex<Option<MasterKey>>,
}

impl InMemoryUnsealer {
    /// Create an empty in-memory unsealer.
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyUnsealer for InMemoryUnsealer {
    fn name(&self) -> &'static str {
        "in-memory"
    }

    fn is_headless_fallback(&self) -> bool {
        true
    }

    fn seal_dek(&self, dek: &MasterKey) -> Result<()> {
        *self
            .inner
            .lock()
            .map_err(|_| CoreError::Unsealer("mutex poisoned".to_string()))? = Some(dek.clone());
        Ok(())
    }

    fn unseal_dek(&self) -> Result<Option<MasterKey>> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| CoreError::Unsealer("mutex poisoned".to_string()))?
            .clone())
    }

    fn clear_dek(&self) -> Result<()> {
        *self
            .inner
            .lock()
            .map_err(|_| CoreError::Unsealer("mutex poisoned".to_string()))? = None;
        Ok(())
    }
}

/// Open a new private file with `0600` mode on Unix.
pub(crate) fn open_private_file(path: &Path) -> Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

/// Convenience helper returning `Arc<dyn KeyUnsealer>` for a vault directory.
pub fn default_unsealer_for_dir(vault_dir: &Path, force_headless: bool) -> Arc<dyn KeyUnsealer> {
    // The directory must exist so its identity is the same before and after `init` creates it.
    let _ = fs::create_dir_all(vault_dir);
    let account = vault_identity(vault_dir);
    Arc::new(AutoUnsealer::new(vault_dir, account, force_headless))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_keyfile_unseals_when_vault_path_is_spelled_differently() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("sub")).expect("subdir");
        let dek = MasterKey::generate().expect("dek");
        MachineKeyfileUnsealer::new(dir.path().join("master.keyfile"))
            .seal_dek(&dek)
            .expect("seal");

        let mut spellings = vec![dir.path().join("sub").join("..").join("master.keyfile")];
        if cfg!(windows) {
            let forward = dir.path().to_string_lossy().replace('\\', "/");
            spellings.push(PathBuf::from(format!("{forward}/master.keyfile")));
            let upper = dir.path().to_string_lossy().to_uppercase();
            spellings.push(PathBuf::from(upper).join("master.keyfile"));
        }
        for path in spellings {
            let got = MachineKeyfileUnsealer::new(&path)
                .unseal_dek()
                .unwrap_or_else(|e| panic!("unseal via {}: {e}", path.display()))
                .expect("dek present");
            assert_eq!(got.as_bytes(), dek.as_bytes(), "{}", path.display());
        }
    }

    #[test]
    fn machine_keyfile_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("master.keyfile");
        let unsealer = MachineKeyfileUnsealer::new(&path);

        assert!(unsealer.unseal_dek().expect("empty").is_none());

        let dek = MasterKey::generate().expect("dek");
        unsealer.seal_dek(&dek).expect("seal");
        assert!(path.exists());

        let restored = unsealer.unseal_dek().expect("unseal").expect("present");
        assert_eq!(dek.as_bytes(), restored.as_bytes());

        unsealer.clear_dek().expect("clear");
        assert!(!path.exists());
    }
}
