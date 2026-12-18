use std::fs;
use std::io::Write;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{
    MASTER_KEY_LEN, MasterKey, decrypt_envelope, derive_key_argon2id, encrypt_envelope,
};
use crate::error::{CoreError, Result};
use crate::models::now_rfc3339;
use crate::unsealer::open_private_file;

const RECOVERY_AAD: &[u8] = b"sealmux.recovery.v1";
const RECOVERY_HEADER: &str = "# SealMux Encrypted Vault Recovery Kit v1\n# Keep this file separate from your recovery key. Do NOT commit to Git.\n";

/// Serialized recovery kit structure stored on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryKitFile {
    /// Format version (`1`).
    pub version: u32,
    /// Export timestamp (RFC 3339 UTC).
    pub created_at: String,
    /// Key derivation algorithm description.
    pub kdf: String,
    /// Base64-encoded 32-byte salt.
    pub salt_b64: String,
    /// Base64-encoded `XChaCha20-Poly1305(nonce || wrapped_dek)`.
    pub wrapped_dek_b64: String,
    /// Domain-separated SHA-256 fingerprint of the DEK for verification.
    pub dek_fingerprint_sha256: String,
}

/// Generate a high-entropy 192-bit formatted recovery key (8 hyphen-separated Base32 groups).
pub fn generate_recovery_key() -> Result<Zeroizing<String>> {
    let mut raw = [0u8; 25];
    getrandom::fill(&mut raw).map_err(|e| CoreError::Recovery(format!("csprng error: {e}")))?;
    let encoded = Zeroizing::new(BASE32_NOPAD.encode(&raw));
    let grouped = encoded
        .as_bytes()
        .chunks(5)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("-");
    Ok(Zeroizing::new(grouped))
}

/// Shortest passphrase accepted for a new kit. Whoever gets the file can guess offline.
const MIN_RECOVERY_PASSPHRASE_CHARS: usize = 12;

/// Wrap `dek` with `recovery_secret` using Argon2id (`m=65536, t=3, p=4`) + XChaCha20-Poly1305
/// and write the encrypted recovery kit atomically to `output_path`.
pub fn export_recovery_kit(
    dek: &MasterKey,
    output_path: &Path,
    recovery_secret: Option<&str>,
) -> Result<Zeroizing<String>> {
    let key_material = match recovery_secret {
        Some(s) if !s.trim().is_empty() => {
            if s.trim().chars().count() < MIN_RECOVERY_PASSPHRASE_CHARS {
                return Err(CoreError::Recovery(format!(
                    "recovery passphrase must have at least {MIN_RECOVERY_PASSPHRASE_CHARS} characters; leave it empty to generate a strong key"
                )));
            }
            Zeroizing::new(s.trim().to_string())
        }
        _ => generate_recovery_key()?,
    };

    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt)
        .map_err(|e| CoreError::Recovery(format!("salt csprng error: {e}")))?;

    let wrapping_key =
        derive_key_argon2id(normalize_recovery_input(&key_material).as_bytes(), &salt)?;
    let wrapped = encrypt_envelope(&wrapping_key, dek.as_bytes(), RECOVERY_AAD)?;

    let kit = RecoveryKitFile {
        version: 1,
        created_at: now_rfc3339(),
        kdf: "argon2id(m=65536,t=3,p=4)".to_string(),
        salt_b64: B64.encode(salt),
        wrapped_dek_b64: B64.encode(&wrapped),
        dek_fingerprint_sha256: dek.fingerprint_sha256(),
    };

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let json = serde_json::to_string_pretty(&kit)?;
    let content = format!("{RECOVERY_HEADER}{json}\n");

    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(".recovery-kit.tmp.{}", uuid::Uuid::new_v4()));
    {
        let mut f = open_private_file(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, output_path)?;

    Ok(key_material)
}

/// Restore a [`MasterKey`] from an exported recovery kit file and its recovery key/passphrase.
pub fn restore_recovery_kit(input_path: &Path, recovery_secret: &str) -> Result<MasterKey> {
    let raw = fs::read_to_string(input_path)?;
    let json_str = raw
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");

    let kit: RecoveryKitFile = serde_json::from_str(&json_str)
        .map_err(|e| CoreError::Recovery(format!("invalid recovery kit format: {e}")))?;

    if kit.version != 1 {
        return Err(CoreError::Recovery(format!(
            "unsupported recovery kit version {}",
            kit.version
        )));
    }

    let salt_vec = B64
        .decode(kit.salt_b64.as_bytes())
        .map_err(|e| CoreError::Recovery(format!("corrupt salt: {e}")))?;
    let salt: [u8; 32] = salt_vec
        .try_into()
        .map_err(|_| CoreError::Recovery("salt must be 32 bytes".to_string()))?;

    let wrapped = B64
        .decode(kit.wrapped_dek_b64.as_bytes())
        .map_err(|e| CoreError::Recovery(format!("corrupt wrapped DEK: {e}")))?;

    let normalized = normalize_recovery_input(recovery_secret);
    let wrapping_key = derive_key_argon2id(normalized.as_bytes(), &salt)?;
    let dek_bytes = decrypt_envelope(&wrapping_key, &wrapped, RECOVERY_AAD).map_err(|_| {
        CoreError::Recovery("invalid recovery key or corrupted recovery kit".to_string())
    })?;

    if dek_bytes.len() != MASTER_KEY_LEN {
        return Err(CoreError::Recovery(
            "decrypted DEK has unexpected length".to_string(),
        ));
    }

    let dek = MasterKey::from_slice(&dek_bytes)?;
    if dek.fingerprint_sha256() != kit.dek_fingerprint_sha256 {
        return Err(CoreError::Recovery(
            "restored DEK fingerprint mismatch".to_string(),
        ));
    }

    Ok(dek)
}

fn normalize_recovery_input(input: &str) -> Zeroizing<String> {
    Zeroizing::new(input.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_kit_export_and_restore_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kit_path = dir.path().join("sealmux-recovery.kit");
        let dek = MasterKey::generate().expect("dek");

        let recovery_key = export_recovery_kit(&dek, &kit_path, None).expect("export");
        assert!(kit_path.exists());
        assert!(recovery_key.contains('-'));

        let restored = restore_recovery_kit(&kit_path, &recovery_key).expect("restore");
        assert_eq!(dek.as_bytes(), restored.as_bytes());

        // Wrong recovery key must fail.
        assert!(restore_recovery_kit(&kit_path, "WRONG-RECOVERY-KEY").is_err());

        let weak = dir.path().join("weak.kit");
        assert!(export_recovery_kit(&dek, &weak, Some("y")).is_err());
        assert!(!weak.exists());
    }
}
