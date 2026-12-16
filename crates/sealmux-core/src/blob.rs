use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto::{EnvelopeAad, MasterKey, decrypt_record_envelope, encrypt_record_envelope};
use crate::error::{CoreError, Result};
use crate::unsealer::open_private_file;

/// Compute the deterministic encrypted blob path for a credential ID.
pub fn blob_path_for(vault_dir: &Path, credential_id: &str) -> PathBuf {
    vault_dir
        .join("blobs")
        .join(format!("{credential_id}.smxblob"))
}

/// Compress (`zstd`) and AEAD-encrypt `plaintext_json` atomically into `blob_path`.
pub fn write_encrypted_blob(
    blob_path: &Path,
    dek: &MasterKey,
    aad: &EnvelopeAad,
    plaintext_json: &[u8],
) -> Result<()> {
    if let Some(parent) = blob_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let compressed = Zeroizing::new(
        zstd::encode_all(plaintext_json, 3)
            .map_err(|e| CoreError::Blob(format!("zstd compression failed: {e}")))?,
    );
    let sealed = encrypt_record_envelope(dek, &compressed, aad)?;

    let parent = blob_path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(".blob.tmp.{}", uuid::Uuid::new_v4()));
    {
        let mut f = open_private_file(&tmp)?;
        f.write_all(&sealed)?;
        f.sync_all()?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }

    fs::rename(&tmp, blob_path)?;
    Ok(())
}

/// Decrypt and decompress an encrypted `.smxblob` archive into `Zeroizing<Vec<u8>>`.
pub fn read_encrypted_blob(
    blob_path: &Path,
    dek: &MasterKey,
    aad: &EnvelopeAad,
) -> Result<Zeroizing<Vec<u8>>> {
    let sealed = fs::read(blob_path)?;
    let compressed = decrypt_record_envelope(dek, &sealed, aad)?;
    let decompressed = zstd::decode_all(compressed.as_slice())
        .map_err(|e| CoreError::Blob(format!("zstd decompression failed: {e}")))?;
    Ok(Zeroizing::new(decompressed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_blob_round_trip_and_aad_binding() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dek = MasterKey::generate().expect("dek");
        let path = blob_path_for(dir.path(), "cred-123");
        let aad = EnvelopeAad::new("cred-123", "portal_prod", 1);
        let payload = br#"{"cookies":[{"name":"sid","value":"secret-cookie-value"}],"origins":[]}"#;

        write_encrypted_blob(&path, &dek, &aad, payload).expect("write blob");
        assert!(path.exists());

        // Raw file must not contain plaintext cookie value.
        let raw_on_disk = fs::read(&path).expect("read raw");
        assert!(
            !raw_on_disk
                .windows(b"secret-cookie-value".len())
                .any(|w| w == b"secret-cookie-value")
        );

        let restored = read_encrypted_blob(&path, &dek, &aad).expect("read blob");
        assert_eq!(restored.as_slice(), payload);

        let wrong_aad = EnvelopeAad::new("cred-999", "portal_prod", 1);
        assert!(read_encrypted_blob(&path, &dek, &wrong_aad).is_err());
    }
}
