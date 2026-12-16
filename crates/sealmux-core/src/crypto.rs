use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use secrecy::{ExposeSecret, SecretBox};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CoreError, Result};

/// Size of the symmetric Data Encryption Key in bytes (256-bit).
pub const MASTER_KEY_LEN: usize = 32;
/// Size of XChaCha20-Poly1305 extended nonce in bytes.
pub const XNONCE_LEN: usize = 24;

static LOCKED_PAGES: LazyLock<Mutex<HashMap<usize, usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct MasterKeyInner {
    bytes: SecretBox<[u8; MASTER_KEY_LEN]>,
    locked_page: Option<usize>,
}

impl Drop for MasterKeyInner {
    fn drop(&mut self) {
        // Zeroize key material while the backing memory page is still locked.
        self.bytes.zeroize();
        if let Some(page) = self.locked_page
            && let Ok(mut map) = LOCKED_PAGES.lock()
            && let Some(count) = map.get_mut(&page)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&page);
                let page_size = region::page::size();
                // SAFETY: `page` was locked via `region::lock` for `page_size` bytes and has
                // zero remaining active `MasterKeyInner` references on this page.
                let _ = unsafe { region::unlock(page as *const u8, page_size) };
            }
        }
    }
}

/// Process-resident Data Encryption Key (DEK) kept inside `SecretBox` with best-effort `mlock`.
#[derive(Clone)]
pub struct MasterKey(Arc<MasterKeyInner>);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKey")
            .field("mlock_active", &self.is_memory_locked())
            .finish_non_exhaustive()
    }
}

impl MasterKey {
    /// Generate a fresh 256-bit DEK from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut raw = [0u8; MASTER_KEY_LEN];
        getrandom::fill(&mut raw).map_err(|e| CoreError::Crypto(format!("csprng failure: {e}")))?;
        Ok(Self::from_bytes(raw))
    }

    /// Construct a `MasterKey` from a 32-byte array, zeroizing the stack copy.
    pub fn from_bytes(mut raw: [u8; MASTER_KEY_LEN]) -> Self {
        let secret = SecretBox::new(Box::new(raw));
        raw.zeroize();
        let ptr = secret.expose_secret().as_ptr();
        let locked_page = lock_key_page(ptr);
        Self(Arc::new(MasterKeyInner {
            bytes: secret,
            locked_page,
        }))
    }

    /// Construct a `MasterKey` from an arbitrary byte slice of exact length 32.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let arr: [u8; MASTER_KEY_LEN] = slice.try_into().map_err(|_| {
            CoreError::Crypto(format!(
                "invalid master key length: expected {MASTER_KEY_LEN}, got {}",
                slice.len()
            ))
        })?;
        Ok(Self::from_bytes(arr))
    }

    /// Expose the raw 32-byte key material strictly for cryptographic primitives.
    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        self.0.bytes.expose_secret()
    }

    /// Whether OS virtual-memory page locking (`mlock` / `VirtualLock`) succeeded.
    pub fn is_memory_locked(&self) -> bool {
        self.0.locked_page.is_some()
    }

    /// Compute a domain-separated SHA-256 fingerprint of the DEK for verification without exposing it.
    pub fn fingerprint_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"sealmux.dek.fingerprint.v1");
        hasher.update(self.as_bytes());
        hex::encode(hasher.finalize())
    }
}

fn lock_key_page(ptr: *const u8) -> Option<usize> {
    let page = region::page::floor(ptr) as usize;
    let page_size = region::page::size();
    let mut map = LOCKED_PAGES.lock().ok()?;
    if let Some(count) = map.get_mut(&page) {
        *count += 1;
        return Some(page);
    }
    if let Ok(guard) = region::lock(page as *const u8, page_size) {
        std::mem::forget(guard);
        map.insert(page, 1);
        Some(page)
    } else {
        None
    }
}

/// Canonical Associated Authenticated Data binding encrypted payloads to their record identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeAad {
    /// Credential UUID.
    pub credential_id: String,
    /// Normalized credential handle.
    pub handle: String,
    /// Monotonic record version.
    pub version: i64,
}

impl EnvelopeAad {
    /// Construct a canonical AAD descriptor.
    pub fn new(credential_id: impl Into<String>, handle: impl Into<String>, version: i64) -> Self {
        Self {
            credential_id: credential_id.into(),
            handle: handle.into(),
            version,
        }
    }

    /// Length-prefixed canonical byte representation preventing cross-field ambiguity.
    pub fn to_bytes(&self) -> Vec<u8> {
        format!(
            "sealmux.v1|id={}:{}|handle={}:{}|v={}",
            self.credential_id.len(),
            self.credential_id,
            self.handle.len(),
            self.handle,
            self.version
        )
        .into_bytes()
    }
}

/// Encrypt `plaintext` using XChaCha20-Poly1305 with a fresh 24-byte nonce and AAD.
/// Returns `nonce (24 bytes) || ciphertext_with_poly1305_tag`.
pub fn encrypt_envelope(dek: &MasterKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; XNONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| CoreError::Crypto(format!("nonce csprng failure: {e}")))?;

    let cipher = XChaCha20Poly1305::new(dek.as_bytes().into());
    let nonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::Crypto("XChaCha20-Poly1305 encryption failed".to_string()))?;

    let mut out = Vec::with_capacity(XNONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a `nonce || ciphertext` blob produced by [`encrypt_envelope`].
pub fn decrypt_envelope(dek: &MasterKey, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < XNONCE_LEN + 16 {
        return Err(CoreError::Crypto(
            "encrypted envelope is too short or corrupted".to_string(),
        ));
    }
    let (nonce_slice, ciphertext) = blob.split_at(XNONCE_LEN);
    let nonce_arr: [u8; XNONCE_LEN] = nonce_slice
        .try_into()
        .map_err(|_| CoreError::Crypto("invalid nonce slice".to_string()))?;

    let cipher = XChaCha20Poly1305::new(dek.as_bytes().into());
    let nonce = XNonce::from(nonce_arr);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            CoreError::Crypto("AEAD tag or AAD verification failed during decryption".to_string())
        })?;
    Ok(Zeroizing::new(plaintext))
}

/// Convenience helper encrypting a credential record payload bound to [`EnvelopeAad`].
pub fn encrypt_record_envelope(
    dek: &MasterKey,
    plaintext: &[u8],
    aad: &EnvelopeAad,
) -> Result<Vec<u8>> {
    encrypt_envelope(dek, plaintext, &aad.to_bytes())
}

/// Convenience helper decrypting a credential record payload bound to [`EnvelopeAad`].
pub fn decrypt_record_envelope(
    dek: &MasterKey,
    blob: &[u8],
    aad: &EnvelopeAad,
) -> Result<Zeroizing<Vec<u8>>> {
    decrypt_envelope(dek, blob, &aad.to_bytes())
}

/// Derive a 256-bit key using Argon2id (`m=65536 KiB, t=3, p=4`).
pub fn derive_key_argon2id(secret: &[u8], salt: &[u8]) -> Result<MasterKey> {
    let params = Params::new(65_536, 3, 4, Some(MASTER_KEY_LEN))
        .map_err(|e| CoreError::Crypto(format!("invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; MASTER_KEY_LEN];
    argon2
        .hash_password_into(secret, salt, &mut out)
        .map_err(|e| CoreError::Crypto(format!("Argon2id derivation failed: {e}")))?;
    Ok(MasterKey::from_bytes(out))
}

/// Compute lowercase hex SHA-256 digest of input bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_round_trip_and_tamper_checks() {
        let key1 = MasterKey::generate().expect("key1");
        let key2 = MasterKey::generate().expect("key2");
        let aad1 = EnvelopeAad::new("id-1", "openai_prod", 1);
        let aad_swapped = EnvelopeAad::new("id-2", "other_handle", 1);
        let aad_old_ver = EnvelopeAad::new("id-1", "openai_prod", 2);

        let plaintext = b"sk-super-secret-value-123456";
        let blob = encrypt_record_envelope(&key1, plaintext, &aad1).expect("encrypt");

        let decrypted = decrypt_record_envelope(&key1, &blob, &aad1).expect("decrypt");
        assert_eq!(decrypted.as_slice(), plaintext);

        // Wrong key must fail.
        assert!(decrypt_record_envelope(&key2, &blob, &aad1).is_err());

        // Swapped handle / id AAD must fail.
        assert!(decrypt_record_envelope(&key1, &blob, &aad_swapped).is_err());

        // Version mismatch AAD must fail.
        assert!(decrypt_record_envelope(&key1, &blob, &aad_old_ver).is_err());

        // Single bit flip in ciphertext must fail.
        let mut corrupted = blob.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;
        assert!(decrypt_record_envelope(&key1, &corrupted, &aad1).is_err());
    }

    #[test]
    fn argon2id_key_derivation_is_deterministic() {
        let salt = [7u8; 32];
        let k1 = derive_key_argon2id(b"correct-horse-battery-staple", &salt).expect("k1");
        let k2 = derive_key_argon2id(b"correct-horse-battery-staple", &salt).expect("k2");
        let k3 = derive_key_argon2id(b"wrong-passphrase", &salt).expect("k3");

        assert_eq!(k1.as_bytes(), k2.as_bytes());
        assert_ne!(k1.as_bytes(), k3.as_bytes());
        assert_eq!(k1.fingerprint_sha256(), k2.fingerprint_sha256());
    }
}
