use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use http::uri::Authority;
use hudsucker::certificate_authority::CertificateAuthority;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, string::Ia5String,
};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sealmux_core::MasterKey;
use sealmux_core::crypto::{decrypt_envelope, encrypt_envelope};
use secrecy::zeroize::Zeroizing;
use time::{Duration, OffsetDateTime};

use crate::error::{ProxyError, Result};

const CA_KEY_AAD: &[u8] = b"sealmux.root-ca.key.v1";
const LEAF_TTL_SECS: i64 = 365 * 24 * 60 * 60;
const NOT_BEFORE_OFFSET_SECS: i64 = 60;

/// Public CA certificate metadata persisted inside `<vault_dir>/ca/`.
#[derive(Debug, Clone)]
pub struct CaMaterial {
    /// PEM-encoded Root CA certificate.
    pub cert_pem: String,
    /// DER-encoded Root CA certificate bytes.
    pub cert_der: Vec<u8>,
    /// Filesystem path to `sealmux-root-ca.pem`.
    pub ca_cert_path: PathBuf,
    /// Encrypted CA key PEM (wrapped in `Zeroizing`).
    key_pem: Zeroizing<String>,
}

impl CaMaterial {
    /// Build a [`SealMuxCaAuthority`] for MITM leaf certificate issuance.
    pub fn into_authority(self) -> Result<SealMuxCaAuthority> {
        SealMuxCaAuthority::from_pem(&self.cert_pem, &self.key_pem)
    }
}

/// Ensure a machine-unique SealMux Local Root CA exists under `<vault_dir>/ca/`.
///
/// The Root CA private key is AEAD-encrypted at rest with `dek` (`sealmux-root-ca.key.enc`) and
/// written with owner-only permissions on Unix; the public certificate is saved as
/// `sealmux-root-ca.pem`.
pub fn ensure_root_ca(vault_dir: &Path, dek: &MasterKey) -> Result<CaMaterial> {
    let ca_dir = vault_dir.join("ca");
    fs::create_dir_all(&ca_dir)?;
    let cert_path = ca_dir.join("sealmux-root-ca.pem");
    let enc_key_path = ca_dir.join("sealmux-root-ca.key.enc");

    if cert_path.exists() && enc_key_path.exists() {
        let cert_pem = fs::read_to_string(&cert_path)?;
        let enc_key = fs::read(&enc_key_path)?;
        let key_bytes = decrypt_envelope(dek, &enc_key, CA_KEY_AAD)?;
        let key_pem = Zeroizing::new(
            String::from_utf8(key_bytes.to_vec())
                .map_err(|e| ProxyError::Tls(format!("invalid UTF-8 in decrypted CA key: {e}")))?,
        );
        let cert_der = parse_single_cert_der(&cert_pem)?;
        // Verify key + cert match cleanly
        let _ = SealMuxCaAuthority::from_pem(&cert_pem, &key_pem)?;
        return Ok(CaMaterial {
            cert_pem,
            cert_der,
            ca_cert_path: cert_path,
            key_pem,
        });
    }

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| ProxyError::Tls(format!("failed to generate Root CA keypair: {e}")))?;
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::seconds(NOT_BEFORE_OFFSET_SECS);
    params.not_after = now + Duration::days(3650);

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "SealMux Local Root CA");
    dn.push(DnType::OrganizationName, "SealMux Local Vault");
    params.distinguished_name = dn;
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| ProxyError::Tls(format!("failed to self-sign Root CA: {e}")))?;
    let cert_pem = cert.pem();
    let cert_der = cert.der().to_vec();
    let key_pem = Zeroizing::new(key_pair.serialize_pem());
    let encrypted_key = encrypt_envelope(dek, key_pem.as_bytes(), CA_KEY_AAD)?;

    atomic_write(&cert_path, cert_pem.as_bytes(), false)?;
    atomic_write(&enc_key_path, &encrypted_key, true)?;

    Ok(CaMaterial {
        cert_pem,
        cert_der,
        ca_cert_path: cert_path,
        key_pem,
    })
}

fn parse_single_cert_der(cert_pem: &str) -> Result<Vec<u8>> {
    let mut reader = std::io::Cursor::new(cert_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| ProxyError::Tls(format!("failed to parse Root CA PEM: {e}")))?;
    certs
        .into_iter()
        .next()
        .map(|c| c.to_vec())
        .ok_or_else(|| ProxyError::Tls("Root CA PEM contained no certificates".to_string()))
}

fn atomic_write(path: &Path, data: &[u8], private_perms: bool) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("sealmux")
    ));
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    if private_perms {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let _ = private_perms;
    {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    if private_perms {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Custom `CertificateAuthority` supporting both DNS hostnames and IP literals (such as `127.0.0.1`
/// in automated integration tests) via `rustls` ring crypto provider.
pub struct SealMuxCaAuthority {
    issuer: Arc<Issuer<'static, KeyPair>>,
    private_key: PrivateKeyDer<'static>,
    cache: Arc<Mutex<HashMap<Authority, Arc<ServerConfig>>>>,
    provider: Arc<CryptoProvider>,
}

impl Clone for SealMuxCaAuthority {
    fn clone(&self) -> Self {
        Self {
            issuer: Arc::clone(&self.issuer),
            private_key: self.private_key.clone_key(),
            cache: Arc::clone(&self.cache),
            provider: Arc::clone(&self.provider),
        }
    }
}

impl std::fmt::Debug for SealMuxCaAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealMuxCaAuthority").finish_non_exhaustive()
    }
}

impl SealMuxCaAuthority {
    /// Construct from PEM-encoded CA certificate and key.
    pub fn from_pem(ca_cert_pem: &str, ca_key_pem: &str) -> Result<Self> {
        let key_pair = KeyPair::from_pem(ca_key_pem)
            .map_err(|e| ProxyError::Tls(format!("invalid CA private key PEM: {e}")))?;
        let private_key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let issuer = Issuer::from_ca_cert_pem(ca_cert_pem, key_pair)
            .map_err(|e| ProxyError::Tls(format!("invalid CA certificate PEM: {e}")))?;

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        Ok(Self {
            issuer: Arc::new(issuer),
            private_key,
            cache: Arc::new(Mutex::new(HashMap::new())),
            provider,
        })
    }

    fn gen_leaf_cert(&self, authority: &Authority) -> Result<CertificateDer<'static>> {
        let mut params = CertificateParams::default();
        let serial: u64 = rand_u64()?;
        params.serial_number = Some(serial.into());

        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::seconds(NOT_BEFORE_OFFSET_SECS);
        params.not_after = now + Duration::seconds(LEAF_TTL_SECS);

        let host = authority.host().trim_matches('[').trim_matches(']');
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;

        if let Ok(ip) = host.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else {
            let ia5 = Ia5String::try_from(host)
                .map_err(|e| ProxyError::Tls(format!("invalid SAN hostname '{host}': {e}")))?;
            params.subject_alt_names.push(SanType::DnsName(ia5));
        }

        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;

        let cert = params
            .signed_by(self.issuer.key(), &self.issuer)
            .map_err(|e| ProxyError::Tls(format!("failed to sign leaf cert for '{host}': {e}")))?;
        Ok(cert.into())
    }
}

impl CertificateAuthority for SealMuxCaAuthority {
    async fn gen_server_config(&self, authority: &Authority) -> Arc<ServerConfig> {
        if let Ok(guard) = self.cache.lock()
            && let Some(cached) = guard.get(authority)
        {
            return Arc::clone(cached);
        }

        let cert = self
            .gen_leaf_cert(authority)
            .expect("leaf certificate generation for valid authority");

        let mut server_cfg = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .expect("safe rustls protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], self.private_key.clone_key())
            .expect("valid leaf cert and key");

        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let arc_cfg = Arc::new(server_cfg);

        if let Ok(mut guard) = self.cache.lock() {
            if guard.len() > 1024 {
                guard.clear();
            }
            guard.insert(authority.clone(), Arc::clone(&arc_cfg));
        }
        arc_cfg
    }
}

fn rand_u64() -> Result<u64> {
    let mut bytes = [0u8; 8];
    sealmux_core::crypto::MasterKey::generate()
        .map(|k| bytes.copy_from_slice(&k.as_bytes()[..8]))?;
    Ok(u64::from_be_bytes(bytes) | 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_reloads_encrypted_root_ca_and_ip_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let dek = MasterKey::generate().unwrap();

        let mat1 = ensure_root_ca(dir.path(), &dek).unwrap();
        assert!(mat1.ca_cert_path.exists());
        assert!(dir.path().join("ca/sealmux-root-ca.key.enc").exists());

        let mat2 = ensure_root_ca(dir.path(), &dek).unwrap();
        assert_eq!(mat1.cert_pem, mat2.cert_pem);

        let authority = mat2.into_authority().unwrap();
        let leaf = authority
            .gen_leaf_cert(&Authority::from_static("127.0.0.1:8443"))
            .unwrap();
        assert!(!leaf.is_empty());
    }
}
