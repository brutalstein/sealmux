use std::time::{SystemTime, UNIX_EPOCH};

use totp_rs::{Algorithm, Builder, Secret, Totp};

use crate::error::{LifecycleError, Result};

/// Parse either an `otpauth://totp/...` URI or a raw Base32 secret into a [`Totp`] generator.
pub fn parse_totp(seed_or_uri: &str) -> Result<Totp> {
    let trimmed = seed_or_uri.trim();
    if trimmed.is_empty() {
        return Err(LifecycleError::Totp("empty TOTP secret".to_string()));
    }

    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        return Totp::from_url_unchecked(trimmed)
            .map_err(|e| LifecycleError::Totp(format!("invalid otpauth URI: {e}")));
    }

    let cleaned: String = trimmed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase();

    let secret = Secret::try_from_base32(&cleaned)
        .map_err(|e| LifecycleError::Totp(format!("invalid Base32 TOTP secret: {e:?}")))?;

    Ok(Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(secret)
        .build_noncompliant())
}

/// Generate a TOTP code for the specified UNIX timestamp (in seconds).
pub fn generate_totp_at(seed_or_uri: &str, unix_secs: u64) -> Result<String> {
    let totp = parse_totp(seed_or_uri)?;
    Ok(totp.generate(unix_secs).to_string())
}

/// Generate the current RFC 6238 TOTP code using system UTC time.
pub fn generate_totp_now(seed_or_uri: &str) -> Result<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| LifecycleError::Totp(format!("system clock error: {e}")))?
        .as_secs();
    generate_totp_at(seed_or_uri, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official RFC 6238 Appendix B test vectors across SHA-1, SHA-256, and SHA-512.
    #[test]
    fn rfc_6238_official_test_vectors() {
        let secret_sha1 = b"12345678901234567890".to_vec();
        let secret_sha256 = b"12345678901234567890123456789012".to_vec();
        let secret_sha512 =
            b"1234567890123456789012345678901234567890123456789012345678901234".to_vec();

        let cases: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
        ];

        for &(ts, expected_sha1, expected_sha256, expected_sha512) in cases {
            let t1 = Builder::new()
                .with_algorithm(Algorithm::SHA1)
                .with_digits(8)
                .with_step_duration(30)
                .with_secret(secret_sha1.clone())
                .build()
                .unwrap();
            assert_eq!(t1.generate(ts).to_string(), expected_sha1);

            let t256 = Builder::new()
                .with_algorithm(Algorithm::SHA256)
                .with_digits(8)
                .with_step_duration(30)
                .with_secret(secret_sha256.clone())
                .build()
                .unwrap();
            assert_eq!(t256.generate(ts).to_string(), expected_sha256);

            let t512 = Builder::new()
                .with_algorithm(Algorithm::SHA512)
                .with_digits(8)
                .with_step_duration(30)
                .with_secret(secret_sha512.clone())
                .build()
                .unwrap();
            assert_eq!(t512.generate(ts).to_string(), expected_sha512);
        }
    }

    #[test]
    fn parses_otpauth_uri_and_base32() {
        let code_from_uri = generate_totp_at(
            "otpauth://totp/SealMux:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30",
            59,
        )
        .unwrap();
        assert_eq!(code_from_uri, "94287082");

        let code_from_b32 = generate_totp_at("JBSWY3DPEHPK3PXP", 59).unwrap();
        assert_eq!(code_from_b32.len(), 6);
    }
}
