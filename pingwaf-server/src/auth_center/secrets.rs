//! At-rest encryption helpers for authentication-center credentials.
//!
//! Sealing reuses the instance `PINGWAF_SECRET_KEY` secretbox (AES-256-GCM).
//! Reads accept legacy plaintext rows so existing deployments keep working;
//! writes of new/modified secrets require the key and fail closed when it is
//! missing, preventing silent plaintext storage.

use crate::notify::secretbox;

const SEALED_PREFIX: &str = "enc:v1:";

pub fn is_sealed(stored: &str) -> bool {
    stored.starts_with(SEALED_PREFIX)
}

pub fn encryption_configured() -> bool {
    secretbox::encryption_enabled()
}

pub fn seal_secret(plain: &str) -> Result<String, String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    if !secretbox::encryption_enabled() {
        return Err(
            "PINGWAF_SECRET_KEY is not configured; refusing to store unified authentication platform secrets in clear text"
                .to_string(),
        );
    }
    Ok(secretbox::seal_string(plain))
}

pub fn open_secret(stored: &str) -> Result<String, String> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    secretbox::open_string(stored).ok_or_else(|| {
        "stored unified authentication platform secret could not be decrypted; check PINGWAF_SECRET_KEY"
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_plaintext_opens_and_corrupt_sealed_values_fail_closed() {
        assert_eq!(open_secret("legacy-plain").unwrap(), "legacy-plain");
        assert_eq!(open_secret("").unwrap(), "");
        assert!(open_secret("enc:v1:not-valid-base64").is_err());
        assert_eq!(seal_secret("").unwrap(), "");
    }
}
