//! At-rest encryption helpers for authentication-center credentials.
//!
//! Sealing reuses the instance `PINGWAF_SECRET_KEY` secretbox (AES-256-GCM).
//! Reads accept legacy plaintext rows so existing deployments keep working;
//! writes of new/modified secrets require the key and fail closed when it is
//! missing, preventing silent plaintext storage.
//!
//! Each ciphertext is bound to its context (platform field or
//! `(binding_id, field)`) through AES-GCM additional authenticated data so a
//! row copied to another field or binding does not decrypt.

use uuid::Uuid;

use crate::notify::secretbox;

const SEALED_PREFIX: &str = "enc:v1:";

/// AAD for the platform master secret in `auth_center_settings`.
pub const MASTER_SECRET_AAD: &str = "auth-center:settings:master_secret";
/// AAD for the ES256 signing key in `auth_center_settings`.
pub const PRIVATE_KEY_AAD: &str = "auth-center:settings:private_key";

/// AAD for one consumer credential stored in `auth_binding_secrets`.
pub fn binding_secret_aad(binding_id: Uuid, field: &str) -> String {
    format!("auth-center:binding:{binding_id}:{field}")
}

pub fn is_sealed(stored: &str) -> bool {
    stored.starts_with(SEALED_PREFIX)
}

pub fn encryption_configured() -> bool {
    secretbox::encryption_enabled()
}

pub fn seal_secret(plain: &str, aad: &str) -> Result<String, String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    if is_sealed(plain) {
        return Err(
            "secret value must not start with the reserved prefix \"enc:v1:\""
                .to_string(),
        );
    }
    if !secretbox::encryption_enabled() {
        return Err(
            "PINGWAF_SECRET_KEY is not configured; refusing to store unified authentication platform secrets in clear text"
                .to_string(),
        );
    }
    secretbox::seal_string_with_aad(plain, aad.as_bytes()).ok_or_else(|| {
        "unified authentication platform secret could not be encrypted"
            .to_string()
    })
}

pub fn open_secret(stored: &str, aad: &str) -> Result<String, String> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    secretbox::open_string_with_aad(stored, aad.as_bytes()).ok_or_else(|| {
        "stored unified authentication platform secret could not be decrypted; check PINGWAF_SECRET_KEY"
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_plaintext_opens_and_corrupt_sealed_values_fail_closed() {
        assert_eq!(
            open_secret("legacy-plain", MASTER_SECRET_AAD).unwrap(),
            "legacy-plain"
        );
        assert_eq!(open_secret("", MASTER_SECRET_AAD).unwrap(), "");
        assert!(
            open_secret("enc:v1:not-valid-base64", MASTER_SECRET_AAD).is_err()
        );
        assert_eq!(seal_secret("", MASTER_SECRET_AAD).unwrap(), "");
    }

    #[test]
    fn seal_secret_rejects_reserved_ciphertext_prefix() {
        let err =
            seal_secret("enc:v1:user-input", MASTER_SECRET_AAD).unwrap_err();
        assert!(err.contains("reserved prefix"));
    }
}
