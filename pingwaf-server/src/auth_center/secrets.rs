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

use std::collections::BTreeMap;

use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use uuid::Uuid;

use crate::models::{auth_binding_secret, auth_center_setting};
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

/// Loads and decrypts every stored secret for one consumer binding.
///
/// Callers map the returned error string to their own API error shape.
pub async fn load_binding_secrets<C: ConnectionTrait>(
    db: &C,
    binding_id: Uuid,
) -> Result<BTreeMap<String, String>, String> {
    let rows = auth_binding_secret::Entity::find()
        .filter(auth_binding_secret::Column::BindingId.eq(binding_id))
        .all(db)
        .await
        .map_err(|err| format!("binding secrets query failed: {err}"))?;
    let mut secrets = BTreeMap::new();
    for row in rows {
        let aad = binding_secret_aad(binding_id, &row.field);
        let value = open_secret(&row.value, &aad).map_err(|err| {
            format!("binding secret '{}' decryption failed: {err}", row.field)
        })?;
        secrets.insert(row.field, value);
    }
    Ok(secrets)
}

/// Decrypts the platform master secret and ES256 signing key in place using
/// their bound AAD contexts. Callers keep their own error/logging shape.
pub fn decrypt_settings_row(
    mut row: auth_center_setting::Model,
) -> Result<auth_center_setting::Model, String> {
    row.master_secret = open_secret(&row.master_secret, MASTER_SECRET_AAD)
        .map_err(|err| format!("master secret decryption failed: {err}"))?;
    row.private_key_der_b64 =
        open_secret(&row.private_key_der_b64, PRIVATE_KEY_AAD)
            .map_err(|err| format!("signing key decryption failed: {err}"))?;
    Ok(row)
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
