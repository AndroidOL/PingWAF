//! Unified authentication platform models.
//!
//! `auth_providers` holds shared non-secret provider configuration;
//! `auth_provider_bindings` maps a provider to a consumer (`console`, `portal`
//! or `site`) with consumer-specific non-secret config;
//! `auth_binding_secrets` holds per-binding secret fields (masked by every API
//! read path). Flows and codes are short-lived runtime state for the center
//! OIDC facade.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// `auth_center_settings` — singleton runtime settings and signing material.
pub mod auth_center_settings {
    use super::*;

    #[derive(Clone, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "auth_center_settings")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: i32,
        pub enabled: bool,
        pub public_url: String,
        /// Master key used to derive per-binding downstream client secrets.
        pub master_secret: String,
        /// ES256 signing key in PKCS#8 DER, base64url encoded.
        pub private_key_der_b64: String,
        pub jwk_x: String,
        pub jwk_y: String,
        pub kid: String,
        /// Monotonic configuration version bumped on every settings change.
        pub config_version: i64,
        pub updated_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}

    impl std::fmt::Debug for Model {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("auth_center_settings::Model")
                .field("id", &self.id)
                .field("enabled", &self.enabled)
                .field("public_url", &self.public_url)
                .field("master_secret", &"<redacted>")
                .field("private_key_der_b64", &"<redacted>")
                .field("jwk_x", &self.jwk_x)
                .field("jwk_y", &self.jwk_y)
                .field("kid", &self.kid)
                .field("updated_at", &self.updated_at)
                .finish()
        }
    }
}

/// `auth_providers` — shared external identity sources (non-secret config).
pub mod auth_providers {
    use super::*;

    #[derive(
        Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
    )]
    #[sea_orm(table_name = "auth_providers")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub name: String,
        pub kind: String,
        pub enabled: bool,
        #[sea_orm(column_type = "JsonBinary")]
        pub config: Json,
        /// Monotonic configuration version bumped on every provider update.
        pub config_version: i64,
        pub created_at: DateTimeUtc,
        pub updated_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `auth_provider_bindings` — per-consumer provider bindings.
pub mod auth_provider_bindings {
    use super::*;

    #[derive(
        Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize,
    )]
    #[sea_orm(table_name = "auth_provider_bindings")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub provider_id: Uuid,
        /// `console`, `portal` or `site`.
        pub consumer_kind: String,
        /// Site id for `site` bindings; `None` for singleton consumers.
        pub consumer_id: Option<Uuid>,
        pub enabled: bool,
        #[sea_orm(column_type = "JsonBinary")]
        pub config: Json,
        /// Monotonic configuration version bumped on every binding update.
        pub config_version: i64,
        pub created_at: DateTimeUtc,
        pub updated_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `auth_binding_secrets` — generic per-binding secret fields.
pub mod auth_binding_secrets {
    use super::*;

    #[derive(Clone, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "auth_binding_secrets")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub binding_id: Uuid,
        #[sea_orm(primary_key, auto_increment = false)]
        pub field: String,
        pub value: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}

    impl std::fmt::Debug for Model {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("auth_binding_secrets::Model")
                .field("binding_id", &self.binding_id)
                .field("field", &self.field)
                .field("value", &"<redacted>")
                .finish()
        }
    }
}

/// `auth_center_flows` — short-lived login handshake state.
pub mod auth_center_flows {
    use super::*;

    #[derive(Clone, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "auth_center_flows")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub state_hash: String,
        pub binding_id: Uuid,
        /// Configuration versions captured when the flow was created.
        pub settings_version: i64,
        pub provider_version: i64,
        pub binding_version: i64,
        /// Set when a callback claims the flow so it is processing exactly once.
        pub processing_at: Option<DateTimeUtc>,
        pub nonce: String,
        pub pkce_verifier: String,
        pub redirect_uri: String,
        pub client_id: String,
        pub next: String,
        pub link_user_id: Option<Uuid>,
        /// Downstream requested scopes (space separated, normalised).
        pub scope: String,
        /// Downstream PKCE S256 challenge.
        pub code_challenge: String,
        /// Upstream nonce sent to the external OIDC provider.
        pub upstream_nonce: String,
        /// Downstream OAuth state returned on authorization redirect.
        pub downstream_state: String,
        pub created_at: DateTimeUtc,
        pub expires_at: DateTimeUtc,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}

    impl std::fmt::Debug for Model {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("auth_center_flows::Model")
                .field("state_hash", &self.state_hash)
                .field("binding_id", &self.binding_id)
                .field("client_id", &self.client_id)
                .field("redirect_uri", &self.redirect_uri)
                .field("scope", &self.scope)
                .field("pkce_verifier", &"<redacted>")
                .field("nonce", &"<redacted>")
                .field("upstream_nonce", &"<redacted>")
                .field("downstream_state", &"<redacted>")
                .field("created_at", &self.created_at)
                .field("expires_at", &self.expires_at)
                .finish()
        }
    }
}

/// `auth_center_codes` — one-time authorization codes issued by the facade.
pub mod auth_center_codes {
    use super::*;

    #[derive(Clone, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "auth_center_codes")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub code_hash: String,
        pub binding_id: Uuid,
        /// Configuration versions captured when the code was issued.
        pub settings_version: i64,
        pub provider_version: i64,
        pub binding_version: i64,
        pub client_id: String,
        pub redirect_uri: String,
        pub nonce: String,
        pub code_challenge: String,
        #[sea_orm(column_type = "JsonBinary")]
        pub identity_claims: Json,
        pub created_at: DateTimeUtc,
        pub expires_at: DateTimeUtc,
        pub used_at: Option<DateTimeUtc>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}

    impl std::fmt::Debug for Model {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("auth_center_codes::Model")
                .field("code_hash", &self.code_hash)
                .field("binding_id", &self.binding_id)
                .field("client_id", &self.client_id)
                .field("redirect_uri", &self.redirect_uri)
                .field("nonce", &"<redacted>")
                .field("code_challenge", &self.code_challenge)
                .field("identity_claims", &"<redacted>")
                .field("created_at", &self.created_at)
                .field("expires_at", &self.expires_at)
                .field("used_at", &self.used_at)
                .finish()
        }
    }
}
