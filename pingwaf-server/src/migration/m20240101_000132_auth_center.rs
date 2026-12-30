//! Unified authentication platform foundation.
//!
//! These tables are intentionally separate from the legacy `oidc_providers`
//! and `console_oidc_providers` rows: platform APIs read/write only here,
//! while legacy consumers stay untouched until they are connected later.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            r#"CREATE TABLE auth_center_settings (
                   id integer PRIMARY KEY CHECK (id = 1),
                   enabled boolean NOT NULL DEFAULT false,
                   public_url text NOT NULL DEFAULT '',
                   master_secret text NOT NULL DEFAULT '',
                   private_key_der_b64 text NOT NULL DEFAULT '',
                   jwk_x text NOT NULL DEFAULT '',
                   jwk_y text NOT NULL DEFAULT '',
                   kid text NOT NULL DEFAULT '',
                   config_version bigint NOT NULL DEFAULT 1,
                   updated_at timestamptz NOT NULL
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            r#"INSERT INTO auth_center_settings (id, updated_at)
               VALUES (1, now()) ON CONFLICT (id) DO NOTHING"#,
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE auth_providers (
                   id uuid PRIMARY KEY,
                   name text NOT NULL UNIQUE,
                   kind text NOT NULL,
                   enabled boolean NOT NULL DEFAULT true,
                   config jsonb NOT NULL DEFAULT '{}'::jsonb,
                   config_version bigint NOT NULL DEFAULT 1,
                   created_at timestamptz NOT NULL,
                   updated_at timestamptz NOT NULL
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX auth_providers_kind_idx ON auth_providers (kind)",
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE auth_provider_bindings (
                   id uuid PRIMARY KEY,
                   provider_id uuid NOT NULL REFERENCES auth_providers(id)
                       ON DELETE RESTRICT,
                   consumer_kind text NOT NULL CHECK (consumer_kind IN
                       ('console', 'portal', 'site')),
                   consumer_id uuid REFERENCES sites(id) ON DELETE CASCADE,
                   enabled boolean NOT NULL DEFAULT false,
                   config jsonb NOT NULL DEFAULT '{}'::jsonb,
                   config_version bigint NOT NULL DEFAULT 1,
                   created_at timestamptz NOT NULL,
                   updated_at timestamptz NOT NULL,
                   CONSTRAINT auth_provider_bindings_consumer_shape CHECK (
                       (consumer_kind = 'site' AND consumer_id IS NOT NULL) OR
                       (consumer_kind IN ('console', 'portal') AND consumer_id IS NULL)
                   )
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            r#"CREATE UNIQUE INDEX auth_provider_bindings_target_unique
               ON auth_provider_bindings (
                   provider_id,
                   consumer_kind,
                   COALESCE(consumer_id, '00000000-0000-0000-0000-000000000000'::uuid)
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            r#"CREATE UNIQUE INDEX auth_provider_bindings_site_unique
               ON auth_provider_bindings (consumer_id)
               WHERE consumer_kind = 'site'"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX auth_provider_bindings_provider_idx
             ON auth_provider_bindings (provider_id)",
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX auth_provider_bindings_consumer_idx
             ON auth_provider_bindings (consumer_kind, consumer_id)",
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE auth_binding_secrets (
                   binding_id uuid NOT NULL REFERENCES
                       auth_provider_bindings(id) ON DELETE CASCADE,
                   field text NOT NULL,
                   value text NOT NULL DEFAULT '',
                   PRIMARY KEY (binding_id, field)
               )"#,
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE auth_center_flows (
                   state_hash text PRIMARY KEY,
                   binding_id uuid NOT NULL REFERENCES
                       auth_provider_bindings(id) ON DELETE CASCADE,
                   settings_version bigint NOT NULL DEFAULT 1,
                   provider_version bigint NOT NULL DEFAULT 1,
                   binding_version bigint NOT NULL DEFAULT 1,
                   processing_at timestamptz,
                   nonce text NOT NULL DEFAULT '',
                   pkce_verifier text NOT NULL DEFAULT '',
                   redirect_uri text NOT NULL DEFAULT '',
                   client_id text NOT NULL DEFAULT '',
                   next text NOT NULL DEFAULT '',
                   link_user_id uuid,
                   scope text NOT NULL DEFAULT '',
                   code_challenge text NOT NULL DEFAULT '',
                   upstream_nonce text NOT NULL DEFAULT '',
                   downstream_state text NOT NULL DEFAULT '',
                   created_at timestamptz NOT NULL,
                   expires_at timestamptz NOT NULL
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX auth_center_flows_expires_idx
             ON auth_center_flows (expires_at)",
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX auth_center_flows_binding_idx
             ON auth_center_flows (binding_id)",
        )
        .await?;

        conn.execute_unprepared(
            r#"CREATE TABLE auth_center_codes (
                   code_hash text PRIMARY KEY,
                   binding_id uuid NOT NULL REFERENCES
                       auth_provider_bindings(id) ON DELETE CASCADE,
                   settings_version bigint NOT NULL DEFAULT 1,
                   provider_version bigint NOT NULL DEFAULT 1,
                   binding_version bigint NOT NULL DEFAULT 1,
                   client_id text NOT NULL,
                   redirect_uri text NOT NULL,
                   nonce text NOT NULL DEFAULT '',
                   code_challenge text NOT NULL DEFAULT '',
                   identity_claims jsonb NOT NULL DEFAULT '{}'::jsonb,
                   created_at timestamptz NOT NULL,
                   expires_at timestamptz NOT NULL,
                   used_at timestamptz
               )"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX auth_center_codes_expires_idx
             ON auth_center_codes (expires_at)",
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX auth_center_codes_binding_idx
             ON auth_center_codes (binding_id)",
        )
        .await?;
        // Legacy external OIDC providers previously reached private networks
        // unconditionally. Keep existing providers working through an explicit
        // opt-in; newly created providers default to false.
        conn.execute_unprepared(
            "ALTER TABLE oidc_providers \
             ADD COLUMN IF NOT EXISTS allow_private_network boolean \
             NOT NULL DEFAULT false",
        )
        .await?;
        conn.execute_unprepared(
            "UPDATE oidc_providers SET allow_private_network = true",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            "DROP TABLE IF EXISTS auth_center_codes, auth_center_flows,
             auth_binding_secrets, auth_provider_bindings,
             auth_providers, auth_center_settings",
        )
        .await?;
        conn.execute_unprepared(
            "ALTER TABLE oidc_providers \
             DROP COLUMN IF EXISTS allow_private_network",
        )
        .await?;
        Ok(())
    }
}
