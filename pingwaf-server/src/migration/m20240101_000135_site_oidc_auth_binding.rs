//! Site OIDC reference to an Auth Center site binding.
//!
//! Additive nullable column: legacy `provider_id` continues to work and each
//! site may instead reference its single `auth_provider_bindings` row
//! (`consumer_kind = 'site'`). Deleting the binding clears the reference so
//! the data plane fails closed (gate disabled) rather than reading a dangling
//! credential.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            r#"ALTER TABLE site_oidc
                   ADD COLUMN auth_binding_id uuid
                       REFERENCES auth_provider_bindings(id) ON DELETE SET NULL"#,
        )
        .await?;
        conn.execute_unprepared(
            "CREATE INDEX site_oidc_auth_binding_idx
             ON site_oidc (auth_binding_id)",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            "DROP INDEX IF EXISTS site_oidc_auth_binding_idx",
        )
        .await?;
        conn.execute_unprepared(
            "ALTER TABLE site_oidc DROP COLUMN IF EXISTS auth_binding_id",
        )
        .await?;
        Ok(())
    }
}
