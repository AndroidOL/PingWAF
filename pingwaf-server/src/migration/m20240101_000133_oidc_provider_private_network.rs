//! Explicit private-network opt-in for legacy external OIDC providers.
//!
//! The unified auth portal previously reached private-network IdPs
//! unconditionally. Existing rows are backfilled with the opt-in so upgrades
//! keep working; new providers default to false and must opt in explicitly.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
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
            "ALTER TABLE oidc_providers \
             DROP COLUMN IF EXISTS allow_private_network",
        )
        .await?;
        Ok(())
    }
}
