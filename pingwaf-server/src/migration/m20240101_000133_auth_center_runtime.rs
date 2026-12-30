//! Runtime flow columns for the authentication center OIDC login flow (Phase 1B).

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            r#"ALTER TABLE auth_center_flows
                   ADD COLUMN IF NOT EXISTS scope text NOT NULL DEFAULT '',
                   ADD COLUMN IF NOT EXISTS code_challenge text NOT NULL DEFAULT '',
                   ADD COLUMN IF NOT EXISTS upstream_nonce text NOT NULL DEFAULT '',
                   ADD COLUMN IF NOT EXISTS downstream_state text NOT NULL DEFAULT ''"#,
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            r#"ALTER TABLE auth_center_flows
                   DROP COLUMN IF EXISTS downstream_state,
                   DROP COLUMN IF EXISTS upstream_nonce,
                   DROP COLUMN IF EXISTS code_challenge,
                   DROP COLUMN IF EXISTS scope"#,
        )
        .await?;
        Ok(())
    }
}
