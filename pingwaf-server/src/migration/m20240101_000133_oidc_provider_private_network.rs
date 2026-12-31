//! Explicit private-network opt-in for legacy external OIDC providers.
//!
//! The unified auth portal previously reached private-network IdPs
//! unconditionally. Existing rows are backfilled with the opt-in only when the
//! column is first added so upgrades keep working while re-running the SQL
//! cannot overwrite an operator's later `false`; the built-in managed provider
//! stays `false`. New providers default to false and must opt in explicitly.
//!
//! `down` is destructive: it drops the column and discards every operator
//! opt-out. Running `up` again afterwards re-backfills all non-managed rows to
//! `true`, so rollback (`down` then `up`) does not preserve `false` values.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            r#"DO $$
               BEGIN
                   IF NOT EXISTS (
                       SELECT 1
                       FROM pg_attribute
                       WHERE attrelid = 'oidc_providers'::regclass
                         AND attname = 'allow_private_network'
                         AND NOT attisdropped
                   ) THEN
                       ALTER TABLE oidc_providers
                           ADD COLUMN allow_private_network boolean
                           NOT NULL DEFAULT false;
                       UPDATE oidc_providers
                       SET allow_private_network = true
                       WHERE id <> '9e770000-0000-4000-8000-0000000000a1';
                   END IF;
               END $$"#,
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Destructive: drops operator opt-outs; a later up re-backfills
        // non-managed rows to true.
        let conn = manager.get_connection();
        conn.execute_unprepared(
            "ALTER TABLE oidc_providers \
             DROP COLUMN IF EXISTS allow_private_network",
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{
        ConnectionTrait, Database, DbBackend, Statement, TransactionTrait,
    };

    #[tokio::test]
    #[ignore = "requires PostgreSQL via PINGWAF_TEST_DATABASE_URL"]
    async fn migration_backfills_once_skips_builtin_and_rolls_back() {
        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap();
        let db = Database::connect(url).await.unwrap();
        let txn = db.begin().await.unwrap();
        txn.execute_unprepared(
            "CREATE TEMP TABLE oidc_providers (
                id uuid PRIMARY KEY,
                name text NOT NULL,
                enabled boolean NOT NULL DEFAULT true,
                issuer text NOT NULL DEFAULT '',
                client_id text NOT NULL DEFAULT '',
                client_secret text NOT NULL DEFAULT '',
                scopes jsonb NOT NULL DEFAULT '[]'::jsonb,
                created_at timestamptz NOT NULL,
                updated_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        txn.execute_unprepared(
            "INSERT INTO oidc_providers
                (id, name, created_at, updated_at)
             VALUES
                ('00000000-0000-4000-8000-000000000001', 'legacy',
                 now(), now()),
                ('9e770000-0000-4000-8000-0000000000a1', 'PingWAF Unified Auth',
                 now(), now())",
        )
        .await
        .unwrap();
        let manager = SchemaManager::new(&txn);
        Migration.up(&manager).await.unwrap();
        let rows = txn
            .query_all(Statement::from_string(
                DbBackend::Postgres,
                "SELECT id::text AS id, allow_private_network
                 FROM oidc_providers ORDER BY id",
            ))
            .await
            .unwrap();
        let legacy = rows
            .iter()
            .find(|row| {
                row.try_get::<String>("", "id").unwrap()
                    == "00000000-0000-4000-8000-000000000001"
            })
            .unwrap();
        assert!(legacy.try_get::<bool>("", "allow_private_network").unwrap());
        let builtin = rows
            .iter()
            .find(|row| {
                row.try_get::<String>("", "id").unwrap()
                    == "9e770000-0000-4000-8000-0000000000a1"
            })
            .unwrap();
        assert!(!builtin
            .try_get::<bool>("", "allow_private_network")
            .unwrap());

        // Rerunning after an operator opt-out must not re-enable it.
        txn.execute_unprepared(
            "UPDATE oidc_providers SET allow_private_network = false
             WHERE id = '00000000-0000-4000-8000-000000000001'",
        )
        .await
        .unwrap();
        Migration.up(&manager).await.unwrap();
        let value = txn
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT allow_private_network FROM oidc_providers
                 WHERE id = '00000000-0000-4000-8000-000000000001'",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<bool>("", "allow_private_network")
            .unwrap();
        assert!(!value);

        Migration.down(&manager).await.unwrap();
        let remaining = txn
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT count(*)::bigint AS count FROM pg_attribute
                 WHERE attrelid = 'oidc_providers'::regclass
                   AND attname = 'allow_private_network'
                   AND NOT attisdropped",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "count")
            .unwrap();
        assert_eq!(remaining, 0);

        // down -> up is intentionally destructive for this security setting:
        // the dropped column loses the operator opt-out and the new column is
        // backfilled again (managed provider stays false).
        Migration.up(&manager).await.unwrap();
        let rows = txn
            .query_all(Statement::from_string(
                DbBackend::Postgres,
                "SELECT id::text AS id, allow_private_network
                 FROM oidc_providers ORDER BY id",
            ))
            .await
            .unwrap();
        let legacy = rows
            .iter()
            .find(|row| {
                row.try_get::<String>("", "id").unwrap()
                    == "00000000-0000-4000-8000-000000000001"
            })
            .unwrap();
        assert!(
            legacy.try_get::<bool>("", "allow_private_network").unwrap(),
            "down/up re-backfills non-managed providers"
        );
        let builtin = rows
            .iter()
            .find(|row| {
                row.try_get::<String>("", "id").unwrap()
                    == "9e770000-0000-4000-8000-0000000000a1"
            })
            .unwrap();
        assert!(!builtin
            .try_get::<bool>("", "allow_private_network")
            .unwrap());
        txn.rollback().await.unwrap();
    }
}
