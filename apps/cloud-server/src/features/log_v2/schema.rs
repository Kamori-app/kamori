//! The PostgreSQL schema of the v2 log, created at the start of a stand server.

use sqlx::PgPool;

/// Serializes the installs of servers that start together: `IF NOT EXISTS`
/// alone fails on a unique index of the catalog when two of them race.
const INSTALL_LOCK: i64 = 44200622;

/// Creates what is missing.
pub(crate) async fn install(pool: &PgPool) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(INSTALL_LOCK)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("schema.sql"))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::log_v2::test_support::TestDatabase;

    #[tokio::test]
    async fn the_schema_installs_twice_at_once() {
        let database = TestDatabase::migrated().await;
        // Two open connections, so that neither install waits for its own.
        let connections = (
            database.pool.acquire().await.unwrap(),
            database.pool.acquire().await.unwrap(),
        );
        drop(connections);
        let (first, second) = tokio::join!(install(&database.pool), install(&database.pool));
        first.expect("the first install");
        second.expect("the second install");
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT tablename::text FROM pg_tables WHERE schemaname = 'log_v2' ORDER BY 1",
        )
        .fetch_all(&database.pool)
        .await
        .unwrap();
        assert_eq!(
            tables,
            [
                "certificates",
                "entries",
                "evidence",
                "identities",
                "named",
                "package_requests",
                "packages",
                "readers",
                "spaces",
            ]
        );
        database.close().await;
    }

    #[tokio::test]
    async fn a_restart_keeps_the_log() {
        let database = TestDatabase::create().await;
        sqlx::query("INSERT INTO log_v2.spaces VALUES ($1, 1, $2, 0, $2)")
            .bind(uuid::Uuid::new_v4())
            .bind(vec![0_u8; 32])
            .execute(&database.pool)
            .await
            .unwrap();
        install(&database.pool).await.expect("install again");
        let spaces: i64 = sqlx::query_scalar("SELECT count(*) FROM log_v2.spaces")
            .fetch_one(&database.pool)
            .await
            .unwrap();
        assert_eq!(spaces, 1);
        database.close().await;
    }

    #[test]
    fn the_release_migrations_know_nothing_of_the_log() {
        let mut files = 0;
        for file in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations")).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_some_and(|extension| extension == "sql") {
                files += 1;
                let sql = std::fs::read_to_string(&path).unwrap();
                assert!(!sql.contains("log_v2"), "{}", path.display());
            }
        }
        assert!(files > 0, "no migrations read");
    }
}
