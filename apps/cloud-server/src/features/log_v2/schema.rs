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
    use uuid::Uuid;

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

    async fn insert_space(pool: &PgPool) -> Uuid {
        let space = Uuid::new_v4();
        sqlx::query("INSERT INTO log_v2.spaces VALUES ($1, 1, $2, 0, $2)")
            .bind(space)
            .bind(vec![0_u8; 32])
            .execute(pool)
            .await
            .unwrap();
        space
    }

    /// An entry at `(segment, position)` of a new device.
    async fn insert_entry(
        pool: &PgPool,
        space: Uuid,
        seq: i64,
        (segment, position): (i64, i64),
        kind: i16,
        ciphertext: Option<&[u8]>,
    ) -> sqlx::Result<()> {
        let mut hash = vec![0_u8; 32];
        hash[..8].copy_from_slice(&seq.to_be_bytes());
        sqlx::query(
            "INSERT INTO log_v2.entries VALUES ($1, $2, $3, $3, $4, $5, $6, $7, $8, true, $9, $9, $10)",
        )
        .bind(space)
        .bind(seq)
        .bind(hash)
        .bind(Uuid::new_v4())
        .bind(segment)
        .bind(position)
        .bind(kind)
        .bind(Uuid::new_v4())
        .bind(vec![1_u8])
        .bind(ciphertext)
        .execute(pool)
        .await
        .map(|_| ())
    }

    fn is_check_violation(result: &sqlx::Result<()>) -> bool {
        matches!(result, Err(sqlx::Error::Database(error)) if error.is_check_violation())
    }

    #[tokio::test]
    async fn a_restart_keeps_the_log() {
        let database = TestDatabase::create().await;
        let space = insert_space(&database.pool).await;
        insert_entry(&database.pool, space, 1, (1, 1), 0x81, None)
            .await
            .unwrap();
        install(&database.pool).await.expect("install again");
        let kept: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM log_v2.spaces), (SELECT count(*) FROM log_v2.entries)",
        )
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert_eq!(kept, (1, 1));
        database.close().await;
    }

    #[tokio::test]
    async fn only_an_ordinary_entry_has_a_ciphertext() {
        let database = TestDatabase::create().await;
        let space = insert_space(&database.pool).await;
        // Every kind the server takes; an empty ciphertext is still one.
        let mut seq = 0;
        for (kind, right, torn) in [
            (0x01, Some(&[][..]), None),
            (0x03, Some(&[7][..]), None),
            (0x80, None, Some(&[7][..])),
            (0x81, None, Some(&[][..])),
            (0x82, None, Some(&[7][..])),
        ] {
            seq += 1;
            let result = insert_entry(&database.pool, space, seq, (1, 1), kind, torn).await;
            assert!(is_check_violation(&result), "{kind:#x}: {result:?}");
            insert_entry(&database.pool, space, seq, (1, 1), kind, right)
                .await
                .unwrap_or_else(|error| panic!("{kind:#x}: {error}"));
        }
        for place in [(0, 1), (1, 0), (-1, 1), (1, -1)] {
            let result = insert_entry(&database.pool, space, seq + 1, place, 0x81, None).await;
            assert!(is_check_violation(&result), "{place:?}: {result:?}");
        }
        database.close().await;
    }

    #[tokio::test]
    async fn a_hash_of_another_length_is_refused() {
        let database = TestDatabase::create().await;
        let space = insert_space(&database.pool).await;
        for (table, values) in [
            ("evidence", "$1, 1, $3, $2, $2"),
            ("packages", "$1, $3, 1, $2, 1, $2, $1"),
            ("packages", "$1, $2, 1, $3, 1, $2, $1"),
            ("package_requests", "$1, $3, $2, now(), true"),
            ("package_requests", "$1, $2, $3, now(), true"),
            ("certificates", "$3, $2, $2"),
            ("identities", "$3, $2, $2"),
            ("named", "$1, 1, $3, 1"),
        ] {
            // The casts let a statement leave a parameter out.
            let statement = format!(
                "WITH given AS (SELECT $1::uuid, $2::bytea, $3::bytea) \
                 INSERT INTO log_v2.{table} VALUES ({values})"
            );
            for (length, right) in [(0, false), (31, false), (64, false), (32, true)] {
                let result = sqlx::query(sqlx::AssertSqlSafe(statement.clone()))
                    .bind(space)
                    .bind(vec![1_u8; 32])
                    .bind(vec![2_u8; length])
                    .execute(&database.pool)
                    .await
                    .map(|_| ());
                assert!(
                    if right {
                        result.is_ok()
                    } else {
                        is_check_violation(&result)
                    },
                    "{table} ({values}), {length} bytes: {result:?}"
                );
            }
        }
        database.close().await;
    }

    #[tokio::test]
    async fn a_name_is_of_a_certificate_or_an_identity() {
        let database = TestDatabase::create().await;
        let space = insert_space(&database.pool).await;
        // The same hash may be named as both.
        for (kind, right) in [(0, false), (1, true), (2, true), (3, false)] {
            let result = sqlx::query("INSERT INTO log_v2.named VALUES ($1, $2, $3, 1)")
                .bind(space)
                .bind(kind)
                .bind(vec![1_u8; 32])
                .execute(&database.pool)
                .await
                .map(|_| ());
            assert!(
                if right {
                    result.is_ok()
                } else {
                    is_check_violation(&result)
                },
                "{kind}: {result:?}"
            );
        }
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
