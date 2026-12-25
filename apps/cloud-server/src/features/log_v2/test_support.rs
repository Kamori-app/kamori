//! A database of its own for each test of the v2 log: the schema has a fixed
//! name, so tests in one database would see each other's rows.

use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use uuid::Uuid;

use super::schema;
use crate::platform::test_support::required_test_database_url;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

pub(crate) struct TestDatabase {
    pub pool: PgPool,
    name: String,
}

impl TestDatabase {
    /// The release migrations and the schema of the log.
    pub(crate) async fn create() -> TestDatabase {
        let database = Self::migrated().await;
        schema::install(&database.pool).await.expect("install");
        database
    }

    /// The release migrations only.
    pub(super) async fn migrated() -> TestDatabase {
        let name = format!("kamori_v2_{}", Uuid::new_v4().simple());
        administer(format!("CREATE DATABASE {name}")).await;
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options().database(&name))
            .await
            .expect("connect to the test database");
        MIGRATOR.run(&pool).await.expect("run migrations");
        TestDatabase { pool, name }
    }

    pub(crate) async fn close(self) {
        self.pool.close().await;
        administer(format!("DROP DATABASE {} WITH (FORCE)", self.name)).await;
    }
}

fn options() -> PgConnectOptions {
    required_test_database_url().parse().expect("database URL")
}

/// Runs one statement in the database the tests were given.
async fn administer(statement: String) {
    use sqlx::{ConnectOptions as _, Connection as _};
    let mut connection = options().connect().await.expect("connect postgres");
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .execute(&mut connection)
        .await
        .expect("administer the test database");
    connection.close().await.expect("close the connection");
}
