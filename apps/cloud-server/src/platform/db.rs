/// Postgres database utilities for the cloud server.
use anyhow::{Context, Result};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

/// Creates a Postgres connection pool.
pub async fn create_pool(database_url: &str, database_max_connections: u32) -> Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(database_max_connections)
        .connect(database_url)
        .await
        .with_context(|| connect_error_context(database_url))?;
    Ok(pool)
}

/// What a failed connection reports: the database, host and port only, never
/// the user or the password of the URL (S3-SEC-9).
fn connect_error_context(database_url: &str) -> String {
    match database_url.parse::<PgConnectOptions>() {
        Ok(options) => format!(
            "failed to connect to database {} at {}:{}",
            options.get_database().unwrap_or("(default)"),
            options.get_host(),
            options.get_port(),
        ),
        Err(_) => "failed to connect to database: the URL cannot be parsed".to_owned(),
    }
}

/// Ensures the database URL uses the Postgres scheme.
pub fn assert_postgres_url(database_url: &str) -> Result<()> {
    if database_url.starts_with("postgres://") || database_url.starts_with("postgresql://") {
        Ok(())
    } else {
        anyhow::bail!("database_url must be a postgres URL")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_connect_error_names_no_credentials() {
        let context = connect_error_context(
            "postgres://kamori:s3cret-passw0rd@db.internal:5433/kamori_prod?sslmode=require",
        );
        assert_eq!(
            context,
            "failed to connect to database kamori_prod at db.internal:5433"
        );
        let unparsable = connect_error_context("postgres://kamori:s3cret-passw0rd@[bad");
        for context in [context, unparsable] {
            assert!(!context.contains("s3cret-passw0rd"), "{context}");
            assert!(!context.contains("kamori:"), "{context}");
        }
    }

    #[test]
    fn assert_postgres_url_accepts_postgres_scheme() {
        assert!(assert_postgres_url("postgres://localhost:5432/kamori").is_ok());
        assert!(assert_postgres_url("postgresql://localhost:5432/kamori").is_ok());
    }

    #[test]
    fn assert_postgres_url_rejects_other_schemes() {
        assert!(assert_postgres_url("sqlite://kamori.db").is_err());
        assert!(assert_postgres_url("http://example.com").is_err());
    }
}
