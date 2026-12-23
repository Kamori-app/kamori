//! PostgreSQL-backed operator passkey lifecycle and sign-in log invariants.

use serde_json::Value;
use sqlx::{PgPool, postgres::PgPoolOptions};
use time::Duration;
use uuid::Uuid;

use super::repositories::{
    RemoveSecurityKeyResult, RenamePasskeyResult, issue_token, list_audit, remove_security_key,
    rename_passkey,
};

use crate::platform::test_support::required_test_database_url;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

async fn test_pool() -> PgPool {
    let database_url = required_test_database_url();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .expect("connect postgres");
    MIGRATOR.run(&pool).await.expect("run migrations");
    pool
}

async fn active_operator(pool: &PgPool) -> Uuid {
    let admin_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO admin_users (id, username, totp_secret_ciphertext, status)
        VALUES ($1, $2, $3, 'active')
        "#,
    )
    .bind(admin_id)
    .bind(format!("operator-test-{admin_id}"))
    .bind(vec![1_u8; 42])
    .execute(pool)
    .await
    .expect("insert admin");
    admin_id
}

/// The log is the only record of where an operator signed in from: the session
/// lasts 15 minutes and its row is deleted 30 days later.
#[tokio::test]
async fn operator_sign_ins_are_logged_with_their_address() {
    let pool = test_pool().await;
    let admin_id = active_operator(&pool).await;
    let sign_ins = [
        ("session", "operator_login", "203.0.113.7", "Browser/1.0"),
        (
            "reauth",
            "operator_reauthenticated",
            "2001:db8::8",
            "Browser/2.0",
        ),
    ];
    for (kind, _, ip_address, user_agent) in sign_ins {
        issue_token(
            &pool,
            admin_id,
            kind,
            Duration::minutes(5),
            Some(user_agent),
            Some(ip_address),
        )
        .await
        .expect("issue token");
    }

    let logged: Vec<Value> = list_audit(&pool, 10_000)
        .await
        .expect("list audit")
        .iter()
        .map(|entry| serde_json::to_value(entry).expect("serialize entry"))
        .filter(|entry| entry["target_id"] == admin_id.to_string())
        .collect();

    assert_eq!(logged.len(), 2);
    for (_, event_kind, ip_address, user_agent) in sign_ins {
        let entry = logged
            .iter()
            .find(|entry| entry["event_kind"] == event_kind)
            .expect("the sign-in is logged");
        assert_eq!(entry["ip_address"], ip_address);
        assert_eq!(entry["user_agent"], user_agent);
    }
}

#[tokio::test]
async fn passkey_names_are_unique_rename_is_audited_and_last_key_is_retained() {
    let pool = test_pool().await;
    let admin_id = active_operator(&pool).await;
    let primary_id = Uuid::new_v4();
    let backup_id = Uuid::new_v4();
    for (key_id, name, credential_id) in [
        (
            primary_id,
            "Primary passkey",
            Uuid::new_v4().as_bytes().to_vec(),
        ),
        (
            backup_id,
            "Backup passkey",
            Uuid::new_v4().as_bytes().to_vec(),
        ),
    ] {
        sqlx::query(
            r#"
            INSERT INTO admin_security_keys (
                id, admin_user_id, name, credential_id, security_key_data
            ) VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(key_id)
        .bind(admin_id)
        .bind(name)
        .bind(credential_id)
        .bind(vec![4_u8])
        .execute(&pool)
        .await
        .expect("insert passkey");
    }

    let renamed = rename_passkey(
        &pool,
        admin_id,
        primary_id,
        "Bitwarden",
        "Make the provider recognizable",
        Some("127.0.0.1"),
    )
    .await
    .expect("rename passkey");
    assert!(matches!(renamed, RenamePasskeyResult::Renamed));
    let details: Value = sqlx::query_scalar(
        "SELECT details FROM admin_audit_log WHERE event_kind = 'operator_passkey_renamed' AND target_id = $1",
    )
    .bind(primary_id.to_string())
    .fetch_one(&pool)
    .await
    .expect("load rename audit");
    assert_eq!(details["previous_name"], "Primary passkey");
    assert_eq!(details["new_name"], "Bitwarden");

    let conflict = rename_passkey(
        &pool,
        admin_id,
        primary_id,
        "BACKUP PASSKEY",
        "Exercise case-insensitive uniqueness",
        None,
    )
    .await
    .expect("detect duplicate name");
    assert!(matches!(conflict, RenamePasskeyResult::NameConflict));
    let duplicate_insert = sqlx::query(
        r#"
        INSERT INTO admin_security_keys (
            id, admin_user_id, name, credential_id, security_key_data
        ) VALUES ($1, $2, 'backup PASSKEY', $3, $4)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(admin_id)
    .bind(Uuid::new_v4().as_bytes().to_vec())
    .bind(vec![6_u8])
    .execute(&pool)
    .await;
    assert!(duplicate_insert.is_err());

    let removed = remove_security_key(
        &pool,
        admin_id,
        backup_id,
        "Retire the recovery passkey",
        None,
    )
    .await
    .expect("remove backup passkey");
    assert!(matches!(removed, RemoveSecurityKeyResult::Removed));
    let refused = remove_security_key(
        &pool,
        admin_id,
        primary_id,
        "Attempt to remove the final passkey",
        None,
    )
    .await
    .expect("retain final passkey");
    assert!(matches!(refused, RemoveSecurityKeyResult::WouldRemoveLast));
}
