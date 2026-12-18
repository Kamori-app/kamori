use crate::types::{CacheKey, CacheOpenError};
use anyhow::{Context, Result};
use rusqlite::{Connection, TransactionBehavior};
use zeroize::Zeroizing;

/// The literal form `x'<hex>'` is a ready key: SQLCipher skips PBKDF2. With a salt,
/// the form `x'<key><salt>'` gives a new file that salt instead of SQLCipher's own.
/// Every buffer holding the key is zeroized, and the pragma is sized up front so
/// that no push reallocates and frees a copy of the key.
pub(super) fn apply_key(conn: &Connection, key: &CacheKey) -> Result<()> {
    let mut encoded = Zeroizing::new([0_u8; 96]);
    hex::encode_to_slice(key.key(), &mut encoded[..64]).expect("64 hex digits fit 32 bytes");
    let length = match key.salt() {
        Some(salt) => {
            hex::encode_to_slice(salt, &mut encoded[64..]).expect("32 hex digits fit 16 bytes");
            96
        }
        None => 64,
    };
    let mut pragma = Zeroizing::new(String::with_capacity(128));
    pragma.push_str("PRAGMA key = \"x'");
    pragma.push_str(std::str::from_utf8(&encoded[..length]).expect("hex digits are ASCII"));
    pragma.push_str("'\";");
    conn.execute_batch(&pragma).context("apply sqlcipher key")?;
    let _ = conn.pragma_update(None, "cipher_memory_security", 1_i64);
    Ok(())
}

/// Reads the schema, which proves the key.
pub(super) fn read_schema(conn: &Connection) -> Result<()> {
    match conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    }) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(failure, _))
            if matches!(
                failure.code,
                rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt
            ) =>
        {
            Err(CacheOpenError::Unreadable.into())
        }
        Err(error) => Err(error).context("read sqlite schema"),
    }
}

/// Creates required local tables for contacts/calendars/notes and sync metadata.
pub(super) fn init_schema(conn: &mut Connection) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS contacts (
            collection_id TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            vcard TEXT NOT NULL,
            etag TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            PRIMARY KEY (collection_id, resource_id)
        );

        CREATE TABLE IF NOT EXISTS calendars (
            collection_id TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            ical TEXT NOT NULL,
            etag TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            PRIMARY KEY (collection_id, resource_id)
        );

        CREATE TABLE IF NOT EXISTS notes (
            collection_id TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            note_text TEXT NOT NULL,
            etag TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            PRIMARY KEY (collection_id, resource_id)
        );

        CREATE TABLE IF NOT EXISTS sync_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            last_seq_id INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sync_cursors (
            scope TEXT PRIMARY KEY,
            last_seq_id INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS resource_heads (
            collection_id TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            client_op_id TEXT NOT NULL,
            PRIMARY KEY (collection_id, resource_id)
        );

        CREATE TABLE IF NOT EXISTS operation_states (
            collection_id TEXT NOT NULL,
            client_op_id TEXT NOT NULL,
            stream_id TEXT NOT NULL,
            logical_resource_id TEXT NOT NULL,
            materialized_resource_id TEXT NOT NULL,
            resource_kind TEXT NOT NULL,
            payload TEXT,
            deleted INTEGER NOT NULL CHECK (deleted IN (0, 1)),
            space_seq INTEGER NOT NULL DEFAULT 0,
            parent_operation_id TEXT,
            seed_projection_resource_id TEXT,
            PRIMARY KEY (collection_id, client_op_id)
        );

        CREATE INDEX IF NOT EXISTS idx_operation_states_resource
            ON operation_states (collection_id, logical_resource_id);

        CREATE INDEX IF NOT EXISTS idx_operation_states_stream
            ON operation_states (collection_id, stream_id);

        CREATE TABLE IF NOT EXISTS operation_outbox (
            space_id TEXT NOT NULL,
            client_op_id TEXT NOT NULL,
            envelope BLOB NOT NULL,
            created_at_ms INTEGER NOT NULL,
            queue_order INTEGER NOT NULL,
            PRIMARY KEY (space_id, client_op_id)
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_operation_outbox_queue_order
            ON operation_outbox (queue_order);

        -- An edit without a row here simply waits to be sent. `root_op_id` is the
        -- edit the server refused; the others depend on it.
        CREATE TABLE IF NOT EXISTS outbox_holds (
            space_id TEXT NOT NULL,
            client_op_id TEXT NOT NULL,
            root_op_id TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('blocked', 'waiting_for_keys')),
            reason_code TEXT NOT NULL,
            tried_at_ms INTEGER NOT NULL,
            PRIMARY KEY (space_id, client_op_id),
            FOREIGN KEY (space_id, client_op_id)
                REFERENCES operation_outbox (space_id, client_op_id) ON DELETE CASCADE
        );

        -- The device that signed each queued edit, so that the edits of the signed-in
        -- device are found without decoding the queue. The cache is shared by every
        -- account of a phone.
        CREATE TABLE IF NOT EXISTS outbox_authors (
            space_id TEXT NOT NULL,
            client_op_id TEXT NOT NULL,
            author_device_id TEXT NOT NULL,
            PRIMARY KEY (space_id, client_op_id),
            FOREIGN KEY (space_id, client_op_id)
                REFERENCES operation_outbox (space_id, client_op_id) ON DELETE CASCADE
        );

        -- The newest snapshot applied to each item. Everything the server had
        -- accepted up to this position is part of it.
        CREATE TABLE IF NOT EXISTS stream_checkpoints (
            collection_id TEXT NOT NULL,
            stream_id TEXT NOT NULL,
            covers_through_seq INTEGER NOT NULL,
            PRIMARY KEY (collection_id, stream_id)
        );

        -- The highest position that a space's cursor was raised to over a part of
        -- the log this device never pulled.
        CREATE TABLE IF NOT EXISTS skipped_log (
            space_id TEXT PRIMARY KEY,
            through_seq INTEGER NOT NULL
        );

        -- `synced_epoch` is the newest key that the whole log was received with.
        -- `stopped_reason` is empty if the last cycle got to the end.
        CREATE TABLE IF NOT EXISTS space_sync_status (
            space_id TEXT PRIMARY KEY,
            synced_epoch INTEGER,
            synced_at_ms INTEGER,
            stopped_reason TEXT
        );

        -- What a discard of a stuck edit answered, under the id the client gave it,
        -- so that a repeat answers alike. Apart from the queue and the versions,
        -- which the discard removes.
        CREATE TABLE IF NOT EXISTS discarded_edits (
            space_id TEXT NOT NULL,
            client_op_id TEXT NOT NULL,
            operation_id TEXT NOT NULL,
            discarded INTEGER NOT NULL,
            PRIMARY KEY (space_id, client_op_id)
        );

        CREATE TABLE IF NOT EXISTS quarantined_operations (
            space_id TEXT NOT NULL,
            client_op_id TEXT NOT NULL,
            space_seq INTEGER NOT NULL,
            reason_code TEXT NOT NULL,
            envelope BLOB NOT NULL,
            quarantined_at_ms INTEGER NOT NULL,
            PRIMARY KEY (space_id, client_op_id)
        );

        CREATE TABLE IF NOT EXISTS dav_changes (
            revision INTEGER PRIMARY KEY AUTOINCREMENT,
            resource_kind TEXT NOT NULL,
            collection_id TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            etag TEXT,
            deleted INTEGER NOT NULL CHECK (deleted IN (0, 1))
        );

        CREATE INDEX IF NOT EXISTS idx_dav_changes_collection_revision
            ON dav_changes (resource_kind, collection_id, revision);

        CREATE TABLE IF NOT EXISTS runtime_credentials (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            access_token TEXT NOT NULL,
            refresh_token TEXT NOT NULL,
            previous_refresh_hash BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS refresh_credential_scope (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            endpoint TEXT NOT NULL,
            account TEXT
        );

        -- The spaces an account remembers, with their keys. The cache is shared by
        -- every account that signed in on the device, so each row names the server
        -- and the account it belongs to. The key is protected by the cache encryption.
        CREATE TABLE IF NOT EXISTS remembered_spaces (
            server TEXT NOT NULL,
            account TEXT NOT NULL,
            space_id TEXT NOT NULL,
            name TEXT NOT NULL,
            key_epoch INTEGER NOT NULL,
            cmk BLOB NOT NULL,
            sync_start_seq INTEGER NOT NULL,
            read_only INTEGER NOT NULL CHECK (read_only IN (0, 1)),
            PRIMARY KEY (server, account, space_id)
        );

        CREATE TABLE IF NOT EXISTS account_settings (
            server TEXT NOT NULL,
            account TEXT NOT NULL,
            dav_enabled INTEGER NOT NULL CHECK (dav_enabled IN (0, 1)),
            PRIMARY KEY (server, account)
        );

        -- What the server last said about the log of each space: its usage, its soft
        -- limit and the state of its owner's account. New and changed items are
        -- refused at the soft limit.
        CREATE TABLE IF NOT EXISTS space_storage (
            space_id TEXT PRIMARY KEY,
            space_used INTEGER NOT NULL,
            space_soft INTEGER NOT NULL,
            account_state TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS refresh_rotation_attempt (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            refresh_token_hash BLOB NOT NULL,
            rotation_request_id TEXT NOT NULL
        );

        INSERT OR IGNORE INTO sync_state (id, last_seq_id) VALUES (1, 0);
        INSERT INTO sync_cursors (scope, last_seq_id)
        SELECT 'workspace:personal', last_seq_id
        FROM sync_state
        WHERE id = 1
        ON CONFLICT(scope) DO NOTHING;
        "#,
    )?;
    tx.commit()?;
    Ok(())
}
