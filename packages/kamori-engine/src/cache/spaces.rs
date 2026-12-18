use crate::types::SpaceRecord;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

/// The account the cache is signed in with; empty where the cache has no attribution.
pub(crate) fn scope_account(conn: &Connection) -> Result<String> {
    Ok(conn
        .query_row(
            "SELECT account FROM refresh_credential_scope WHERE id = 1",
            [],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten()
        .unwrap_or_default())
}

/// Whether the cache is signed in with an account, so that its rows have an owner.
pub(crate) fn has_signed_in_account(conn: &Connection) -> Result<bool> {
    Ok(!scope_account(conn)?.is_empty())
}

pub(crate) fn put_space(conn: &Connection, server: &str, space: &SpaceRecord) -> Result<()> {
    let account = scope_account(conn)?;
    conn.execute(
        "INSERT INTO remembered_spaces
            (server, account, space_id, name, key_epoch, cmk, sync_start_seq, read_only)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(server, account, space_id) DO UPDATE SET
            name = excluded.name, key_epoch = excluded.key_epoch, cmk = excluded.cmk,
            sync_start_seq = excluded.sync_start_seq, read_only = excluded.read_only",
        params![
            server,
            account,
            space.space_id.to_string(),
            space.name,
            space.key_epoch,
            space.cmk.as_slice(),
            i64::try_from(space.sync_start_seq)?,
            space.read_only,
        ],
    )?;
    Ok(())
}

pub(crate) fn delete_spaces(conn: &Connection, server: &str) -> Result<()> {
    let account = scope_account(conn)?;
    conn.execute(
        "DELETE FROM remembered_spaces WHERE server = ?1 AND account = ?2",
        params![server, account],
    )?;
    Ok(())
}

pub(crate) fn replace_spaces(
    conn: &Connection,
    server: &str,
    spaces: &[SpaceRecord],
) -> Result<()> {
    delete_spaces(conn, server)?;
    for space in spaces {
        put_space(conn, server, space)?;
    }
    Ok(())
}

pub(crate) fn list_spaces(conn: &Connection, server: &str) -> Result<Vec<SpaceRecord>> {
    let account = scope_account(conn)?;
    let mut statement = conn.prepare(
        "SELECT space_id, name, key_epoch, cmk, sync_start_seq, read_only
         FROM remembered_spaces WHERE server = ?1 AND account = ?2 ORDER BY name, space_id",
    )?;
    let rows = statement.query_map(params![server, account], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, u32>(2)?,
            row.get::<_, Vec<u8>>(3)?,
            row.get::<_, i64>(4)?,
            row.get::<_, bool>(5)?,
        ))
    })?;
    let mut spaces = Vec::new();
    for row in rows {
        let (space_id, name, key_epoch, cmk, sync_start_seq, read_only) = row?;
        let mut key = [0_u8; 32];
        anyhow::ensure!(
            cmk.len() == key.len(),
            "remembered space key has a wrong size"
        );
        key.copy_from_slice(&cmk);
        spaces.push(SpaceRecord {
            space_id: Uuid::parse_str(&space_id)?,
            name,
            key_epoch,
            cmk: key,
            sync_start_seq: u64::try_from(sync_start_seq)?,
            read_only,
        });
    }
    Ok(spaces)
}

pub(crate) fn set_dav_enabled(conn: &Connection, server: &str, on: bool) -> Result<()> {
    let account = scope_account(conn)?;
    conn.execute(
        "INSERT INTO account_settings (server, account, dav_enabled) VALUES (?1, ?2, ?3)
         ON CONFLICT(server, account) DO UPDATE SET dav_enabled = excluded.dav_enabled",
        params![server, account, on],
    )?;
    Ok(())
}

pub(crate) fn dav_enabled(conn: &Connection, server: &str) -> Result<bool> {
    let account = scope_account(conn)?;
    Ok(conn
        .query_row(
            "SELECT dav_enabled FROM account_settings WHERE server = ?1 AND account = ?2",
            params![server, account],
            |row| row.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false))
}
