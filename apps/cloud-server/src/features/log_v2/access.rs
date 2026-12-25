//! Which device a space of the v2 log answers. To every other device it does
//! not exist.

use kamori_crypto::v2::log::entry::{LogEntry, Section};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reader {
    /// The current manifest names the device.
    Current,
    /// The manifest with this `space_seq` took the device out; it reads the
    /// log up to there.
    Until(i64),
}

/// `None`: the device never stood in an accepted manifest of the space.
pub(crate) async fn reader(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    device_id: Uuid,
) -> anyhow::Result<Option<Reader>> {
    let last_seq: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT last_seq FROM log_v2.readers WHERE space_id = $1 AND device_id = $2",
    )
    .bind(space_id)
    .bind(device_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(last_seq.map(|last_seq| last_seq.map_or(Reader::Current, Reader::Until)))
}

/// Whether the space takes a request of this device at all: from any reader,
/// one taken out too, and from the device that begins the log. `first` is the
/// first entry of the request, if it parses.
pub(crate) async fn may_append(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    device_id: Uuid,
    first: Option<&LogEntry>,
) -> anyhow::Result<bool> {
    if reader(tx, space_id, device_id).await?.is_some() {
        return Ok(true);
    }
    let begins = matches!(
        first.map(|entry| &entry.section),
        Some(Section::Manifest(manifest))
            if manifest.manifest_seq == 1 && manifest.device(&device_id).is_some()
    );
    if !begins {
        return Ok(false);
    }
    let empty: bool =
        sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM log_v2.entries WHERE space_id = $1)")
            .bind(space_id)
            .fetch_one(&mut **tx)
            .await?;
    Ok(empty)
}
