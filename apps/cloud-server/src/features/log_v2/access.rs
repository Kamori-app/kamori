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

/// Who answers a request to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Writer {
    /// In the current manifest, or the one that begins the log: the core answers.
    Core,
    /// Taken out: the server answers, `append::answers_to_removed`. The codes
    /// of the core would tell the device each change of the key since then.
    Removed,
}

/// `None`: the space does not exist for this device. `first` is the first entry
/// of the request, if it parses.
pub(crate) async fn writer(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    device_id: Uuid,
    first: Option<&LogEntry>,
) -> anyhow::Result<Option<Writer>> {
    match reader(tx, space_id, device_id).await? {
        Some(Reader::Current) => return Ok(Some(Writer::Core)),
        Some(Reader::Until(_)) => return Ok(Some(Writer::Removed)),
        None => {}
    }
    let begins = matches!(
        first.map(|entry| &entry.section),
        Some(Section::Manifest(manifest))
            if manifest.manifest_seq == 1 && manifest.device(&device_id).is_some()
    );
    if !begins {
        return Ok(None);
    }
    let empty: bool =
        sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM log_v2.entries WHERE space_id = $1)")
            .bind(space_id)
            .fetch_one(&mut **tx)
            .await?;
    Ok(empty.then_some(Writer::Core))
}
