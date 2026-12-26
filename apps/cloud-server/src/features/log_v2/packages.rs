//! Key packages outside a change of the key: who is given one, who gets its own,
//! which are missing and which are asked for again. All of it is for a device of
//! the current manifest only, and whether it stands there is asked again under
//! the lock or in the snapshot of the work: a manifest may have taken it out
//! since the admission of the request.

use std::collections::BTreeSet;

use anyhow::{Context, anyhow, ensure};
use kamori_crypto::v2::{
    error::ErrorCode,
    key_package::PackageFor,
    log::entry::{self, KIND_MANIFEST, LogEntry, Section},
};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::{
    access::{self, Reader},
    dto::{MissingPackage, OwnPackage, RecipientKind},
    store::{self, FIRST, LAST, TO_DEVICE},
};

/// A package to give: the manifest that opened its epoch, its recipient and its
/// bytes.
pub(crate) type Given = ([u8; 32], PackageFor, Vec<u8>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestRefusal {
    Core(ErrorCode),
    /// Each pair of the request was asked for less than a minute ago.
    TooSoon,
}

/// Gives packages under the lock of the space, so that no manifest takes a
/// recipient out meanwhile. `None`: the issuer is not in the current manifest.
pub(crate) async fn grant(
    pool: &PgPool,
    space_id: Uuid,
    issuer: Uuid,
    packages: Vec<Given>,
) -> anyhow::Result<Option<Result<(), ErrorCode>>> {
    let mut tx = pool.begin().await?;
    store::lock(&mut tx, space_id).await?;
    if !stands(&mut tx, space_id, issuer).await? {
        // The row that `lock` put for an unknown space goes too.
        tx.rollback().await?;
        return Ok(None);
    }
    granted(tx, space_id, issuer, &packages).await.map(Some)
}

/// The same under a lock already taken, whoever asks; ends `tx`.
pub(super) async fn granted(
    mut tx: Transaction<'_, Postgres>,
    space_id: Uuid,
    issuer: Uuid,
    packages: &[Given],
) -> anyhow::Result<Result<(), ErrorCode>> {
    let loaded = store::load(&mut tx, space_id)
        .await?
        .with_context(|| format!("the space {space_id} is gone under its lock"))?;
    let given: Vec<_> = packages
        .iter()
        .map(|(e, to, p)| (*e, *to, &p[..]))
        .collect();
    let accepted = match loaded.space.grant_packages(&issuer, &given) {
        Ok(accepted) => accepted,
        Err(code) => {
            tx.rollback().await?;
            return Ok(Err(code));
        }
    };
    for of_epoch in &accepted {
        store::put_packages(&mut tx, space_id, of_epoch).await?;
    }
    tx.commit()
        .await
        .with_context(|| format!("commit packages to the space {space_id}"))?;
    Ok(Ok(()))
}

/// The epoch of a pair, its first package and its last.
type OwnRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

/// The packages for the certificate that the current manifest gives the device.
/// Those for an earlier one, whose key may be another or the same, are left out:
/// the answer does not say which certificate a package is for. `None`: the
/// device is not in that manifest.
pub(crate) async fn own(
    pool: &PgPool,
    space_id: Uuid,
    device_id: Uuid,
) -> anyhow::Result<Option<Vec<OwnPackage>>> {
    let context = || format!("read the packages of a device of the space {space_id}");
    let mut tx = store::begin_read(pool).await.with_context(context)?;
    if !stands(&mut tx, space_id, device_id).await? {
        return Ok(None);
    }
    let certificate_hash = certificate_of(&mut tx, space_id, device_id).await?;
    let rows: Vec<OwnRow> = sqlx::query_as(
        "SELECT held.epoch_manifest, held.package, last.package \
         FROM log_v2.packages AS held LEFT JOIN log_v2.packages AS last \
             ON last.space_id = held.space_id AND last.epoch_manifest = held.epoch_manifest \
             AND last.to_kind = held.to_kind AND last.to_hash = held.to_hash AND last.slot = $5 \
         WHERE held.space_id = $1 AND held.to_kind = $2 AND held.to_hash = $3 AND held.slot = $4 \
         ORDER BY held.epoch_manifest",
    )
    .bind(space_id)
    .bind(TO_DEVICE)
    .bind(&certificate_hash[..])
    .bind(FIRST)
    .bind(LAST)
    .fetch_all(&mut *tx)
    .await
    .with_context(context)?;
    let package = |(epoch_manifest, first, last): OwnRow| {
        Ok(OwnPackage {
            epoch_manifest: store::hash32(&epoch_manifest)?,
            first,
            last,
        })
    };
    let packages: anyhow::Result<_> = rows.into_iter().map(package).collect();
    packages.with_context(context).map(Some)
}

/// Each pair of an epoch and a recipient of the current manifest that has no
/// package, or whose device asks for another one. `None`: the device is not in
/// that manifest.
pub(crate) async fn missing(
    pool: &PgPool,
    space_id: Uuid,
    device_id: Uuid,
) -> anyhow::Result<Option<Vec<MissingPackage>>> {
    let context = || format!("list the missing packages of the space {space_id}");
    let mut tx = store::begin_read(pool).await.with_context(context)?;
    if !stands(&mut tx, space_id, device_id).await? {
        return Ok(None);
    }
    let loaded = store::load(&mut tx, space_id)
        .await?
        .with_context(|| format!("the space {space_id} has readers and no row"))?;
    let epochs = loaded.space.epochs();
    let (_, manifest) = loaded
        .space
        .current_manifest()
        .with_context(|| format!("the space {space_id} has readers and no manifest"))?;
    let recipients: Vec<PackageFor> = manifest.recipients().collect();
    let (kinds, hashes): (Vec<i16>, Vec<&[u8]>) = recipients.iter().map(store::recipient).unzip();
    // The places in the two lists, from 1, in their order.
    let rows: Vec<(i64, i64, bool)> = sqlx::query_as(
        "SELECT epoch, recipient, asked FROM ( \
             SELECT epoch, recipient, epoch_manifest, to_kind, to_hash, to_kind = $5 AND EXISTS ( \
                 SELECT 1 FROM log_v2.package_requests AS request WHERE request.space_id = $1 \
                     AND request.epoch_manifest = epochs.epoch_manifest \
                     AND request.to_hash = recipients.to_hash AND request.open \
             ) AS asked \
             FROM unnest($2::bytea[]) WITH ORDINALITY AS epochs (epoch_manifest, epoch) \
             CROSS JOIN unnest($3::smallint[], $4::bytea[]) WITH ORDINALITY \
                 AS recipients (to_kind, to_hash, recipient) \
         ) AS pairs \
         WHERE asked OR NOT EXISTS ( \
             SELECT 1 FROM log_v2.packages AS held WHERE held.space_id = $1 \
                 AND held.epoch_manifest = pairs.epoch_manifest \
                 AND held.to_kind = pairs.to_kind AND held.to_hash = pairs.to_hash \
         ) ORDER BY epoch, recipient",
    )
    .bind(space_id)
    .bind(epochs.iter().map(|hash| &hash[..]).collect::<Vec<_>>())
    .bind(kinds)
    .bind(hashes)
    .bind(TO_DEVICE)
    .fetch_all(&mut *tx)
    .await
    .with_context(context)?;
    let missing = |(epoch, recipient, asked): (i64, i64, bool)| {
        let (to_kind, to) = match recipients[usize::try_from(recipient - 1)?] {
            PackageFor::Device(hash) => (RecipientKind::Device, hash),
            PackageFor::Recovery(hash) => (RecipientKind::Recovery, hash),
        };
        Ok(MissingPackage {
            epoch_manifest: epochs[usize::try_from(epoch - 1)?],
            to_kind,
            to,
            asked,
        })
    };
    let missing: anyhow::Result<_> = rows.into_iter().map(missing).collect();
    missing.with_context(context).map(Some)
}

/// Asks for the packages of `epochs` again, for the device itself under the
/// certificate the current manifest gives it. A pair takes one request a
/// minute, met or not; the others of `epochs` are taken without it. `None`: the
/// device is not in that manifest.
///
/// The lock comes first: the foreign key of a new row waits for the row of the
/// space, and a grant that holds it waits for the old rows of this request.
pub(crate) async fn request(
    pool: &PgPool,
    space_id: Uuid,
    device_id: Uuid,
    epochs: &[[u8; 32]],
) -> anyhow::Result<Option<Result<(), RequestRefusal>>> {
    let context = || format!("ask for packages of the space {space_id}");
    let mut tx = pool.begin().await?;
    store::lock(&mut tx, space_id).await?;
    if !stands(&mut tx, space_id, device_id).await? {
        tx.rollback().await?;
        return Ok(None);
    }
    let certificate_hash = certificate_of(&mut tx, space_id, device_id).await?;
    // One statement does not write a row twice.
    let epochs: BTreeSet<[u8; 32]> = epochs.iter().copied().collect();
    if !all_opened(&mut tx, space_id, &epochs).await? {
        // A lost entry looks the same. Only a log that is whole says that there
        // is no such epoch.
        store::load(&mut tx, space_id)
            .await?
            .with_context(|| format!("the space {space_id} is gone under its lock"))?;
        tx.rollback().await?;
        let unknown = RequestRefusal::Core(ErrorCode::LogReferenceUnknown);
        return Ok(Some(Err(unknown)));
    }
    let written = sqlx::query(
        "INSERT INTO log_v2.package_requests \
             (space_id, epoch_manifest, to_hash, requested_at, open) \
         SELECT $1, epoch_manifest, $3, now(), true \
         FROM unnest($2::bytea[]) AS epochs (epoch_manifest) \
         ON CONFLICT (space_id, epoch_manifest, to_hash) \
         DO UPDATE SET requested_at = excluded.requested_at, open = true \
         WHERE package_requests.requested_at < now() - interval '1 minute'",
    )
    .bind(space_id)
    .bind(epochs.iter().map(|hash| &hash[..]).collect::<Vec<_>>())
    .bind(&certificate_hash[..])
    .execute(&mut *tx)
    .await
    .with_context(context)?;
    if written.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(Some(Err(RequestRefusal::TooSoon)));
    }
    tx.commit().await.with_context(context)?;
    Ok(Some(Ok(())))
}

/// Whether the device is in the current manifest.
async fn stands(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    device_id: Uuid,
) -> anyhow::Result<bool> {
    let reader = access::reader(tx, space_id, device_id)
        .await
        .with_context(|| format!("ask who reads the space {space_id}"))?;
    Ok(reader == Some(Reader::Current))
}

/// The certificate that the current manifest, the last one of the log, gives the
/// device. Of the rest of the log only the number of entries is needed: with the
/// last manifest lost, the one before it would look current.
async fn certificate_of(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    device_id: Uuid,
) -> anyhow::Result<[u8; 32]> {
    let context = || format!("the current manifest of the space {space_id}");
    let row: Option<(Vec<u8>, Vec<u8>, i64, i64)> = sqlx::query_as(
        "SELECT entry_hash, body, head_seq, space_seq + ( \
             SELECT count(*) FROM log_v2.entries AS later \
             WHERE later.space_id = $1 AND later.space_seq > manifest.space_seq \
         ) FROM ( \
             SELECT * FROM log_v2.entries \
             WHERE space_id = $1 AND content_kind = $2 ORDER BY space_seq DESC LIMIT 1 \
         ) AS manifest JOIN log_v2.spaces USING (space_id)",
    )
    .bind(space_id)
    .bind(i16::from(KIND_MANIFEST))
    .fetch_optional(&mut **tx)
    .await
    .with_context(context)?;
    let (entry_hash, body, head_seq, last_seq) = row.with_context(context)?;
    if last_seq != head_seq {
        let lost = anyhow!("with those after it the log ends at {last_seq}, not {head_seq}");
        return Err(lost.context(context()));
    }
    let entry = parsed(&entry_hash, &body).with_context(context)?;
    let Section::Manifest(manifest) = &entry.section else {
        return Err(anyhow!("an entry of another kind").context(context()));
    };
    let (_, slot) = manifest
        .device(&device_id)
        .with_context(|| format!("it does not name the reader {device_id}"))
        .with_context(context)?;
    Ok(slot.device_certificate_hash)
}

/// Whether each of `hashes` is of a manifest of the log that opened an epoch.
async fn all_opened(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    hashes: &BTreeSet<[u8; 32]>,
) -> anyhow::Result<bool> {
    let context = || format!("read epochs of the space {space_id}");
    let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT entry_hash, body FROM log_v2.entries \
         WHERE space_id = $1 AND entry_hash = ANY ($2) AND content_kind = $3",
    )
    .bind(space_id)
    .bind(hashes.iter().map(|hash| &hash[..]).collect::<Vec<_>>())
    .bind(i16::from(KIND_MANIFEST))
    .fetch_all(&mut **tx)
    .await
    .with_context(context)?;
    if rows.len() < hashes.len() {
        return Ok(false);
    }
    // Up to 64 manifests, each with up to 2 048 devices.
    tokio::task::spawn_blocking(move || {
        for (entry_hash, body) in &rows {
            if parsed(entry_hash, body)?.opens_epoch().is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    })
    .await
    .map_err(anyhow::Error::from)
    .flatten()
    .with_context(context)
}

/// The entry that is stored under `entry_hash`.
fn parsed(entry_hash: &[u8], body: &[u8]) -> anyhow::Result<LogEntry> {
    ensure!(
        entry_hash == entry::entry_hash(body),
        "entry {} has another body",
        hex::encode(entry_hash)
    );
    LogEntry::parse(body).map_err(|code| anyhow!("entry {}: {code}", hex::encode(entry_hash)))
}
