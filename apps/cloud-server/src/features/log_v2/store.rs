//! A space of the v2 log out of its rows, and the lock its writers take.

use std::collections::HashMap;

use anyhow::{Context, anyhow, ensure};
use kamori_crypto::v2::{
    identity::DeviceCertificate,
    kdf,
    log::{
        bounds::CHECKPOINT_STATE_MAX_BYTES, entry, server::ServerSpace,
        transition::CertificateLookup,
    },
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// The generation of every space of the stand, its anchor and the `log_hash`
/// of its empty log.
const GENERATION: i32 = 1;
const ZEROS: [u8; 32] = [0; 32];

/// The space and what of the log it was made from.
#[cfg_attr(not(test), expect(dead_code, reason = "no route calls it yet"))]
pub(crate) struct Loaded {
    pub space: ServerSpace,
    /// The `space_seq` of each entry, by its hash.
    pub seq_of: HashMap<[u8; 32], u64>,
    pub head_seq: u64,
    pub head_log_hash: [u8; 32],
}

/// The row of a space: its generation, anchor, `head_seq` and `head_log_hash`.
type SpaceRow = (i32, Vec<u8>, i64, Vec<u8>);
/// An entry: its `space_seq`, `log_hash`, `entry_hash` and body.
type EntryRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>);

/// `None`: no such space. An error is the server's own, never an answer to a
/// client: a code of the core is only text in it.
///
/// The space and its entries are two queries: under the lock of the space or
/// in one snapshot, else a write between them looks like a spoiled log.
#[cfg_attr(not(test), expect(dead_code, reason = "no route calls it yet"))]
pub(crate) async fn load(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
) -> anyhow::Result<Option<Loaded>> {
    let space: Option<SpaceRow> = sqlx::query_as(
        "SELECT log_generation, anchor, head_seq, head_log_hash \
         FROM log_v2.spaces WHERE space_id = $1",
    )
    .bind(space_id)
    .fetch_optional(&mut **tx)
    .await
    .with_context(|| format!("read the space {space_id}"))?;
    let Some(space) = space else {
        return Ok(None);
    };
    let entries: Vec<EntryRow> = sqlx::query_as(
        "SELECT space_seq, log_hash, entry_hash, body FROM log_v2.entries \
         WHERE space_id = $1 ORDER BY space_seq",
    )
    .bind(space_id)
    .fetch_all(&mut **tx)
    .await
    .with_context(|| format!("read the log of the space {space_id}"))?;
    // Tens of milliseconds of the processor for a long log.
    tokio::task::spawn_blocking(move || restored(space_id, space, &entries))
        .await
        .map_err(anyhow::Error::from)
        .flatten()
        .with_context(|| format!("the stored log of the space {space_id}"))
        .map(Some)
}

/// The space from its rows. The core does not see a lost tail, of the log or of
/// one chain, nor another body at the end of a chain: the numbers and the
/// hashes, counted again from the first entry, do.
fn restored(space_id: Uuid, space: SpaceRow, entries: &[EntryRow]) -> anyhow::Result<Loaded> {
    let (generation, anchor, head_seq, head_log_hash) = space;
    let head_seq = head_seq.cast_unsigned();
    let mut seq_of = HashMap::with_capacity(entries.len());
    let mut bodies = Vec::with_capacity(entries.len());
    let mut last = (0, ZEROS);
    for (space_seq, log_hash, stored_hash, body) in entries {
        let seq = last.0 + 1;
        ensure!(
            space_seq.cast_unsigned() == seq,
            "entry {space_seq} stands where {seq} should"
        );
        let entry_hash = entry::entry_hash(body);
        last = (seq, next_log_hash(&last.1, &entry_hash));
        ensure!(*log_hash == last.1, "entry {seq} has another log_hash");
        ensure!(
            *stored_hash == entry_hash,
            "entry {seq} has another entry_hash"
        );
        seq_of.insert(entry_hash, seq);
        bodies.push(body.as_slice());
    }
    ensure!(
        last.0 == head_seq,
        "the log ends at {}, its head_seq is {head_seq}",
        last.0
    );
    ensure!(head_log_hash == last.1, "the head_log_hash is another");
    let space = ServerSpace::restore(
        space_id,
        u32::try_from(generation).context("the generation")?,
        hash32(&anchor)?,
        None,
        CHECKPOINT_STATE_MAX_BYTES,
        &bodies,
    )
    .map_err(|code| anyhow!("the core does not restore it: {code}"))?;
    Ok(Loaded {
        space,
        seq_of,
        head_seq,
        head_log_hash: last.1,
    })
}

/// `log_hash` of the entry `entry_hash` after the one with `previous`.
fn next_log_hash(previous: &[u8; 32], entry_hash: &[u8; 32]) -> [u8; 32] {
    kdf::sha256(&[*previous, *entry_hash].concat())
}

fn hash32(bytes: &[u8]) -> anyhow::Result<[u8; 32]> {
    bytes.try_into().context("a hash of another length")
}

/// Takes the row of the space, put there if there is none, until the end of
/// `tx`. A lock waited for longer than 5 s is an error; every statement of `tx`
/// has 30 s from here on.
///
/// It reads nothing of the log: a statement that waited for the lock sees the
/// log as it was before the wait, so `load` comes after it.
#[cfg_attr(not(test), expect(dead_code, reason = "no route calls it yet"))]
pub(crate) async fn lock(tx: &mut Transaction<'_, Postgres>, space_id: Uuid) -> anyhow::Result<()> {
    let context = || format!("lock the space {space_id}");
    sqlx::raw_sql("SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '30s'")
        .execute(&mut **tx)
        .await
        .with_context(context)?;
    // Without a row there is nothing to hold before the first entry.
    sqlx::query(
        "INSERT INTO log_v2.spaces (space_id, log_generation, anchor, head_seq, head_log_hash) \
         VALUES ($1, $2, $3, 0, $3) ON CONFLICT DO NOTHING",
    )
    .bind(space_id)
    .bind(GENERATION)
    .bind(&ZEROS[..])
    .execute(&mut **tx)
    .await
    .with_context(context)?;
    sqlx::query("SELECT 1 FROM log_v2.spaces WHERE space_id = $1 FOR UPDATE")
        .bind(space_id)
        .fetch_one(&mut **tx)
        .await
        .with_context(context)?;
    Ok(())
}

/// A certificate: its hash and body, `None` for one the log names that is not
/// stored.
type CertificateRow = (Vec<u8>, Option<Vec<u8>>);

/// Device certificates by their hash.
pub(crate) struct Certificates(pub(super) HashMap<[u8; 32], DeviceCertificate>);

impl CertificateLookup for Certificates {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.0.get(hash)
    }
}

/// The certificates the log names and those of `also`. The core found each one
/// the log names when it took the entry, so a missing one is an error; one that
/// only `also` names is left out, for the core to refuse.
#[cfg_attr(not(test), expect(dead_code, reason = "no route calls it yet"))]
pub(crate) async fn certificates(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    also: &[[u8; 32]],
) -> anyhow::Result<Certificates> {
    let also: Vec<&[u8]> = also.iter().map(<[u8; 32]>::as_slice).collect();
    // A name of kind 1 is of a certificate.
    let rows: Vec<CertificateRow> = sqlx::query_as(
        "SELECT hash, body FROM ( \
             SELECT hash, bool_or(of_the_log) AS of_the_log FROM ( \
                 SELECT hash, true AS of_the_log FROM log_v2.named \
                 WHERE space_id = $1 AND kind = 1 \
                 UNION ALL SELECT unnest($2::bytea[]), false \
             ) AS names GROUP BY hash \
         ) AS wanted LEFT JOIN log_v2.certificates USING (hash) \
         WHERE of_the_log OR body IS NOT NULL",
    )
    .bind(space_id)
    .bind(also)
    .fetch_all(&mut **tx)
    .await
    .with_context(|| format!("read the certificates of the space {space_id}"))?;
    // Each has a public key to decode, and a space up to 2 048 devices.
    tokio::task::spawn_blocking(move || rows.iter().map(verified).collect())
        .await
        .map_err(anyhow::Error::from)
        .flatten()
        .with_context(|| format!("the stored certificates of the space {space_id}"))
        .map(Certificates)
}

fn verified((hash, body): &CertificateRow) -> anyhow::Result<([u8; 32], DeviceCertificate)> {
    let body = body
        .as_ref()
        .with_context(|| format!("certificate {} is lost", hex::encode(hash)))?;
    let certificate = DeviceCertificate::from_verified(body)
        .map_err(|code| anyhow!("certificate {}: {code}", hex::encode(hash)))?;
    let hash = hash32(hash)?;
    ensure!(
        certificate.hash() == hash,
        "certificate {} has another body",
        hex::encode(hash)
    );
    Ok((hash, certificate))
}
