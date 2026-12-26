//! Reads the v2 log by pages, and the head of one chain. Who asks, how far it
//! sees and all it is given are of one snapshot: the admission of the request
//! came before it, and a manifest may have taken the device out since.

use std::collections::HashSet;

use anyhow::{Context, anyhow, ensure};
use kamori_crypto::v2::{
    identity, kdf,
    log::{
        entry::{self, ChainId, EntryRef, LogEntry, Section},
        manifest::ForkProof,
    },
};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::{
    access::{self, Reader},
    dto::{EntriesPage, Evidence, LoggedEntry, SignedBody},
    store::{self, NAMED_CERTIFICATE, NAMED_IDENTITY, ZEROS},
};

/// The most bytes the entries of a page take: bodies, signatures, ciphertexts.
/// A first entry is given whatever it takes.
const PAGE_MAX_BYTES: i64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadRefusal {
    /// The device never stood in an accepted manifest of the space.
    NotFound,
    /// No entry the device may see has this number and this `log_hash`.
    CursorUnknown,
}

/// The entries after the cursor, up to `limit` of them, with all that is needed
/// to check them and that no page before had. A device taken out gets the log
/// up to the manifest that did it, as if it ended there.
///
/// What the log names and the database lost is an error, never a shorter page:
/// the device would take that one for whole. Only an identity may be missing.
pub(crate) async fn page(
    pool: &PgPool,
    space_id: Uuid,
    device_id: Uuid,
    after: u64,
    log_hash: [u8; 32],
    limit: u16,
) -> anyhow::Result<Result<EntriesPage, ReadRefusal>> {
    let context = || format!("read the space {space_id} after {after}");
    let mut tx = store::begin_read(pool).await.with_context(context)?;
    let Some(reader) = access::reader(&mut tx, space_id, device_id)
        .await
        .with_context(context)?
    else {
        return Ok(Err(ReadRefusal::NotFound));
    };
    let head_seq = match reader {
        Reader::Current => head_seq(&mut tx, space_id).await.with_context(context)?,
        Reader::Until(last_seq) => last_seq,
    };
    // No entry has a number that the database cannot hold.
    let cursor = i64::try_from(after).ok().filter(|after| *after <= head_seq);
    let Some(first) = cursor else {
        return Ok(Err(ReadRefusal::CursorUnknown));
    };
    let known = log_hash_at(&mut tx, space_id, first)
        .await
        .with_context(context)?;
    if known.is_none_or(|known| known != log_hash) {
        return Ok(Err(ReadRefusal::CursorUnknown));
    }
    let page = after_cursor(&mut tx, space_id, (first, log_hash), head_seq, limit)
        .await
        .with_context(context)?;
    Ok(Ok(page))
}

/// The head of `chain` by the rules of the core, `Some(None)` for a chain
/// without entries. `None`: the device is not in the current manifest.
pub(crate) async fn head(
    pool: &PgPool,
    space_id: Uuid,
    device_id: Uuid,
    chain: ChainId,
) -> anyhow::Result<Option<Option<EntryRef>>> {
    let context = || format!("read a head of the space {space_id}");
    let mut tx = store::begin_read(pool).await.with_context(context)?;
    let reader = access::reader(&mut tx, space_id, device_id)
        .await
        .with_context(context)?;
    if reader != Some(Reader::Current) {
        return Ok(None);
    }
    let loaded = store::load(&mut tx, space_id)
        .await?
        .with_context(|| format!("the space {space_id} has readers and no row"))?;
    Ok(Some(loaded.space.head(&chain)))
}

async fn head_seq(tx: &mut Transaction<'_, Postgres>, space_id: Uuid) -> anyhow::Result<i64> {
    let head_seq = sqlx::query_scalar("SELECT head_seq FROM log_v2.spaces WHERE space_id = $1")
        .bind(space_id)
        .fetch_one(&mut **tx)
        .await?;
    Ok(head_seq)
}

/// `log_hash` of the entry `space_seq`, of the empty log for 0.
async fn log_hash_at(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    space_seq: i64,
) -> anyhow::Result<Option<Vec<u8>>> {
    if space_seq == 0 {
        return Ok(Some(ZEROS.to_vec()));
    }
    let log_hash = sqlx::query_scalar(
        "SELECT log_hash FROM log_v2.entries WHERE space_id = $1 AND space_seq = $2",
    )
    .bind(space_id)
    .bind(space_seq)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(log_hash)
}

/// An entry: its `space_seq`, `log_hash`, body, signature and ciphertext.
type EntryRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>);
/// What an entry names: its hash, and the body and signature if they are stored.
type NamedRow = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);
/// An entry of the evidence: the `space_seq` of its manifest, its hash, body
/// and signature.
type EvidenceRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>);

/// The page behind a cursor that is an entry of the log, or its start.
async fn after_cursor(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    (after, log_hash): (i64, [u8; 32]),
    head_seq: i64,
    limit: u16,
) -> anyhow::Result<EntriesPage> {
    let head = head_seq.cast_unsigned();
    if after == head_seq {
        return Ok(EntriesPage {
            head_seq: head,
            entries: vec![],
            certificates: vec![],
            identities: vec![],
            evidence: vec![],
        });
    }
    // By its number, not by `LIMIT`: without statistics that one has the
    // database sort all the rest of the log.
    let end = head_seq.min(after.saturating_add(limit.into()));
    let entries: Vec<EntryRow> = sqlx::query_as(
        "SELECT space_seq, log_hash, body, signature, ciphertext FROM ( \
             SELECT *, sum(octet_length(body) + octet_length(signature) \
                 + coalesce(octet_length(ciphertext), 0)) OVER (ORDER BY space_seq) AS bytes \
             FROM log_v2.entries \
             WHERE space_id = $1 AND space_seq > $2 AND space_seq <= $3 \
         ) AS page WHERE bytes <= $4 OR space_seq = $2 + 1 ORDER BY space_seq",
    )
    .bind(space_id)
    .bind(after)
    .bind(end)
    .bind(PAGE_MAX_BYTES)
    .fetch_all(&mut **tx)
    .await?;
    let last = entries.last().map(|row| row.0);
    let last = last.with_context(|| format!("no entry follows, the head is {head_seq}"))?;
    let certificates: Vec<NamedRow> = sqlx::query_as(
        "SELECT hash, certificates.body, certificates.signature \
         FROM log_v2.named LEFT JOIN log_v2.certificates USING (hash) \
         WHERE space_id = $1 AND kind = $2 AND space_seq > $3 AND space_seq <= $4 \
         ORDER BY space_seq, hash",
    )
    .bind(space_id)
    .bind(NAMED_CERTIFICATE)
    .bind(after)
    .bind(last)
    .fetch_all(&mut **tx)
    .await?;
    let evidence: Vec<EvidenceRow> = sqlx::query_as(
        "SELECT space_seq, entry_hash, body, signature FROM log_v2.evidence \
         WHERE space_id = $1 AND space_seq > $2 AND space_seq <= $3 \
         ORDER BY space_seq, entry_hash",
    )
    .bind(space_id)
    .bind(after)
    .bind(last)
    .fetch_all(&mut **tx)
    .await?;
    // Hashes of up to 8 MiB, and the public keys of the certificates.
    let checked = tokio::task::spawn_blocking(move || {
        checked((after, log_hash), entries, certificates, evidence)
    })
    .await
    .map_err(anyhow::Error::from)
    .flatten()?;
    require_names(tx, space_id, last, &checked.names).await?;
    require_proofs(tx, space_id, &checked.proofs).await?;
    let identities = identities(tx, space_id, (after, last), &checked.accounts).await?;
    Ok(EntriesPage {
        head_seq: head,
        entries: checked.entries,
        certificates: checked.certificates,
        identities,
        evidence: checked.evidence,
    })
}

/// The rows of a page, found to be those the log was made of.
struct Checked {
    entries: Vec<LoggedEntry>,
    certificates: Vec<SignedBody>,
    evidence: Vec<Evidence>,
    /// The identities of the accounts of `certificates`.
    accounts: HashSet<[u8; 32]>,
    /// The certificates that the entries and the evidence of the page name.
    names: HashSet<[u8; 32]>,
    /// The entries that prove the forks the manifests of the page close.
    proofs: HashSet<[u8; 32]>,
}

fn checked(
    (after, log_hash): (i64, [u8; 32]),
    rows: Vec<EntryRow>,
    named: Vec<NamedRow>,
    proving: Vec<EvidenceRow>,
) -> anyhow::Result<Checked> {
    let mut entries = Vec::with_capacity(rows.len());
    let mut hashes = Vec::with_capacity(rows.len());
    let (mut names, mut proofs) = (HashSet::new(), HashSet::new());
    let mut last = (after, log_hash);
    for (space_seq, stored_hash, body, signature, ciphertext) in rows {
        let expected = last.0 + 1;
        ensure!(
            space_seq == expected,
            "entry {space_seq} stands where {expected} should"
        );
        let entry_hash = entry::entry_hash(&body);
        last = (expected, store::next_log_hash(&last.1, &entry_hash));
        // The device counts it from the bodies: with another one its next
        // cursor would be unknown, each time it reads the log again.
        ensure!(
            stored_hash == last.1,
            "entry {space_seq} has another log_hash"
        );
        let entry = LogEntry::parse(&body).map_err(|code| anyhow!("entry {space_seq}: {code}"))?;
        names.insert(entry.device_certificate_hash);
        match &entry.section {
            Section::Ordinary(section) => ensure!(
                ciphertext.as_deref().map(kdf::sha256) == Some(section.ciphertext_sha256),
                "entry {space_seq} has another ciphertext"
            ),
            Section::Manifest(manifest) => {
                let slots = manifest.members.iter().flat_map(|m| &m.devices);
                names.extend(slots.map(|slot| slot.device_certificate_hash));
                let forks = manifest.closed_chains.iter().filter_map(|c| c.fork);
                proofs.extend(forks.flat_map(|ForkProof { hash_a, hash_b, .. }| [hash_a, hash_b]));
            }
            _ => {}
        }
        hashes.push(entry_hash);
        entries.push(LoggedEntry {
            space_seq: space_seq.cast_unsigned(),
            body,
            signature,
            ciphertext,
        });
    }
    let mut certificates = Vec::with_capacity(named.len());
    let mut accounts = HashSet::new();
    for (hash, body, signature) in named {
        let (_, certificate) = store::verified(&hash, body.as_deref())?;
        accounts.insert(certificate.account_identity_hash);
        certificates.extend(signed(body, signature));
    }
    let mut evidence = Vec::with_capacity(proving.len());
    for (space_seq, hash, body, signature) in proving {
        ensure!(
            hash == entry::entry_hash(&body),
            "the evidence of entry {space_seq} has another body"
        );
        let entry = LogEntry::parse(&body)
            .map_err(|code| anyhow!("the evidence of entry {space_seq}: {code}"))?;
        names.insert(entry.device_certificate_hash);
        evidence.push(Evidence {
            manifest_hash: hashes[usize::try_from(space_seq - after - 1)?],
            body,
            signature,
        });
    }
    Ok(Checked {
        entries,
        certificates,
        evidence,
        accounts,
        names,
        proofs,
    })
}

fn signed(body: Option<Vec<u8>>, signature: Option<Vec<u8>>) -> Option<SignedBody> {
    Some(SignedBody {
        body: body?,
        signature: signature?,
    })
}

/// Each certificate that a page up to `last` needs is named by then, most of
/// them before the page: it came with an earlier one, or comes with this one.
/// Without the name the page would lack it and look whole.
async fn require_names(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    last: i64,
    names: &HashSet<[u8; 32]>,
) -> anyhow::Result<()> {
    let lost: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT given.hash FROM unnest($2::bytea[]) AS given (hash) \
         WHERE NOT EXISTS (SELECT 1 FROM log_v2.named \
             WHERE space_id = $1 AND kind = $3 AND named.hash = given.hash AND space_seq <= $4) \
         LIMIT 1",
    )
    .bind(space_id)
    .bind(names.iter().map(|hash| &hash[..]).collect::<Vec<_>>())
    .bind(NAMED_CERTIFICATE)
    .bind(last)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(hash) = lost {
        anyhow::bail!("the name of certificate {} is lost", hex::encode(hash));
    }
    Ok(())
}

/// Each of `proofs` is an entry of the log or of its evidence. The load of the
/// space does not miss a lost one, and a device cannot check the closure
/// without it. A closure carried over has it under an earlier manifest.
async fn require_proofs(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    proofs: &HashSet<[u8; 32]>,
) -> anyhow::Result<()> {
    if proofs.is_empty() {
        return Ok(());
    }
    let lost: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT hash FROM unnest($2::bytea[]) AS proofs (hash) \
         WHERE NOT EXISTS (SELECT 1 FROM log_v2.entries \
                 WHERE space_id = $1 AND entry_hash = hash) \
             AND NOT EXISTS (SELECT 1 FROM log_v2.evidence \
                 WHERE space_id = $1 AND entry_hash = hash) \
         LIMIT 1",
    )
    .bind(space_id)
    .bind(proofs.iter().map(|hash| &hash[..]).collect::<Vec<_>>())
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(hash) = lost {
        anyhow::bail!("the proof {} of a fork is lost", hex::encode(hash));
    }
    Ok(())
}

/// The identities that the entries of the page name first, and those of
/// `accounts`: a certificate is checked with the identity of its account, and
/// an earlier page may have been read before that one was stored.
///
/// The core checks no identity of a member, so an accepted manifest may name
/// one that nobody has. To refuse the page would close the log for ever.
async fn identities(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    (after, last): (i64, i64),
    accounts: &HashSet<[u8; 32]>,
) -> anyhow::Result<Vec<SignedBody>> {
    let rows: Vec<NamedRow> = sqlx::query_as(
        "SELECT hash, identities.body, identities.signature FROM ( \
             SELECT hash FROM log_v2.named \
             WHERE space_id = $1 AND kind = $2 AND space_seq > $3 AND space_seq <= $4 \
             UNION SELECT unnest($5::bytea[]) \
         ) AS wanted LEFT JOIN log_v2.identities USING (hash) ORDER BY hash",
    )
    .bind(space_id)
    .bind(NAMED_IDENTITY)
    .bind(after)
    .bind(last)
    .bind(accounts.iter().map(|hash| &hash[..]).collect::<Vec<_>>())
    .fetch_all(&mut **tx)
    .await?;
    // Another body under the hash is as good as none to the device.
    let (found, lost) = tokio::task::spawn_blocking(move || {
        let (mut found, mut lost) = (vec![], vec![]);
        for (hash, body, signature) in rows {
            let body = body.filter(|body| identity::account_identity_hash(body)[..] == hash);
            match signed(body, signature) {
                Some(identity) => found.push(identity),
                None => lost.push(hash),
            }
        }
        (found, lost)
    })
    .await?;
    if let Some(first) = lost.first() {
        let first = hex::encode(first);
        tracing::warn!(%space_id, lost = lost.len(), %first,
            "identities named by a page of the v2 log are not stored");
    }
    Ok(found)
}
