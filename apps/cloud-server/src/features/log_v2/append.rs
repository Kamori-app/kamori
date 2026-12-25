//! Takes signed entries into a space of the v2 log: the answers of the core and
//! the rows they leave, in one transaction under the lock of the space.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, anyhow};
use kamori_crypto::v2::{
    error::ErrorCode,
    kdf,
    key_package::PackageFor,
    log::{
        entry::{self, LogEntry, Section},
        manifest::{Closed, ManifestSection},
        server::{Appended, ServerSpace},
        transition::EntryLookup,
    },
};
use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::{
    access::{self, Writer},
    store::{self, Certificates, Loaded, NAMED_CERTIFICATE, NAMED_IDENTITY},
};

/// A body and its signature.
pub(crate) struct Signed {
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
}

/// One request: its entries and what came beside them.
pub(crate) struct Batch {
    pub entries: Vec<Signed>,
    /// Entries that prove the forks a manifest of this request closes.
    pub evidence: Vec<Signed>,
    /// Those of the epoch that the one entry of this request opens.
    pub packages: Vec<(PackageFor, Vec<u8>)>,
}

impl Batch {
    /// What `space` answers; the entries it accepted are in it from here on.
    pub(super) fn offer(
        &self,
        space: &mut ServerSpace,
        certificates: &Certificates,
        uploaded: &Uploaded,
    ) -> Appended {
        fn pairs(list: &[Signed]) -> Vec<(&[u8], &[u8])> {
            list.iter()
                .map(|s| (&s.body[..], &s.signature[..]))
                .collect()
        }
        let packages: Vec<_> = self.packages.iter().map(|(to, p)| (*to, &p[..])).collect();
        space.append(
            &pairs(&self.entries),
            &pairs(&self.evidence),
            &packages,
            certificates,
            &|sha256| uploaded.0.get(sha256).map(|(length, _)| *length),
        )
    }

    /// The certificates the core may ask for: of the authors, and of the
    /// devices the manifests name. What does not parse names none.
    fn certificates(&self) -> Vec<[u8; 32]> {
        let mut named = HashSet::new();
        for signed in self.entries.iter().chain(&self.evidence) {
            // One at a time: a parsed entry may take many times its bytes.
            let Ok(entry) = LogEntry::parse(&signed.body) else {
                continue;
            };
            named.insert(entry.device_certificate_hash);
            if let Section::Manifest(manifest) = &entry.section {
                named.extend(slot_certificates(manifest));
            }
        }
        named.into_iter().collect()
    }

    /// The evidence of the forks that the new closures `added` close, but for
    /// entries of the log, which has them already.
    fn proofs(
        &self,
        added: &[Closed],
        seq_of: &HashMap<[u8; 32], u64>,
    ) -> anyhow::Result<Vec<Proof<'_>>> {
        let forks = added.iter().filter_map(|closed| closed.fork);
        let named: HashSet<[u8; 32]> = forks.flat_map(|f| [f.hash_a, f.hash_b]).collect();
        let mut proofs = vec![];
        if named.is_empty() {
            return Ok(proofs);
        }
        for signed in &self.evidence {
            let entry_hash = entry::entry_hash(&signed.body);
            if !named.contains(&entry_hash) || seq_of.contains_key(&entry_hash) {
                continue;
            }
            let entry = LogEntry::parse(&signed.body)
                .map_err(|code| anyhow!("the evidence it was taken with: {code}"))?;
            proofs.push(Proof {
                entry_hash,
                certificate_hash: entry.device_certificate_hash,
                signed,
            });
        }
        Ok(proofs)
    }
}

/// An entry of the evidence, kept beside the manifest that it was given with.
struct Proof<'a> {
    entry_hash: [u8; 32],
    certificate_hash: [u8; 32],
    signed: &'a Signed,
}

/// The ciphertexts of a request by their SHA-256.
pub(crate) struct Uploaded(HashMap<[u8; 32], (u64, Vec<u8>)>);

impl Uploaded {
    pub(crate) fn of(ciphertexts: Vec<Vec<u8>>) -> Uploaded {
        let by_hash = |bytes: Vec<u8>| (kdf::sha256(&bytes), (bytes.len() as u64, bytes));
        Uploaded(ciphertexts.into_iter().map(by_hash).collect())
    }

    /// Ciphertexts of which only the hash and the length are known, as in the
    /// vectors; what is stored for them is empty.
    #[cfg(test)]
    pub(crate) fn claimed(list: &[([u8; 32], u64)]) -> Uploaded {
        Uploaded(
            list.iter()
                .map(|(hash, length)| (*hash, (*length, vec![])))
                .collect(),
        )
    }
}

/// `Refused` is only what `ServerSpace::append` answered, or `manifest_stale` of
/// `answers_to_removed`; no answer comes after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Accepted {
        entry_hash: [u8; 32],
        space_seq: u64,
    },
    Refused(ErrorCode),
}

/// Takes the lock of the space and asks again who writes: since the admission
/// the space may have begun, or a manifest taken the device out. `None`: the
/// space does not exist for this device.
pub(crate) async fn append(
    pool: &PgPool,
    space_id: Uuid,
    device_id: Uuid,
    batch: Batch,
    uploaded: Uploaded,
) -> anyhow::Result<Option<Vec<Answer>>> {
    let mut tx = pool.begin().await?;
    store::lock(&mut tx, space_id).await?;
    let first = batch.entries.first();
    let first = first.and_then(|signed| LogEntry::parse(&signed.body).ok());
    let answers = match access::writer(&mut tx, space_id, device_id, first.as_ref()).await? {
        Some(Writer::Core) => return answers(tx, space_id, batch, uploaded).await.map(Some),
        Some(Writer::Removed) => {
            Some(answers_to_removed(&mut *tx, space_id, &batch.entries).await?)
        }
        None => None,
    };
    tx.rollback().await?;
    Ok(answers)
}

/// To a device taken out: `Accepted` for the bytes that stand in the log, up to
/// the first others. The answer to those may have been lost; to anything else
/// it is one and the same.
pub(crate) async fn answers_to_removed(
    db: impl PgExecutor<'_>,
    space_id: Uuid,
    entries: &[Signed],
) -> anyhow::Result<Vec<Answer>> {
    let hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|signed| entry::entry_hash(&signed.body))
        .collect();
    // An entry that a closure cut off holds no op id, and is not in the log for
    // its author.
    let rows: Vec<(Vec<u8>, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT entry_hash, space_seq, signature FROM log_v2.entries \
         WHERE space_id = $1 AND entry_hash = ANY ($2) AND op_taken",
    )
    .bind(space_id)
    .bind(hashes.iter().map(|hash| &hash[..]).collect::<Vec<_>>())
    .fetch_all(db)
    .await
    .with_context(|| format!("look for entries of the space {space_id}"))?;
    let stored: HashMap<&[u8], (i64, &[u8])> = rows
        .iter()
        .map(|(hash, space_seq, signature)| (&hash[..], (*space_seq, &signature[..])))
        .collect();
    let mut answers = vec![];
    for (signed, entry_hash) in entries.iter().zip(hashes) {
        match stored.get(&entry_hash[..]) {
            Some((space_seq, signature)) if *signature == signed.signature => {
                answers.push(Answer::Accepted {
                    entry_hash,
                    space_seq: space_seq.cast_unsigned(),
                });
            }
            _ => {
                answers.push(Answer::Refused(ErrorCode::ManifestStale));
                break;
            }
        }
    }
    Ok(answers)
}

/// The answers of the core under a lock already taken, to whoever asks; ends
/// `tx`. After an error the database has nothing of the request, though the
/// space in memory has: it is dropped, never used again.
pub(super) async fn answers(
    mut tx: Transaction<'_, Postgres>,
    space_id: Uuid,
    batch: Batch,
    uploaded: Uploaded,
) -> anyhow::Result<Vec<Answer>> {
    let mut loaded = store::load(&mut tx, space_id)
        .await?
        .with_context(|| format!("the space {space_id} is gone under its lock"))?;
    let certificates = store::certificates(&mut tx, space_id, &batch.certificates()).await?;
    let current = loaded.space.current_manifest();
    // Of the manifest right before the next one, even of this very request.
    let mut closures = current.map_or_else(Vec::new, |(_, m)| m.closed_chains.clone());
    // Hybrid signatures, and the state of the whole log for a checkpoint.
    let (loaded, batch, uploaded, appended) = tokio::task::spawn_blocking(move || {
        let appended = batch.offer(&mut loaded.space, &certificates, &uploaded);
        (loaded, batch, uploaded, appended)
    })
    .await
    .with_context(|| format!("offer entries to the space {space_id}"))?;

    let Loaded {
        space,
        mut seq_of,
        mut head_seq,
        mut head_log_hash,
    } = loaded;
    let before = head_seq;
    let mut names = Names::default();
    let mut answers = Vec::with_capacity(appended.answers.len());
    for (at, answer) in appended.answers.iter().enumerate() {
        let entry_hash = match answer {
            Ok(entry_ref) => entry_ref.entry_hash,
            Err(code) => {
                // The core has two for a checkpoint with a `generation-close`.
                answers.push(Answer::Refused(*code));
                break;
            }
        };
        // A repeat, of an entry of this very request too, changes nothing.
        if !seq_of.contains_key(&entry_hash) {
            head_seq += 1;
            head_log_hash = store::next_log_hash(&head_log_hash, &entry_hash);
            let entry = space
                .by_hash(&entry_hash)
                .with_context(|| format!("the core lost entry {head_seq} of {space_id}"))?;
            let new = New {
                space_seq: head_seq.cast_signed(),
                log_hash: head_log_hash,
                entry_hash,
                entry,
                signed: &batch.entries[at],
            };
            // One by one is the simplest, not a must: the entries are of one
            // device, whose closure of its own chain stands right before the
            // manifest, so none takes an op id that another of them frees.
            let context = || format!("write entry {head_seq} of the space {space_id}");
            put_entry(&mut tx, space_id, &new, &uploaded)
                .await
                .with_context(context)?;
            names.certificate(entry.device_certificate_hash, new.space_seq);
            if let Section::Manifest(manifest) = &entry.section {
                // A closure only carried over from the manifest before frees and
                // proves nothing again.
                let mut added = manifest.closed_chains.clone();
                added.retain(|closed| !closures.contains(closed));
                let proofs = batch.proofs(&added, &seq_of).with_context(context)?;
                put_manifest(&mut tx, space_id, new.space_seq, manifest, &added, &proofs)
                    .await
                    .with_context(context)?;
                names.manifest(manifest, new.space_seq);
                for proof in &proofs {
                    names.certificate(proof.certificate_hash, new.space_seq);
                }
                closures.clone_from(&manifest.closed_chains);
            }
            seq_of.insert(entry_hash, head_seq);
        }
        answers.push(Answer::Accepted {
            entry_hash,
            space_seq: seq_of[&entry_hash],
        });
    }
    if head_seq == before {
        // The row that `lock` put for a space without a log goes too.
        tx.rollback().await?;
        return Ok(answers);
    }
    names.put(&mut tx, space_id).await?;
    if let Some(packages) = &appended.packages {
        store::put_packages(&mut tx, space_id, packages).await?;
    }
    sqlx::query("UPDATE log_v2.spaces SET head_seq = $2, head_log_hash = $3 WHERE space_id = $1")
        .bind(space_id)
        .bind(head_seq.cast_signed())
        .bind(&head_log_hash[..])
        .execute(&mut *tx)
        .await
        .with_context(|| format!("move the head of the space {space_id}"))?;
    tx.commit()
        .await
        .with_context(|| format!("commit to the space {space_id}"))?;
    Ok(answers)
}

/// An entry the log did not have, at its number.
struct New<'a> {
    space_seq: i64,
    log_hash: [u8; 32],
    entry_hash: [u8; 32],
    entry: &'a LogEntry,
    signed: &'a Signed,
}

async fn put_entry(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    new: &New<'_>,
    uploaded: &Uploaded,
) -> anyhow::Result<()> {
    let entry = new.entry;
    let ciphertext = match &entry.section {
        Section::Ordinary(section) => {
            let uploaded = uploaded.0.get(&section.ciphertext_sha256);
            Some(&uploaded.context("no ciphertext")?.1)
        }
        _ => None,
    };
    sqlx::query(
        "INSERT INTO log_v2.entries (space_id, space_seq, log_hash, entry_hash, device_id, \
         chain_segment, position, content_kind, op_id, op_taken, body, signature, ciphertext) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true, $10, $11, $12)",
    )
    .bind(space_id)
    .bind(new.space_seq)
    .bind(&new.log_hash[..])
    .bind(&new.entry_hash[..])
    .bind(entry.chain.device_id)
    .bind(entry.chain.chain_segment.cast_signed())
    .bind(entry.position.cast_signed())
    .bind(i16::from(entry.content_kind))
    .bind(entry.op_id)
    .bind(&new.signed.body)
    .bind(&new.signed.signature)
    .bind(ciphertext)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// What the new manifest at `space_seq` changes beside its own row: the op ids
/// that its new closures `added` free, who reads the log, the evidence.
async fn put_manifest(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    space_seq: i64,
    manifest: &ManifestSection,
    added: &[Closed],
    proofs: &[Proof<'_>],
) -> anyhow::Result<()> {
    let segments = added.iter().map(|c| c.chain.chain_segment.cast_signed());
    let positions = added.iter().map(|c| c.position.cast_signed());
    // Of a self-closure the manifest itself stands past it, and stays.
    sqlx::query(
        "UPDATE log_v2.entries SET op_taken = false \
         FROM unnest($3::uuid[], $4::bigint[], $5::bigint[]) \
             AS closed (device_id, chain_segment, position) \
         WHERE entries.space_id = $1 AND entries.space_seq <> $2 \
             AND entries.device_id = closed.device_id \
             AND entries.chain_segment = closed.chain_segment \
             AND entries.position > closed.position",
    )
    .bind(space_id)
    .bind(space_seq)
    .bind(added.iter().map(|c| c.chain.device_id).collect::<Vec<_>>())
    .bind(segments.collect::<Vec<_>>())
    .bind(positions.collect::<Vec<_>>())
    .execute(&mut **tx)
    .await?;

    let slots = manifest.members.iter().flat_map(|m| &m.devices);
    let devices: Vec<Uuid> = slots.map(|slot| slot.device_id).collect();
    sqlx::query(
        "UPDATE log_v2.readers SET last_seq = $2 \
         WHERE space_id = $1 AND last_seq IS NULL AND device_id <> ALL ($3)",
    )
    .bind(space_id)
    .bind(space_seq)
    .bind(&devices)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO log_v2.readers (space_id, device_id) SELECT $1, unnest($2::uuid[]) \
         ON CONFLICT (space_id, device_id) DO UPDATE SET last_seq = NULL \
         WHERE readers.last_seq IS NOT NULL",
    )
    .bind(space_id)
    .bind(&devices)
    .execute(&mut **tx)
    .await?;

    for proof in proofs {
        sqlx::query(
            "INSERT INTO log_v2.evidence (space_id, space_seq, entry_hash, body, signature) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(space_id)
        .bind(space_seq)
        .bind(&proof.entry_hash[..])
        .bind(&proof.signed.body)
        .bind(&proof.signed.signature)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

fn slot_certificates(manifest: &ManifestSection) -> impl Iterator<Item = [u8; 32]> {
    let slots = manifest.members.iter().flat_map(|m| &m.devices);
    slots.map(|slot| slot.device_certificate_hash)
}

/// What the entries of a request name, by the kind and the hash, each with the
/// first entry that names it.
#[derive(Default)]
struct Names(HashMap<(i16, [u8; 32]), i64>);

impl Names {
    /// Of an author, whose identity the manifest before it named already.
    fn certificate(&mut self, hash: [u8; 32], space_seq: i64) {
        self.0.entry((NAMED_CERTIFICATE, hash)).or_insert(space_seq);
    }

    fn manifest(&mut self, manifest: &ManifestSection, space_seq: i64) {
        for hash in slot_certificates(manifest) {
            self.certificate(hash, space_seq);
        }
        for member in &manifest.members {
            let name = (NAMED_IDENTITY, member.account_identity_hash);
            self.0.entry(name).or_insert(space_seq);
        }
    }

    /// Writes those that no entry before the request named.
    async fn put(self, tx: &mut Transaction<'_, Postgres>, space_id: Uuid) -> anyhow::Result<()> {
        let (mut kinds, mut hashes, mut numbers) = (vec![], vec![], vec![]);
        for ((kind, hash), space_seq) in &self.0 {
            kinds.push(*kind);
            hashes.push(&hash[..]);
            numbers.push(*space_seq);
        }
        sqlx::query(
            "INSERT INTO log_v2.named (space_id, kind, hash, space_seq) \
             SELECT $1, * FROM unnest($2::smallint[], $3::bytea[], $4::bigint[]) \
             ON CONFLICT DO NOTHING",
        )
        .bind(space_id)
        .bind(kinds)
        .bind(hashes)
        .bind(numbers)
        .execute(&mut **tx)
        .await
        .with_context(|| format!("write the names of the space {space_id}"))?;
        Ok(())
    }
}
