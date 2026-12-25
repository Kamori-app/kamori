//! Pages as a device takes them: random logs go in by requests, and the view of
//! the core gets every page as it comes. What a page lacks leaves an entry of it
//! undecided.

use std::collections::{BTreeMap, HashMap};

use kamori_crypto::v2::{
    error::ErrorCode,
    identity::{DeviceCertificate, verify_account_identity, verify_device_certificate},
    log::{
        client::{EntryOutcome, OwnIdentity, SpaceHealth, SpaceView},
        entry::{self, EntryRef, LogEntry, Section},
        manifest::Role,
        pins::Pins,
        transition::Profile,
    },
};
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    append::{self, Answer},
    read::{self, ReadRefusal},
    store::{self, Certificates},
    test_support::{
        Device, Log, SCOPE, START, Stored, TestDatabase, add, request_of, without_devices,
    },
};

/// The choices that make a log. Its op ids are random all the same.
struct Choices(u64);

impl Choices {
    fn below(&mut self, count: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) % count as u64) as usize
    }

    fn one_of(&mut self, indices: &[usize]) -> Option<usize> {
        (!indices.is_empty()).then(|| indices[self.below(indices.len())])
    }
}

struct Random {
    log: Log,
    /// The first one is an owner and stays in the space.
    devices: Vec<Device>,
}

impl Random {
    async fn begin(pool: &PgPool, space_id: Uuid) -> Random {
        let (owner, third) = (Device::new(1), Device::new(3));
        let (second, sibling) = (owner.sibling(2), third.sibling(6));
        let devices = vec![
            owner,
            second,
            third,
            Device::new(4),
            Device::new(5),
            sibling,
        ];
        let others = [&devices[1], &devices[2], &devices[3]];
        let mut log = Log::begin(space_id, &devices[0], &others);
        for device in &devices {
            device.publish(pool).await;
            log.know(device);
        }
        Random { log, devices }
    }

    /// The name of what was added; `None` if there is nobody to do it to, or the
    /// core refuses it.
    async fn step(&mut self, pool: &PgPool, choices: &mut Choices) -> Option<&'static str> {
        let Random { log, devices } = self;
        let manifest = log.space.current_manifest()?.1.clone();
        let (inside, outside): (Vec<usize>, Vec<usize>) =
            (0..devices.len()).partition(|at| manifest.device(&devices[*at].id).is_some());
        let owner = &devices[0];
        let any = choices.one_of(&inside)?;
        let other = choices.one_of(&inside[1..]);
        let (what, next) = match choices.below(10) {
            0..=2 => ("an operation", log.operation(&devices[any])),
            3 => ("a removal", log.rotation(owner, &[&devices[other?]])),
            4 | 5 => {
                let joining = &devices[choices.one_of(&outside)?];
                let mut members = manifest.members.iter();
                let known = members.any(|m| m.account_identity_hash == joining.account);
                let device_comes = known || choices.below(2) == 0;
                let next = log.manifest(owner, |next| {
                    if device_comes {
                        add(next, joining, Role::Editor);
                    } else {
                        let member = without_devices(joining.account, Role::Editor);
                        next.members.push(member);
                        next.members.sort_by_key(|m| m.account_identity_hash);
                    }
                    if !known {
                        log.open_epoch(next);
                    }
                });
                let what = ["a member without devices", "a device"][usize::from(device_comes)];
                (what, next)
            }
            6 => {
                let renewed = devices[any].renewed();
                renewed.publish(pool).await;
                log.know(&renewed);
                let next = log.manifest(&devices[any], |next| {
                    let slots = next.members.iter_mut().flat_map(|m| &mut m.devices);
                    for slot in slots.filter(|slot| slot.device_id == renewed.id) {
                        slot.device_certificate_hash = renewed.certificate_hash;
                    }
                });
                log.try_take(next).ok()?;
                devices[any] = renewed;
                return Some("a renewed certificate");
            }
            7 => {
                let checkpoint = log.checkpoint(owner);
                log.try_take(checkpoint).ok()?;
                let next = log.manifest(owner, |next| next.closed_chains.clear());
                ("a checkpoint and no closures", next)
            }
            8 => ("a new chain", log.reopening(&devices[any], &devices[any])),
            _ => {
                let forked = &devices[other?];
                // Now and then under a certificate that no manifest names.
                let proof = if choices.below(2) == 0 {
                    let renewed = forked.renewed();
                    renewed.publish(pool).await;
                    log.know(&renewed);
                    log.operation(&renewed)
                } else {
                    log.operation(forked)
                };
                let taken = log.operation(forked);
                log.try_take(taken.clone()).ok()?;
                let stays = choices.below(2) == 0;
                let closure = log.fork_closure(owner, forked, (&taken, &proof), stays);
                ("a fork", closure)
            }
        };
        log.try_take(next).ok()?;
        Some(what)
    }

    /// How many of the first `sent` entries `device` may read; `None` if none
    /// of them let it in.
    fn seen_by(&self, device: Uuid, sent: usize) -> Option<usize> {
        let (mut stands, mut last) = (false, None);
        for (stored, number) in self.log.entries[..sent].iter().zip(1..) {
            if let Section::Manifest(manifest) = stored.entry().section {
                let stood = stands;
                stands = manifest.device(&device).is_some();
                if stood && !stands {
                    last = Some(number);
                }
            }
        }
        if stands { Some(sent) } else { last }
    }
}

/// Reads all that `device` may see, in pages of random lengths.
async fn read_whole(
    pool: &PgPool,
    log: &Log,
    device: &Device,
    seen: usize,
    choices: &mut Choices,
    what: &str,
) {
    let genesis = &log.entries[0];
    let (body, hash) = (genesis.entry(), genesis.hash());
    let pins = Pins::created(Profile::Cloud, &body, hash, &device.account).unwrap();
    let own = OwnIdentity {
        device_id: device.id,
        account_identity_hash: device.account,
    };
    let (space_id, anchor) = (log.space_id, [0; 32]);
    let mut view = SpaceView::new(
        Profile::Cloud,
        space_id,
        1,
        anchor,
        None,
        Some(own),
        Some(pins),
    )
    .unwrap();
    let mut certificates = Certificates(HashMap::new());
    let mut refs: Vec<EntryRef> = vec![];
    let (mut after, mut log_hash) = START;
    while (after as usize) < seen {
        let limit = [1, 2, 3, 5, 500][choices.below(5)];
        let page = read::page(pool, space_id, device.id, after, log_hash, limit).await;
        let page = page.unwrap().expect(what);
        assert_eq!(page.head_seq, seen as u64, "{what}");
        let expected = (seen - after as usize).min(limit.into());
        assert_eq!(page.entries.len(), expected, "{what}");

        // Each certificate is checked with an identity of this very page.
        let identities: HashMap<_, _> = page
            .identities
            .iter()
            .map(|i| verify_account_identity(&i.body, &i.signature, SCOPE).unwrap())
            .map(|identity| (identity.hash(), identity))
            .collect();
        for given in &page.certificates {
            let account = DeviceCertificate::from_verified(&given.body).unwrap();
            let identity = &identities[&account.account_identity_hash];
            let certificate =
                verify_device_certificate(&given.body, &given.signature, identity, SCOPE).unwrap();
            let before = certificates.0.insert(certificate.hash(), certificate);
            assert!(before.is_none(), "{what}: a certificate came twice");
        }
        for proof in &page.evidence {
            view.ingest_evidence(&proof.body, &proof.signature, &certificates)
                .unwrap();
        }
        let pairs: Vec<(&[u8], &[u8])> = page
            .entries
            .iter()
            .map(|e| (&e.body[..], &e.signature[..]))
            .collect();
        for taken in view.ingest_batch(&pairs, &certificates) {
            taken.expect(what);
        }
        for (body, _) in pairs {
            let entry_hash = entry::entry_hash(body);
            refs.push(LogEntry::parse(body).unwrap().entry_ref(entry_hash));
            log_hash = store::next_log_hash(&log_hash, &entry_hash);
            after += 1;
        }
        for at in &refs {
            let outcome = view.outcome(at);
            assert!(
                matches!(
                    outcome,
                    Some(
                        EntryOutcome::Applied
                            | EntryOutcome::Rejected(ErrorCode::LogAfterCut)
                            | EntryOutcome::ReturnedToQueue
                    )
                ),
                "{what}, after {after}: {outcome:?}"
            );
        }
        assert!(
            matches!(view.health(), SpaceHealth::Ok | SpaceHealth::Syncing),
            "{what}, after {after}: {:?}",
            view.health()
        );
    }
    assert!(view.reached_server_head(), "{what}: {:?}", view.health());
}

/// Sends `stored` as the one entry of a request of its author.
async fn send(pool: &PgPool, stored: &Stored) {
    let entry = stored.entry();
    let (batch, uploaded) = request_of(&[stored]);
    let author = entry.chain.device_id;
    let answers = append::append(pool, entry.space_id, author, batch, uploaded).await;
    let answers = answers.unwrap().expect("the space");
    assert!(
        matches!(answers[..], [Answer::Accepted { .. }]),
        "{answers:?}"
    );
}

#[tokio::test]
async fn a_view_takes_every_page_of_a_random_log() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let mut done: BTreeMap<&str, usize> = BTreeMap::new();
    for seed in 1..=4_u64 {
        let mut choices = Choices(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut random = Random::begin(pool, Uuid::from_u128(seed.into())).await;
        for _ in 0..25 {
            if let Some(what) = random.step(pool, &mut choices).await {
                *done.entry(what).or_default() += 1;
            }
        }
        let entries = &random.log.entries;
        for (stored, sent) in entries.iter().zip(1..) {
            send(pool, stored).await;
            // On the way one device reads, at the end all of them.
            let reading = if sent == entries.len() {
                &random.devices[..]
            } else if choices.below(3) == 0 {
                std::slice::from_ref(&random.devices[choices.below(random.devices.len())])
            } else {
                &[]
            };
            for device in reading {
                let what = format!("log {seed}, {sent} entries, device {}", device.id);
                let Some(seen) = random.seen_by(device.id, sent) else {
                    let answer =
                        read::page(pool, random.log.space_id, device.id, 0, START.1, 500).await;
                    assert_eq!(answer.unwrap(), Err(ReadRefusal::NotFound), "{what}");
                    continue;
                };
                let whole = seen == sent;
                *done
                    .entry(["read by one taken out", "read"][usize::from(whole)])
                    .or_default() += 1;
                read_whole(pool, &random.log, device, seen, &mut choices, &what).await;
            }
        }
    }
    // Each kind of entry is there, or the test shows nothing of it.
    let kinds = [
        "a checkpoint and no closures",
        "a device",
        "a fork",
        "a member without devices",
        "a new chain",
        "a removal",
        "a renewed certificate",
        "an operation",
        "read",
        "read by one taken out",
    ];
    assert!(done.keys().eq(&kinds), "{done:?}");
    database.close().await;
}
