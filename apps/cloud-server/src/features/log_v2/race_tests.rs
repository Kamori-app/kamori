//! Two devices that write at once, and what a long log costs.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use kamori_crypto::v2::{
    error::ErrorCode,
    log::{
        bounds::{CHECKPOINT_STATE_MAX_BYTES, MANIFEST_CLOSED_CHAIN_MAX, SEEN_HEADS_MAX},
        entry::{self, ChainId, EntryRef, OpRef, Section},
        manifest::{MANIFEST_MEMBER_MAX, Role, Source, SourceKind},
        server::ServerSpace,
    },
};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::{
    append::{self, Answer},
    integration_tests::{accepted, assert_seeded_the_same, begun, sent},
    store,
    test_support::{
        Device, Log, Stored, TestDatabase, add, all_wait, request_of, seed, without_devices,
    },
    view_tests::{Choices, read_whole},
};
use crate::platform::test_support::allocation::peak_of;

/// Which of the two of a race goes first.
#[derive(Clone, Copy, PartialEq)]
enum Order {
    /// Whoever comes first.
    Free,
    /// The lock gives the space in the order of waiting for it.
    Queued { second_first: bool },
}

/// Sends the two entries at once, each as a request of its author, and gives
/// their answers.
async fn race(pool: &PgPool, log: &Log, two: [&Stored; 2], order: Order) -> [Answer; 2] {
    let send = |stored: &Stored| {
        let (pool, space_id) = (pool.clone(), log.space_id);
        let author = stored.entry().chain.device_id;
        let (batch, uploaded) = request_of(&[stored]);
        tokio::spawn(async move {
            let answers = append::append(&pool, space_id, author, batch, uploaded).await;
            let answers = answers.expect("the append").expect("the space");
            assert_eq!(answers.len(), 1);
            answers[0]
        })
    };
    let [a, b] = two;
    let (a, b) = match order {
        Order::Free => (send(a), send(b)),
        Order::Queued { second_first } => {
            let mut held = pool.begin().await.unwrap();
            store::lock(&mut held, log.space_id).await.unwrap();
            let (first, second) = if second_first { (b, a) } else { (a, b) };
            let first = send(first);
            all_wait(pool, 1).await;
            let second = send(second);
            all_wait(pool, 2).await;
            held.rollback().await.unwrap();
            if second_first {
                (second, first)
            } else {
                (first, second)
            }
        }
    };
    [a.await.expect("the first"), b.await.expect("the second")]
}

/// The space is one line after each race, whoever was first: no number is
/// missing or taken twice, and each answer is right for the place the entry got.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_hundred_races_leave_one_line() {
    use ErrorCode::{CutStale, ManifestStale};

    let (database, seeding) = (TestDatabase::create().await, TestDatabase::create().await);
    let pool = &database.pool;
    let a = Device::new(1);
    let (b, c) = (a.sibling(2), Device::new(3));
    let mut log = begun(pool, &a, &[&b, &c]).await;
    // How many manifests took C out and brought it back.
    let mut moved_c = [0, 0];
    for number in 0..200 {
        let (pair, round) = (number % 5, number / 5);
        // The free ones show that nothing but the lock parts the two; the queued
        // ones, that both orders come whatever the machine does.
        let order = match round % 4 {
            0 | 1 => Order::Free,
            turn => Order::Queued {
                second_first: turn == 3,
            },
        };
        let edit = |device: &Device| log.operation(device);
        // The two, and what the first and the second of them is answered when the
        // other one stands before it; `None`: it is accepted all the same.
        let (one, two, late) = match pair {
            0 => (edit(&a), edit(&b), [None, None]),
            1 => (edit(&b), log.rotation(&a, &[]), [Some(ManifestStale), None]),
            2 => {
                let closing = log.reopening(&a, &b);
                (edit(&b), closing, [Some(ManifestStale), Some(CutStale)])
            }
            3 => {
                let (taken, other) = (log.operation(&b), log.operation(&b));
                let number = log.entries.len() as u64 + 1;
                assert_eq!(sent(pool, &[&taken]).await, [accepted(&taken, number)]);
                log.take(taken.clone());
                let closing = log.fork_closure(&a, &b, (&taken, &other), true);
                (log.operation(&b), closing, [Some(ManifestStale), None])
            }
            _ => {
                let (_, manifest) = log.space.current_manifest().unwrap();
                let members = if manifest.device(&c.id).is_some() {
                    log.rotation(&a, &[&c])
                } else {
                    log.manifest(&a, |next| add(next, &c, Role::Editor))
                };
                let stale = Some(ManifestStale);
                (members, log.rotation(&b, &[]), [stale, stale])
            }
        };

        let what = format!("race {number}, pair {pair}");
        let two = [&one, &two];
        let answers = race(pool, &log, two, order).await;
        let next = log.entries.len() as u64 + 1;
        // The first of the line is accepted at the next number.
        let first = usize::from(answers[0] != accepted(two[0], next));
        let second = 1 - first;
        assert_eq!(
            answers[first],
            accepted(two[first], next),
            "{what}: {answers:?}"
        );
        let expected = match late[second] {
            Some(code) => Answer::Refused(code),
            None => accepted(two[second], next + 1),
        };
        assert_eq!(answers[second], expected, "{what}");
        if let Order::Queued { second_first } = order {
            assert_eq!(first, usize::from(second_first), "{what}: out of turn");
        }
        if pair == 4 && first == 0 {
            let (_, manifest) = log.space.current_manifest().unwrap();
            moved_c[usize::from(manifest.device(&c.id).is_none())] += 1;
        }

        log.take(two[first].clone());
        if late[second].is_none() {
            log.take(two[second].clone());
        }
        let mut tx = pool.begin().await.unwrap();
        let loaded = store::load(&mut tx, log.space_id).await.expect(&what);
        let loaded = loaded.expect("the space");
        tx.rollback().await.unwrap();
        assert_eq!(loaded.head_seq, log.entries.len() as u64, "{what}");
        assert_eq!(
            loaded.space.current_manifest(),
            log.space.current_manifest(),
            "{what}"
        );
    }
    // Ten of its races are queued with that manifest first.
    assert!(moved_c[0] >= 5 && moved_c[1] >= 5, "{moved_c:?}");

    // What raising the space does not look at: the op ids, the readers, the names.
    assert_seeded_the_same(pool, &seeding.pool, &log).await;
    let mut choices = Choices(0x9E37_79B9_7F4A_7C15);
    for device in [&a, &b] {
        let what = format!("device {}", device.id);
        read_whole(pool, &log, device, log.entries.len(), &mut choices, &what).await;
    }
    database.close().await;
    seeding.close().await;
}

/// The entries of a log before its measures.
const LONG: usize = 10_000;
const SAMPLES: usize = 100;

/// The processor time of this process, on all its threads.
fn processor() -> Duration {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `getrusage` fills the struct it is given and reports errors in
    // its result; a zeroed `rusage` is valid.
    let usage = unsafe {
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()), 0);
        usage.assume_init()
    };
    let time = |t: libc::timeval| {
        Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64)
    };
    time(usage.ru_utime) + time(usage.ru_stime)
}

/// How long the runs of one kind took, by the clock and of the processor.
#[derive(Default)]
struct Times(Vec<Duration>, Vec<Duration>);

impl Times {
    async fn of<T>(&mut self, run: impl Future<Output = T>) -> T {
        let (clock, processor_before) = (Instant::now(), processor());
        let value = run.await;
        self.0.push(clock.elapsed());
        self.1.push(processor() - processor_before);
        value
    }

    fn print(&mut self, what: &str) {
        let count = self.0.len();
        let [clock, processor] = [&mut self.0, &mut self.1].map(|times| {
            times.sort();
            let ms = |at: usize| times[at].as_secs_f64() * 1e3;
            let p95 = ms((count * 95).div_ceil(100) - 1);
            format!("{:.1} / {p95:.1} / {:.1}", ms(count / 2), ms(count - 1))
        });
        println!("{what}, {count} runs: {clock} ms, processor {processor} ms");
    }
}

/// Edits as the devices of a space make them: each names the heads that came
/// since the last entry of its author, and half of them go on in a stream.
struct Edits {
    choices: Choices,
    /// The highest place of each chain that a device has named.
    named: HashMap<(Uuid, ChainId), u64>,
    /// The streams that go on, each with its last operation.
    streams: Vec<(Uuid, Option<OpRef>)>,
}

impl Edits {
    fn new() -> Edits {
        Edits {
            choices: Choices(0x9E37_79B9_7F4A_7C15),
            named: HashMap::new(),
            streams: (0..20).map(|_| (Uuid::new_v4(), None)).collect(),
        }
    }

    fn next(&mut self, log: &Log, author: &Device) -> Stored {
        let (_, manifest) = log.space.current_manifest().unwrap();
        let slots = manifest.members.iter().flat_map(|m| &m.devices);
        let others = slots.filter(|slot| slot.device_id != author.id);
        let mut seen_heads: Vec<EntryRef> = others
            .filter_map(|slot| log.space.head(&slot.chain()))
            .filter(|head| {
                let named = self.named.get(&(author.id, head.chain));
                named.is_none_or(|named| *named < head.position)
            })
            .collect();
        seen_heads.sort();
        seen_heads.truncate(SEEN_HEADS_MAX);
        for head in &seen_heads {
            self.named.insert((author.id, head.chain), head.position);
        }
        let goes_on = self.choices.below(2) == 0;
        let at = self.choices.below(self.streams.len());
        let stream = goes_on.then(|| &mut self.streams[at]);
        log.operation_of(author, vec![5; 1_024], |entry| {
            entry.seen_heads = seen_heads;
            let Section::Ordinary(section) = &mut entry.section else {
                panic!("an operation");
            };
            if let Some((stream_id, last)) = stream {
                section.stream_id = *stream_id;
                section.parents = last.iter().copied().collect();
                *last = Some(OpRef {
                    device_id: author.id,
                    op_id: entry.op_id,
                });
            }
        })
    }

    /// A log of `LONG` entries by three devices, `checkpoints` of them evenly
    /// placed checkpoints.
    fn long_log(&mut self, devices: &[Device; 3], checkpoints: usize) -> Log {
        let mut log = Log::begin(Uuid::new_v4(), &devices[0], &[&devices[1], &devices[2]]);
        let every = LONG.checked_div(checkpoints).unwrap_or(usize::MAX);
        while log.entries.len() < LONG {
            let next = if (log.entries.len() + 1).is_multiple_of(every) {
                log.checkpoint(&devices[0])
            } else {
                let author = &devices[self.choices.below(3)];
                self.next(&log, author)
            };
            log.take(next);
        }
        log
    }
}

fn three_devices() -> [Device; 3] {
    let owner = Device::new(1);
    let second = owner.sibling(2);
    [owner, second, Device::new(3)]
}

/// The rows that `store::load` reads of the log.
type EntryRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>);

/// By the statement of `store::load`.
async fn read_rows(tx: &mut Transaction<'_, Postgres>, space_id: Uuid) -> Vec<EntryRow> {
    sqlx::query_as(
        "SELECT space_seq, log_hash, entry_hash, body FROM log_v2.entries \
         WHERE space_id = $1 ORDER BY space_seq",
    )
    .bind(space_id)
    .fetch_all(&mut **tx)
    .await
    .unwrap()
}

/// What accepting an entry has to do before the core sees it.
#[derive(Default)]
struct Shares {
    rows: Times,
    load: Times,
    certificates: Times,
}

impl Shares {
    async fn measure(&mut self, pool: &PgPool, space_id: Uuid) {
        let mut tx = pool.begin().await.unwrap();
        self.rows.of(read_rows(&mut tx, space_id)).await;
        let loaded = self.load.of(store::load(&mut tx, space_id)).await;
        drop(loaded.unwrap().expect("the space"));
        let certificates = store::certificates(&mut tx, space_id, &[]);
        drop(self.certificates.of(certificates).await.unwrap());
        tx.rollback().await.unwrap();
    }

    fn print(&mut self) {
        self.rows.print("  the rows alone");
        self.load.print("  store::load");
        self.certificates.print("  store::certificates");
    }
}

/// Sends `stored` alone and adds it to the log.
async fn accept(pool: &PgPool, log: &mut Log, stored: Stored, times: &mut Times) {
    let (batch, uploaded) = request_of(&[&stored]);
    let author = stored.entry().chain.device_id;
    let appending = append::append(pool, log.space_id, author, batch, uploaded);
    let answers = times.of(appending).await.expect("the append");
    let number = log.entries.len() as u64 + 1;
    assert_eq!(answers, Some(vec![accepted(&stored, number)]));
    log.take(stored);
}

/// Prints median / p95 / the worst.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement; run with --release --ignored --nocapture"]
async fn accepting_into_a_long_log() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let devices = three_devices();
    for device in &devices {
        device.publish(pool).await;
    }
    for checkpoints in [0, 10] {
        let mut edits = Edits::new();
        let mut log = edits.long_log(&devices, checkpoints);
        seed(pool, log.space_id, &log.entries).await;
        let (mut shares, mut append) = (Shares::default(), Times::default());
        for number in 0..SAMPLES {
            shares.measure(pool, log.space_id).await;
            let edit = edits.next(&log, &devices[number % 3]);
            accept(pool, &mut log, edit, &mut append).await;
        }
        println!("{LONG} entries, {checkpoints} checkpoints");
        shares.print();
        append.print("  append of one edit");
    }
    database.close().await;
}

/// The most devices that a space of whole accounts has: 2 046 packages for each
/// new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement; run with --release --ignored --nocapture"]
async fn accepting_into_a_large_space() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let mut devices = vec![];
    for _ in 0..62 {
        let first = Device::random();
        devices.extend((1..32).map(|_| first.random_sibling()));
        devices.push(first);
    }
    for device in &devices {
        device.publish(pool).await;
    }
    let owner = &devices[0];
    let others: Vec<&Device> = devices[1..].iter().collect();
    let mut log = Log::begin(Uuid::new_v4(), owner, &others);
    let genesis = &log.entries[0];
    assert_eq!(genesis.request().0.packages.len(), 2_046);
    let mut first = Times::default();
    let answers = first.of(sent(pool, &[genesis])).await;
    assert_eq!(answers, [accepted(genesis, 1)]);

    let (mut shares, mut edits, mut rotations) =
        (Shares::default(), Times::default(), Times::default());
    for number in 0..20 {
        shares.measure(pool, log.space_id).await;
        let edit = log.operation(&devices[number * 97]);
        accept(pool, &mut log, edit, &mut edits).await;
    }
    for _ in 0..5 {
        let rotation = log.rotation(owner, &[]);
        accept(pool, &mut log, rotation, &mut rotations).await;
    }
    println!("{} devices of 62 accounts", devices.len());
    shares.print();
    edits.print("  append of one edit");
    first.print("  append of the genesis with its packages");
    rotations.print("  append of a new key with its packages");
    database.close().await;
}

/// All that `store::load` holds, on the one thread that is counted: the load
/// itself raises the space on another.
async fn print_peak(pool: &PgPool, log: &Log, what: &str) {
    seed(pool, log.space_id, &log.entries).await;
    let mut tx = pool.begin().await.unwrap();
    let raising = async {
        let rows = read_rows(&mut tx, log.space_id).await;
        let mut seq_of = HashMap::with_capacity(rows.len());
        let mut bodies = Vec::with_capacity(rows.len());
        for (space_seq, _, _, body) in &rows {
            seq_of.insert(entry::entry_hash(body), *space_seq);
            bodies.push(&body[..]);
        }
        let limit = CHECKPOINT_STATE_MAX_BYTES;
        ServerSpace::restore(log.space_id, 1, store::ZEROS, None, limit, &bodies).expect(what)
    };
    let (space, peak) = peak_of(raising).await;
    assert!(space.current_manifest().is_some());
    let bodies: usize = log.entries.iter().map(|stored| stored.body.len()).sum();
    let mib = |bytes: usize| bytes as f64 / f64::from(1 << 20);
    println!(
        "{what}: a peak of {:.1} MiB for {:.1} MiB of {} bodies",
        mib(peak),
        mib(bodies),
        log.entries.len()
    );
}

#[tokio::test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
async fn the_memory_to_raise_a_space() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let devices = three_devices();
    for checkpoints in [0, 10] {
        let log = Edits::new().long_log(&devices, checkpoints);
        print_peak(pool, &log, &format!("{checkpoints} checkpoints")).await;
    }

    // Manifests as large as they come: all the closures, of devices that never
    // wrote, and as many members as there may be recipients.
    let owner = &devices[0];
    let mut removed: Vec<Device> = vec![];
    while removed.len() < MANIFEST_CLOSED_CHAIN_MAX {
        removed.push(match removed.len() % 32 {
            0 => Device::random(),
            _ => removed[removed.len() - 1].random_sibling(),
        });
    }
    let removed: Vec<&Device> = removed.iter().collect();
    let mut log = Log::begin(Uuid::new_v4(), owner, &removed);
    log.take(log.rotation(owner, &removed));
    let category = Source {
        kind: SourceKind::Category,
        role: Role::Editor,
        category_space_id: Some(Uuid::new_v4()),
    };
    log.take(log.manifest(owner, |next| {
        // The one device is a recipient too.
        for _ in next.members.len()..MANIFEST_MEMBER_MAX - 1 {
            let account = Device::random().account;
            next.members.push(without_devices(account, Role::Editor));
        }
        next.members.sort_by_key(|m| m.account_identity_hash);
        for member in &mut next.members {
            member.sources.push(category);
        }
        log.open_epoch(next);
    }));
    while log.entries.len() < 102 {
        log.take(log.manifest(owner, |_| {}));
    }
    let largest = log.entries.last().unwrap().body.len();
    let what = format!("100 manifests of {largest} bytes");
    print_peak(pool, &log, &what).await;
    database.close().await;
}
