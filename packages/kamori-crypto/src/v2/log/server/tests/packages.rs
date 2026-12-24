//! The key packages of an epoch (2b «Ключ эпохи: отпечаток в составе», «Что
//! проверяет сервер» 2 and 5): one for each recipient, in the request of the
//! manifest that opens the epoch, and nothing kept of a refused request.

use super::*;
use crate::rotation_bounds::{ROTATION_PACKAGE_MAX_COUNT, ROTATION_REQUEST_MAX_BYTES};
use crate::v2::log::bounds::{FORK_PROOF_MAX_ENTRIES, LOG_BATCH_MAX_BYTES, LOG_BATCH_MAX_ENTRIES};

type Packages = Vec<(PackageFor, Vec<u8>)>;
/// A change of a set, given a recipient that is not in it.
type Edit = fn(&mut Packages, PackageFor);

fn refused(code: ErrorCode) -> Appended {
    Appended {
        answers: vec![Err(code)],
        packages: None,
    }
}

/// Sets that are not one package for each recipient of `s`, each with its code.
fn bad_sets(s: &Signed) -> Vec<(&'static str, Packages, ErrorCode)> {
    let stranger = PackageFor::Device([0x77; 32]);
    let edits: [(_, Edit, _); 13] = [
        ("none", |p, _| p.clear(), KeyPackageRecipientMismatch),
        (
            "a device missing",
            |p, _| p.truncate(p.len() - 1),
            KeyPackageRecipientMismatch,
        ),
        (
            "a recovery key missing",
            |p, _| drop(p.remove(0)),
            KeyPackageRecipientMismatch,
        ),
        (
            "a stranger too",
            |p, to| p.push((to, package(1))),
            KeyPackageRecipientMismatch,
        ),
        (
            "a stranger instead",
            |p, to| p[1].0 = to,
            KeyPackageRecipientMismatch,
        ),
        (
            "an account as a device",
            |p, _| {
                let PackageFor::Recovery(hash) = p[0].0 else {
                    unreachable!("an account comes first")
                };
                p[0].0 = PackageFor::Device(hash);
            },
            KeyPackageRecipientMismatch,
        ),
        (
            "one twice",
            |p, _| p.push(p[1].clone()),
            KeyPackageRecipientMismatch,
        ),
        (
            "one twice, another missing",
            |p, _| p[2] = p[1].clone(),
            KeyPackageRecipientMismatch,
        ),
        (
            "a byte less",
            |p, _| p[1].1.truncate(KEY_PACKAGE_BYTES - 1),
            KeyPackageMalformed,
        ),
        ("a byte more", |p, _| p[1].1.push(0), KeyPackageMalformed),
        ("no bytes", |p, _| p[1].1.clear(), KeyPackageMalformed),
        ("another version", |p, _| p[1].1[0] = 1, KeyPackageMalformed),
        ("another suite", |p, _| p[1].1[2] = 2, UnsupportedSuite),
    ];
    let set = |edit: Edit| {
        let mut set = packages_of(s, 1);
        edit(&mut set, stranger);
        set
    };
    edits
        .map(|(what, edit, code)| (what, set(edit), code))
        .into()
}

impl World {
    /// The answer to one request, which does not move the builder.
    fn request(&mut self, batch: &[&Signed], packages: &Packages) -> Appended {
        self.request_with(batch, &[], packages)
    }

    fn request_with(
        &mut self,
        batch: &[&Signed],
        evidence: &[&Signed],
        packages: &Packages,
    ) -> Appended {
        let batch: Vec<_> = batch.iter().map(|s| pair_of(s)).collect();
        let proofs: Vec<_> = evidence.iter().map(|s| pair_of(s)).collect();
        let sent = carried(packages);
        self.space
            .append(&batch, &proofs, &sent, &self.certs, &|_| Some(64))
    }
}

#[test]
fn an_accepted_rotation_gives_its_packages_to_the_caller() {
    let mut w = world();
    let rotation = w.rotation(Who::O, |_| {});
    let packages = packages_of(&rotation, 1);
    assert_eq!(packages.len(), 7);
    let got = w.request(&[&rotation], &packages);
    assert_eq!(got.answers, [Ok(rotation.entry_ref)]);
    let epoch = rotation.entry_ref.entry_hash;
    let taken = AcceptedPackages {
        epoch_manifest: epoch,
        issuer: w.o.device_id(),
        packages: packages.clone(),
    };
    assert_eq!(got.packages, Some(taken));
    // The core keeps who has one, for each epoch apart.
    for (to, _) in &packages {
        assert!(w.space.holds(&epoch, to) && w.space.holds(&w.mh, to));
    }
    let stranger = PackageFor::Device([0x77; 32]);
    assert!(!w.space.holds(&epoch, &stranger));
    assert!(!w.space.holds(&[0x55; 32], &packages[0].0));
}

#[test]
fn a_refused_rotation_changes_nothing() {
    let mut w = world();
    w.write(Who::M);
    let rotation = w.rotation(Who::O, |_| {});
    let before = whole(&w.space);
    for (what, set, code) in bad_sets(&rotation) {
        assert_eq!(w.request(&[&rotation], &set), refused(code), "{what}");
        assert!(whole(&w.space) == before, "{what} left something");
    }
    // The manifest is refused, whatever the packages.
    let kept = w.genesis.epoch_key_commitment;
    let same = w.rotation(Who::O, |m| m.epoch_key_commitment = kept);
    let far = w.rotation(Who::O, |m| set_epoch(&SPACE, m, 3));
    let by_editor = w.rotation(Who::M, |_| {});
    let early = {
        let Section::Manifest(section) = rotation.entry.section.clone() else {
            unreachable!()
        };
        let draft = Draft::control(entry::KIND_MANIFEST, [0x11; 32], Section::Manifest(section));
        w.sign(Who::O, draft)
    };
    for (s, code) in [
        (&same, ManifestChangeNotPermitted),
        (&far, ManifestChangeNotPermitted),
        (&by_editor, ManifestChangeNotPermitted),
        (&early, LogReferenceUnknown),
    ] {
        for packages in [packages_of(s, 1), vec![]] {
            assert_eq!(w.request(&[s], &packages), refused(code));
            assert!(whole(&w.space) == before, "{code} left something");
        }
    }
    // The same bytes with every package are taken after all that.
    let got = w.request(&[&rotation], &packages_of(&rotation, 2));
    assert_eq!(got.answers, [Ok(rotation.entry_ref)]);
    let taken = got.packages.expect("packages").packages;
    assert_eq!(taken, packages_of(&rotation, 2));
}

/// The author of a stale rotation signs another in its place, over the new
/// manifest and with another key: the refused one left nothing in the way.
#[test]
fn a_stale_rotation_is_signed_again_with_another_key() {
    let mut w = world();
    let stale = w.rotation(Who::O, |_| {});
    let first = w.manifest(Who::O2, |_| {});
    assert_eq!(w.send(&first), Ok(first.entry_ref));
    w.mh = first.entry_ref.entry_hash;
    let before = whole(&w.space);
    let got = w.request(&[&stale], &packages_of(&stale, 1));
    assert_eq!(got, refused(ManifestStale));
    assert!(whole(&w.space) == before);
    let again = w.rotation(Who::O, |m| m.epoch_key_commitment = [0x99; 32]);
    assert_eq!(again.entry_ref.position, stale.entry_ref.position);
    let packages = packages_of(&again, 2);
    let got = w.request(&[&again], &packages);
    assert_eq!(got.answers, [Ok(again.entry_ref)]);
    assert_eq!(got.packages.expect("packages").packages, packages);
    // The refused one is stale for good.
    let got = w.request(&[&stale], &packages_of(&stale, 1));
    assert_eq!(got, refused(ManifestStale));
    let to = &packages[0].0;
    assert!(w.space.holds(&again.entry_ref.entry_hash, to));
    assert!(!w.space.holds(&stale.entry_ref.entry_hash, to));
}

#[test]
fn a_first_manifest_without_every_package_opens_nothing() {
    let genesis = {
        let w = world();
        let (_, entry) = &w.space.entries[0];
        resign(&w.o, entry)
    };
    let mut w = world();
    w.space = ServerSpace::genesis(SPACE, 1, [0; 32], None, CHECKPOINT_STATE_MAX_BYTES).unwrap();
    let before = whole(&w.space);
    for (what, set, code) in bad_sets(&genesis) {
        assert_eq!(w.request(&[&genesis], &set), refused(code), "{what}");
        assert!(whole(&w.space) == before, "{what} left something");
    }
    let got = w.request(&[&genesis], &packages_of(&genesis, 1));
    assert_eq!(got.answers, [Ok(genesis.entry_ref)]);
    assert!(got.packages.is_some());
}

/// The packages of the next genesis come after every check of the three
/// entries, and a refusal takes back all of them.
#[test]
fn a_refused_close_changes_nothing() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    let before = whole(&w.space);
    for (what, set, code) in bad_sets(&genesis) {
        let got = w.close_with([&point, &close, &genesis], &set);
        assert_eq!(got.err(), Some(code), "{what}");
        assert!(whole(&w.space) == before, "{what} left something");
    }
    let kept = w.genesis.epoch_key_commitment;
    let edits: [fn(&mut ManifestSection, [u8; 32]); 3] = [
        |s, kept| (s.key_epoch, s.epoch_key_commitment) = (1, kept),
        |s, kept| s.epoch_key_commitment = kept,
        |s, _| set_epoch(&SPACE, s, 1),
    ];
    for edit in edits {
        let genesis = w.next_genesis_with(&close, Who::O, |s| edit(s, kept));
        for packages in [packages_of(&genesis, 1), vec![]] {
            let got = w.close_with([&point, &close, &genesis], &packages);
            assert_eq!(got.err(), Some(ManifestChangeNotPermitted));
            assert!(whole(&w.space) == before, "a genesis left something");
        }
    }
    let packages = packages_of(&genesis, 2);
    let got = w.close_with([&point, &close, &genesis], &packages);
    let Ok(Closing::Opened(next, taken)) = got else {
        panic!("generation 2 is opened");
    };
    let epoch = genesis.entry_ref.entry_hash;
    assert_eq!(taken.epoch_manifest, epoch);
    assert_eq!(taken.issuer, w.o.device_id());
    assert_eq!(taken.packages, packages);
    assert!(next.holds(&epoch, &packages[0].0) && !w.space.holds(&epoch, &packages[0].0));
}

/// A last checkpoint under an earlier manifest is stale before anyone looks at
/// the packages.
#[test]
fn a_stale_close_is_stale_whatever_its_packages() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    w.rotate(Who::O2, |_| {});
    let before = whole(&w.space);
    for packages in [packages_of(&genesis, 1), vec![]] {
        let got = w.close_with([&point, &close, &genesis], &packages);
        assert_eq!(got.err(), Some(ManifestStale));
        assert!(whole(&w.space) == before);
    }
}

#[test]
fn a_replay_keeps_the_first_packages() {
    let mut w = world();
    let rotation = w.rotate(Who::O, |_| {});
    let accepted = Appended {
        answers: vec![Ok(rotation.entry_ref)],
        packages: None,
    };
    let before = whole(&w.space);
    let others = bad_sets(&rotation).into_iter().map(|(_, set, _)| set);
    for packages in others.chain([packages_of(&rotation, 0), packages_of(&rotation, 2)]) {
        assert_eq!(w.request(&[&rotation], &packages), accepted);
        assert!(whole(&w.space) == before);
    }
    // The request that closed the generation, too.
    let mut w = world();
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    assert!(w.close_generation(&point, &close, &genesis).is_ok());
    let before = whole(&w.space);
    for packages in [packages_of(&genesis, 0), packages_of(&genesis, 2), vec![]] {
        let got = w.close_with([&point, &close, &genesis], &packages);
        assert!(matches!(got, Ok(Closing::Replayed)));
        assert!(whole(&w.space) == before);
    }
}

/// Packages come with the one manifest that opens their epoch: beside any
/// other entry the whole request is refused with one answer.
#[test]
fn packages_beside_other_entries_refuse_the_whole_request() {
    let mut w = world();
    let op = w.op(Who::M);
    let point = w.point(1, None);
    let rotation = w.rotation(Who::O, |_| {});
    let plain = w.manifest(Who::O, |_| {});
    let packages = packages_of(&rotation, 1);
    let before = whole(&w.space);
    let requests: [&[&Signed]; 7] = [
        &[],
        &[&op],
        &[&point],
        &[&plain],
        &[&op, &rotation],
        &[&rotation, &op],
        &[&rotation, &rotation],
    ];
    for (n, request) in requests.into_iter().enumerate() {
        let got = w.request(request, &packages);
        assert_eq!(got, refused(KeyPackageRecipientMismatch), "request {n}");
        assert!(whole(&w.space) == before, "request {n} left something");
    }
    // Sent before and accepted, too: the packages are no part of it.
    assert_eq!(w.send(&plain), Ok(plain.entry_ref));
    let got = w.request(&[&plain], &packages);
    assert_eq!(got, refused(KeyPackageRecipientMismatch));
    // Bytes that are no entry have a code of their own.
    let cut = Signed {
        body: rotation.body[..40].to_vec(),
        ..rotation
    };
    let got = w.request(&[&cut], &packages);
    assert_eq!(got, refused(EncodingTruncated));
}

/// Without packages a request is a batch as any other: what stands before the
/// rotation is taken.
#[test]
fn a_rotation_without_packages_after_an_entry_leaves_the_entry() {
    let mut w = world();
    let op = w.op(Who::M);
    let rotation = w.rotation(Who::O, |_| {});
    let got = w.request(&[&op, &rotation], &vec![]);
    let answers = [Ok(op.entry_ref), Err(KeyPackageRecipientMismatch)];
    assert_eq!(got.answers, answers);
    assert_eq!(got.packages, None);
    assert_eq!(w.space.head(&chain(&w.m)), Some(op.entry_ref));
    assert_eq!(w.space.current().map(|(hash, _)| *hash), Some(w.mh));
}

/// The device a rotation takes out gets no package of the new epoch.
#[test]
fn a_removed_device_gets_no_package() {
    let mut w = world();
    let read = w.space.current().unwrap().1.clone();
    let heads = w.frontier();
    let rotation = w.rotation(Who::O, |m| takes_out(m, 2, &heads));
    let mut packages = packages_of(&rotation, 1);
    assert_eq!(packages.len(), 5);
    for to in read
        .recipients()
        .filter(|to| !packages.iter().any(|(p, _)| p == to))
    {
        let mut set = packages.clone();
        set.push((to, package(1)));
        let got = w.request(&[&rotation], &set);
        assert_eq!(got, refused(KeyPackageRecipientMismatch));
    }
    // Any order of the recipients will do.
    packages.reverse();
    let got = w.request(&[&rotation], &packages);
    assert_eq!(got.answers, [Ok(rotation.entry_ref)]);
}

/// A rotation that closes a fork carries the proof beside its packages, as any
/// other manifest does.
#[test]
fn a_rotation_that_closes_a_fork_brings_its_proof() {
    let mut w = world();
    let first = w.write(Who::M);
    let second = w.write(Who::M);
    let rival = unseen(&w, Some(&first.entry_ref), 0x740, OTHER);
    let anchor = first.entry_ref.entry_hash;
    let closing = fork_closing(&mut w, 1, anchor, [&second, &rival]);
    let Section::Manifest(closed) = closing.entry.section else {
        unreachable!()
    };
    let rotation = w.rotation(Who::O, |m| {
        m.members = closed.members;
        m.closed_chains = closed.closed_chains;
    });
    let packages = packages_of(&rotation, 1);
    let before = whole(&w.space);
    let got = w.request(&[&rotation], &packages);
    assert_eq!(got, refused(ForkProofInvalid));
    assert!(whole(&w.space) == before);
    let got = w.request_with(&[&rotation], &[&rival], &packages);
    assert_eq!(got.answers, [Ok(rotation.entry_ref)]);
    assert_eq!(got.packages.expect("packages").packages, packages);
}

#[test]
fn a_rotation_of_the_most_recipients_is_taken() {
    let mut w = world();
    let rotation = w.rotation(Who::O, |m| admit(m, ROTATION_PACKAGE_MAX_COUNT - 7));
    let packages = packages_of(&rotation, 1);
    assert_eq!(packages.len(), ROTATION_PACKAGE_MAX_COUNT);
    let got = w.request(&[&rotation], &packages);
    assert_eq!(got.answers, [Ok(rotation.entry_ref)]);
}

/// The bytes of a request: its entries with their signatures, and its packages
/// with 32 bytes for each recipient.
fn bytes_of(entries: &[&Signed], packages: &Packages) -> usize {
    let entries = entries.iter().map(|s| s.body.len() + s.signature.len());
    let packages = packages.iter().map(|(_, p)| 32 + p.len());
    entries.sum::<usize>() + packages.sum::<usize>()
}

/// `packages` with the first one so long that a request with `entries` has
/// `bytes`.
fn grown(entries: &[&Signed], mut packages: Packages, bytes: usize) -> Packages {
    let more = bytes - bytes_of(entries, &packages);
    packages[0].1.extend(vec![0; more]);
    packages
}

#[test]
fn a_rotation_request_over_the_bound_is_refused() {
    let mut w = world();
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    let rotation = w.rotation(Who::O, |_| {});
    let before = whole(&w.space);
    let bound = ROTATION_REQUEST_MAX_BYTES;
    // At the bound the packages are looked at, past it nothing is.
    for (bytes, code) in [
        (bound, KeyPackageMalformed),
        (bound + 1, EncodingLengthExceeded),
    ] {
        let entries = [&rotation];
        let packages = grown(&entries, packages_of(&rotation, 1), bytes);
        assert_eq!(w.request(&entries, &packages), refused(code), "{bytes}");
        let entries = [&point, &close, &genesis];
        let packages = grown(&entries, packages_of(&genesis, 1), bytes);
        let got = w.close_with(entries, &packages);
        assert_eq!(got.err(), Some(code), "{bytes}");
    }
    let to = PackageFor::Recovery([0xA1; 32]);
    for (count, code) in [
        (ROTATION_PACKAGE_MAX_COUNT, KeyPackageRecipientMismatch),
        (ROTATION_PACKAGE_MAX_COUNT + 1, EncodingLengthExceeded),
    ] {
        let packages = vec![(to, package(1)); count];
        assert_eq!(w.request(&[&rotation], &packages), refused(code), "{count}");
        let got = w.close_with([&point, &close, &genesis], &packages);
        assert_eq!(got.err(), Some(code), "{count}");
    }
    // Evidence is a part of the request.
    let junk = vec![0; bound];
    let packages = packages_of(&rotation, 1);
    let got = w.space.append(
        &[pair_of(&rotation)],
        &[(&junk, &[])],
        &carried(&packages),
        &w.certs,
        &|_| Some(64),
    );
    assert_eq!(got, refused(EncodingLengthExceeded));
    assert!(whole(&w.space) == before);
}

/// A batch over its bounds gets one answer, and nothing of it is read.
#[test]
fn a_batch_over_its_bounds_is_refused_whole() {
    let mut w = world();
    let op = w.op(Who::M);
    let before = whole(&w.space);
    let one = pair_of(&op);
    let rest = LOG_BATCH_MAX_BYTES - op.body.len() - op.signature.len();
    let (at, past) = (vec![0; rest], vec![0; rest + 1]);
    let empty: &[u8] = &[];
    let mut batch = vec![one];
    batch.resize(LOG_BATCH_MAX_ENTRIES + 1, (empty, empty));
    let mut send = |batch: &[(&[u8], &[u8])], evidence: &[(&[u8], &[u8])]| {
        w.space
            .append(batch, evidence, &[], &w.certs, &|_| Some(64))
            .answers
    };
    let too_long = vec![Err(EncodingLengthExceeded)];
    assert_eq!(send(&batch, &[]), too_long);
    assert_eq!(send(&[one, (&past, empty)], &[]), too_long);
    assert_eq!(send(&[one, (empty, &past)], &[]), too_long);
    assert_eq!(send(&[one], &[(&past, empty)]), too_long);
    assert!(whole(&w.space) == before);
    let mut send = |batch: &[(&[u8], &[u8])]| {
        w.space
            .append(batch, &[], &[], &w.certs, &|_| Some(64))
            .answers
    };
    // At the bounds the first entry is taken, and the next is read.
    batch.pop();
    let answers = [Ok(op.entry_ref), Err(EncodingTruncated)];
    assert_eq!(send(&batch), answers);
    assert_eq!(send(&[one, (&at, empty)])[0], Ok(op.entry_ref));
}

/// The proofs of a request have a number of their own: two for each closure a
/// manifest may hold. Past it nothing is read, with packages or without.
#[test]
fn more_proofs_than_closures_need_are_refused() {
    let mut w = world();
    let op = w.op(Who::M);
    let rotation = w.rotation(Who::O, |_| {});
    let packages = packages_of(&rotation, 1);
    let no_packages = vec![];
    let before = whole(&w.space);
    // Of the wrong bytes: a proof nothing names is never parsed.
    let junk = Signed {
        body: vec![0],
        signature: vec![],
        ..op.clone()
    };
    let mut proofs = vec![&junk; FORK_PROOF_MAX_ENTRIES + 1];
    for (one, packages) in [(&op, &no_packages), (&rotation, &packages)] {
        let got = w.request_with(&[one], &proofs, packages);
        assert_eq!(got, refused(EncodingLengthExceeded));
        assert!(whole(&w.space) == before);
    }
    proofs.pop();
    for (one, packages) in [(&op, &no_packages), (&rotation, &packages)] {
        let got = w.request_with(&[one], &proofs, packages);
        assert_eq!(got.answers, [Ok(one.entry_ref)]);
    }
}
