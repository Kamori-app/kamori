//! The checks of the devices by what changed against those over both whole
//! manifests (`whole`), on random pairs, most of them against the rules.

use super::*;

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

const ACCOUNTS: [[u8; 32]; 4] = [ACCOUNT_A, ACCOUNT_B, ACCOUNT_C, ACCOUNT_D];

/// Six devices, each with the certificates it may be named with: two of its
/// own account in succession, one of another account, one of other modules,
/// one of the next identity generation; the last one of all is unknown.
fn certificates() -> (Vec<Vec<[u8; 32]>>, Certs) {
    let mut certs = BTreeMap::new();
    let mut hashes = Vec::new();
    for d in 0..6usize {
        let id = Uuid::from_u128(0x10 + d as u128);
        let own = Signer::new(d as u8 + 1, ACCOUNTS[d % 4], id, &["pim"]);
        let later = own.reissued(|c| c.cert_generation = 2);
        let foreign = Signer::new(d as u8 + 1, ACCOUNTS[(d + 1) % 4], id, &["pim"]);
        let notes = own.reissued(|c| c.device_modules = vec!["notes".into()]);
        let renewed = own.reissued(|c| c.identity_generation = 2);
        let all = [&own, &own, &later, &foreign, &notes, &renewed];
        for s in all {
            certs.insert(s.certificate_hash, s.certificate.clone());
        }
        let mut of: Vec<[u8; 32]> = all.iter().map(|s| s.certificate_hash).collect();
        of.push([d as u8; 32]);
        hashes.push(of);
    }
    (hashes, Certs(certs))
}

/// A manifest after `before`, with a few things changed.
fn change(r: &mut Random, certs: &[Vec<[u8; 32]>], before: &ManifestSection) -> ManifestSection {
    let mut next = before.clone();
    next.manifest_seq += 1;
    let seq = next.manifest_seq;
    for _ in 0..r.below(4) {
        let d = r.below(6);
        let id = Uuid::from_u128(0x10 + d as u128);
        let held = before.device(&id).map(|(_, s)| *s);
        let account = ACCOUNTS[if r.one_in(5) { r.below(4) } else { d % 4 }];
        let segment = match held {
            Some(s) if !r.one_in(3) => s.chain_segment,
            _ if r.one_in(6) => 1 + r.below(seq as usize) as u64,
            _ => seq,
        };
        for m in &mut next.members {
            m.devices.retain(|s| s.device_id != id);
        }
        if !r.one_in(4) {
            let slot = DeviceSlot {
                device_id: id,
                chain_segment: segment,
                device_certificate_hash: certs[d][if r.one_in(3) { r.below(7) } else { 0 }],
            };
            match next
                .members
                .iter_mut()
                .find(|m| m.account_identity_hash == account)
            {
                Some(m) => m.devices.push(slot),
                None => next.members.push(member(account, Role::Editor, vec![slot])),
            }
        }
        // The segment it leaves is mostly closed, now and then one it keeps.
        if let Some(s) = held
            && r.one_in(8)
                == (next
                    .device(&id)
                    .is_some_and(|(_, n)| n.chain() == s.chain()))
            && next.closure(&s.chain()).is_none()
        {
            next.closed_chains.push(Closed {
                chain: s.chain(),
                position: 1,
                entry_hash: [7; 32],
                fork: None,
            });
            next.closed_chains.sort_by_key(|c| c.chain);
        }
    }
    if !next.members.is_empty() && r.one_in(4) {
        let m = r.below(next.members.len());
        next.members[m].sources = vec![direct([Role::Reader, Role::Owner][r.below(2)])];
    }
    if !next.members.is_empty() && r.one_in(12) {
        next.members.remove(r.below(next.members.len()));
    }
    if !next.members.is_empty() && r.one_in(8) {
        let m = r.below(next.members.len());
        next.members[m].identity_generation = 1 + r.below(2) as u32;
    }
    next.members.sort_by_key(|m| m.account_identity_hash);
    for m in &mut next.members {
        m.devices.sort_by_key(|s| s.device_id);
    }
    next.check().expect("a manifest that reads");
    next
}

fn context<'a>(
    certificates: &'a Certs,
    entries: &'a Entries,
    listed: &'a LineDevices,
    prev_passed: bool,
) -> TransitionContext<'a> {
    TransitionContext {
        profile: Profile::Cloud,
        space_id: SPACE,
        log_generation: 1,
        certificates,
        entries,
        accepted_frontiers: &[],
        history_positions: &[],
        signer_seen: &[],
        server_heads: None,
        inherited: &[],
        device_accounts: &listed.accounts,
        last_certificates: &listed.certificates,
        prev_passed,
    }
}

#[test]
fn what_changed_says_what_the_whole_says() {
    let (hashes, certs) = certificates();
    let entries = Entries::default();
    let first = ManifestSection {
        manifest_seq: 1,
        members: vec![],
        ..prev(&world())
    };

    // Of the pairs: devices refused; certificates refused, unknown, good, and
    // good after a manifest that passed.
    let mut seen = [0usize; 5];
    for seed in 0..4_000u64 {
        let mut r = Random((seed + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut line = vec![first.clone()];
        let mut index = LineIndex::default();
        index.note(None, &line[0]);
        for _ in 0..8 {
            let prev = line.last().unwrap();
            let next = change(&mut r, &hashes, prev);
            let shown: Vec<&ManifestSection> = line.iter().collect();
            let listed = devices_of_line(&shown, &next);
            index.opened_by(&next).same_as(&listed);

            let devices = check_devices(prev, &next);
            assert_eq!(devices, whole::check_devices(prev, &next), "seed {seed}");
            if devices.is_err() {
                seen[0] += 1;
            } else {
                let none = LineDevices::default();
                let passed = whole::check_devices_known(
                    None,
                    prev,
                    &context(&certs, &entries, &none, false),
                );
                for prev_passed in [false, true] {
                    if prev_passed && passed.is_err() {
                        continue;
                    }
                    let ctx = context(&certs, &entries, &listed, prev_passed);
                    let known = check_devices_known(Some(prev), &next, &ctx);
                    let whole = whole::check_devices_known(Some(prev), &next, &ctx);
                    assert_eq!(known, whole, "seed {seed}");
                    match known {
                        Err(ManifestChangeNotPermitted) => seen[1] += 1,
                        Err(_) => seen[2] += 1,
                        Ok(()) if !prev_passed => seen[3] += 1,
                        Ok(()) => seen[4] += 1,
                    }
                }
            }
            index.note(Some(prev), &next);
            line.push(next);
        }
    }
    assert!(seen.iter().all(|n| *n > 1_000), "{seen:?}");
}
