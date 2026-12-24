//! The change of a losing manifest applied again on top of the main branch
//! (2b «Перенос изменения проигравшего состава (F6)»), without an epoch
//! change: that part is document 2b's plan B.

use super::manifest::{Closed, DeviceSlot, ManifestSection};
use super::transition::{self, CertificateLookup};

/// Takes out of the losing manifest `lost` the devices it opened in a new
/// segment under a certificate older than the last one the main branch
/// `main` (oldest first) listed them with: carried, they would roll it back
/// (2b «Откат сертификата запрещён»). The tip alone does not tell: the
/// branch may have removed the device and dropped its closure since.
pub(crate) fn drop_rollbacks(
    lost: &mut ManifestSection,
    main: &[&ManifestSection],
    certificates: &dyn CertificateLookup,
) {
    let listed = transition::devices_of_line(main, lost).certificates;
    for member in &mut lost.members {
        let account = member.account_identity_hash;
        member.devices.retain(|slot| {
            !listed.iter().any(|(device, of, last)| {
                (*device, *of) == (slot.device_id, account)
                    && transition::check_follows(last, &slot.device_certificate_hash, certificates)
                        .is_err()
            })
        });
    }
}

/// The section of a manifest on top of the main branch's tip `tip` (hash
/// `tip_hash`) that carries the change of the losing manifest `lost` against
/// the manifest before it, `lost_prev`, and writes every accumulated closure
/// `tip` lacks. `None` when there is nothing to carry.
///
/// The epoch, its key commitment and the module are `tip`'s: an epoch change
/// of `lost` is not carried. A device `lost` added, or opened in a new
/// segment, gets the segment `tip.manifest_seq + 1` unless it is open there
/// already, `tip` closes any segment of the device (the tip revoked it:
/// `lost`'s own reopening is not carried, even with the same closure), or a
/// closure of `accumulated` closes its segment or closes the device by a
/// change `lost` did not know (a closure `lost` itself lacks). A closure that
/// a later manifest of the main branch dropped after a covering checkpoint is
/// no longer in `tip` and blocks nothing.
/// Each closure of `lost` and of `accumulated` of a segment `tip` holds open
/// is written as it is (position, hash, kind, proof), the lower of two of
/// one segment, and the segment leaves the devices. What does not apply to
/// `tip` is dropped; the members and their roles stay `tip`'s.
/// The caller takes the certificate rollbacks out of `lost` first
/// (`drop_rollbacks`).
pub fn rebase_manifest(
    lost_prev: &ManifestSection,
    lost: &ManifestSection,
    tip_hash: &[u8; 32],
    tip: &ManifestSection,
    accumulated: &[Closed],
) -> Option<ManifestSection> {
    let mut next = tip.clone();
    next.manifest_seq = tip.manifest_seq.checked_add(1)?;
    next.prev_manifest_hash = *tip_hash;
    let mut changed = false;
    let mut closures: Vec<Closed> = Vec::new();
    for c in lost.closed_chains.iter().chain(accumulated) {
        note_lower(&mut closures, c);
    }
    for c in closures {
        let open = tip
            .device(&c.chain.device_id)
            .is_some_and(|(_, slot)| slot.chain() == c.chain);
        if !open || tip.closure(&c.chain).is_some() {
            continue;
        }
        for member in &mut next.members {
            member.devices.retain(|slot| slot.chain() != c.chain);
        }
        let at = next.closed_chains.partition_point(|k| k.chain < c.chain);
        next.closed_chains.insert(at, c);
        changed = true;
    }
    // The devices `lost` added or opened anew.
    for member in &lost.members {
        for slot in &member.devices {
            let added = lost_prev
                .device(&slot.device_id)
                .is_none_or(|(_, before)| before.chain_segment != slot.chain_segment);
            // Any closure of the device in `tip`: the tip revoked it, and
            // `lost` reopening it concurrently does not admit it again.
            let revoked = tip
                .closed_chains
                .iter()
                .any(|c| c.chain.device_id == slot.device_id);
            let closed = revoked
                || accumulated.iter().any(|c| {
                    c.chain == slot.chain()
                        || (c.chain.device_id == slot.device_id && !lost.closed_chains.contains(c))
                });
            if !added || closed || next.device(&slot.device_id).is_some() {
                continue;
            }
            let Some(target) = next
                .members
                .iter_mut()
                .find(|m| m.account_identity_hash == member.account_identity_hash)
            else {
                continue;
            };
            let at = target
                .devices
                .partition_point(|d| d.device_id < slot.device_id);
            let segment = next.manifest_seq;
            target.devices.insert(
                at,
                DeviceSlot {
                    chain_segment: segment,
                    ..*slot
                },
            );
            changed = true;
        }
    }
    changed.then_some(next)
}

/// Notes the closure `c` in `list`, kept in the order of the chains: of two
/// closures of one segment, the lower (by position, then by hash).
pub(crate) fn note_lower(list: &mut Vec<Closed>, c: &Closed) {
    let at = list.partition_point(|k| k.chain < c.chain);
    match list.get_mut(at) {
        Some(k) if k.chain == c.chain => {
            if (c.position, c.entry_hash) < (k.position, k.entry_hash) {
                *k = *c;
            }
        }
        _ => list.insert(at, *c),
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::v2::log::entry::ChainId;
    use crate::v2::log::manifest::{ForkProof, Member, Role, Source, SourceKind};

    const ACCOUNT: [u8; 32] = [0xA1; 32];
    const TIP_HASH: [u8; 32] = [0x7E; 32];

    fn device(n: u128) -> Uuid {
        Uuid::from_u128(0x10 * n)
    }

    fn slot(n: u128, segment: u64) -> DeviceSlot {
        DeviceSlot {
            device_id: device(n),
            chain_segment: segment,
            device_certificate_hash: [n as u8; 32],
        }
    }

    fn chain(n: u128, segment: u64) -> ChainId {
        ChainId {
            device_id: device(n),
            chain_segment: segment,
        }
    }

    fn closed(n: u128, segment: u64, position: u64) -> Closed {
        Closed {
            chain: chain(n, segment),
            position,
            entry_hash: [position as u8; 32],
            fork: None,
        }
    }

    /// The manifest of `seq` with the devices `devices` and the closures
    /// `closures`, of the one owner account.
    fn manifest(seq: u64, devices: Vec<DeviceSlot>, closures: Vec<Closed>) -> ManifestSection {
        let mut devices = devices;
        devices.sort_by_key(|d| d.device_id);
        let mut closures = closures;
        closures.sort_by_key(|c| c.chain);
        ManifestSection {
            manifest_seq: seq,
            prev_manifest_hash: [seq as u8; 32],
            key_epoch: 1,
            epoch_key_commitment: [0xEC; 32],
            module_id: "pim".into(),
            members: vec![Member {
                account_identity_hash: ACCOUNT,
                identity_generation: 1,
                sources: vec![Source {
                    kind: SourceKind::Direct,
                    role: Role::Owner,
                    category_space_id: None,
                }],
                devices,
            }],
            closed_chains: closures,
        }
    }

    /// Devices 1, 2 and 3 in their first segments.
    fn three() -> Vec<DeviceSlot> {
        vec![slot(1, 1), slot(2, 1), slot(3, 1)]
    }

    #[test]
    fn a_device_addition_moves_to_the_tips_next_segment() {
        let lost_prev = manifest(2, three(), vec![]);
        let mut with_d = three();
        with_d.push(slot(4, 3));
        let lost = manifest(3, with_d, vec![]);
        let tip = manifest(4, three(), vec![]);
        let got = rebase_manifest(&lost_prev, &lost, &TIP_HASH, &tip, &[]).expect("a change");
        assert_eq!(got.manifest_seq, 5);
        assert_eq!(got.prev_manifest_hash, TIP_HASH);
        assert_eq!(got.key_epoch, tip.key_epoch);
        assert_eq!(got.module_id, tip.module_id);
        let mut want = three();
        want.push(slot(4, 5));
        assert_eq!(got.members[0].devices, want);
        assert_eq!(got.closed_chains, Vec::new());
        assert_eq!(got.check(), Ok(()));
    }

    #[test]
    fn an_empty_difference_gives_nothing() {
        let lost_prev = manifest(2, three(), vec![]);
        let lost = manifest(3, three(), vec![]);
        let tip = manifest(4, three(), vec![]);
        assert_eq!(
            rebase_manifest(&lost_prev, &lost, &TIP_HASH, &tip, &[]),
            None
        );
        // Once the result is the tip, a second call carries nothing.
        let mut with_d = three();
        with_d.push(slot(4, 3));
        let lost = manifest(3, with_d, vec![closed(3, 1, 4)]);
        let mut tip = manifest(4, three(), vec![]);
        tip.members[0].devices.retain(|d| d.device_id != device(2));
        tip.closed_chains = vec![closed(2, 1, 6)];
        let accumulated = [closed(2, 1, 6), closed(3, 1, 4)];
        let applied =
            rebase_manifest(&lost_prev, &lost, &TIP_HASH, &tip, &accumulated).expect("a change");
        assert_eq!(
            rebase_manifest(&lost_prev, &lost, &[0x7F; 32], &applied, &accumulated),
            None
        );
    }

    #[test]
    fn closures_are_never_lost() {
        let lost_prev = manifest(2, three(), vec![]);
        let mut kept = three();
        kept.retain(|d| d.device_id != device(2));
        let lost = manifest(3, kept, vec![closed(2, 1, 5)]);
        let mut tip_devices = three();
        tip_devices.push(slot(5, 3));
        let tip = manifest(4, tip_devices, vec![]);
        // Device 3 closed by another candidate; device 2 closed lower there.
        let accumulated = [closed(2, 1, 3), closed(3, 1, 4)];
        let got =
            rebase_manifest(&lost_prev, &lost, &TIP_HASH, &tip, &accumulated).expect("a change");
        assert_eq!(got.closed_chains, vec![closed(2, 1, 3), closed(3, 1, 4)]);
        let open: Vec<Uuid> = got.members[0].devices.iter().map(|d| d.device_id).collect();
        assert_eq!(open, vec![device(1), device(5)]);
        // A fork closure goes as it is, with its proof.
        let fork = Closed {
            fork: Some(ForkProof {
                fork_position: 4,
                hash_a: [1; 32],
                hash_b: [2; 32],
            }),
            ..closed(5, 3, 3)
        };
        let got =
            rebase_manifest(&lost_prev, &lost_prev, &TIP_HASH, &tip, &[fork]).expect("a closure");
        assert_eq!(got.closed_chains, vec![fork]);
        assert_eq!(got.check(), Ok(()));
    }

    #[test]
    fn an_inapplicable_part_is_dropped() {
        let lost_prev = manifest(2, three(), vec![]);
        let mut changed = three();
        changed.retain(|d| d.device_id != device(3));
        changed.push(slot(4, 3));
        let lost = manifest(3, changed, vec![closed(3, 1, 2)]);
        // The tip's branch added device 4 too, and closed it.
        let tip = manifest(4, three(), vec![closed(4, 3, 0)]);
        let got = rebase_manifest(&lost_prev, &lost, &TIP_HASH, &tip, &[]).expect("a change");
        assert_eq!(got.members[0].devices, vec![slot(1, 1), slot(2, 1)]);
        assert_eq!(got.closed_chains, vec![closed(3, 1, 2), closed(4, 3, 0)]);
        // A closure of a segment the tip does not hold open cannot be written.
        let lost = manifest(3, three(), vec![closed(6, 2, 1)]);
        assert_eq!(
            rebase_manifest(&lost_prev, &lost, &TIP_HASH, &tip, &[]),
            None
        );
        // A device the tip already holds open stays as it is there.
        let mut tip_with_d = three();
        tip_with_d.push(slot(4, 4));
        let tip = manifest(4, tip_with_d, vec![]);
        let mut with_d = three();
        with_d.push(slot(4, 3));
        let lost = manifest(3, with_d, vec![]);
        assert_eq!(
            rebase_manifest(&lost_prev, &lost, &TIP_HASH, &tip, &[]),
            None
        );
    }

    #[test]
    fn an_epoch_change_is_not_carried() {
        let lost_prev = manifest(2, three(), vec![]);
        let mut with_d = three();
        with_d.push(slot(4, 3));
        let mut lost = manifest(3, with_d, vec![]);
        (lost.key_epoch, lost.epoch_key_commitment) = (2, [0xE2; 32]);
        let mut tip = manifest(4, three(), vec![]);
        let got = rebase_manifest(&lost_prev, &lost, &TIP_HASH, &tip, &[]).expect("a change");
        assert_eq!((got.key_epoch, got.epoch_key_commitment), (1, [0xEC; 32]));
        // The epoch and the commitment are the tip's, not those before it.
        (tip.key_epoch, tip.epoch_key_commitment) = (2, [0xE7; 32]);
        let got = rebase_manifest(&lost_prev, &lost, &TIP_HASH, &tip, &[]).expect("a change");
        assert_eq!((got.key_epoch, got.epoch_key_commitment), (2, [0xE7; 32]));
        // An epoch change alone carries nothing.
        let mut lost = manifest(3, three(), vec![]);
        (lost.key_epoch, lost.epoch_key_commitment) = (2, [0xE2; 32]);
        assert_eq!(
            rebase_manifest(&lost_prev, &lost, &TIP_HASH, &tip, &[]),
            None
        );
    }

    #[test]
    fn a_device_the_tip_revoked_is_not_admitted_again() {
        let lost_prev = manifest(2, three(), vec![]);
        // `lost` closes the first segment of device 3 and opens it anew.
        let lost = manifest(
            3,
            vec![slot(1, 1), slot(2, 1), slot(3, 3)],
            vec![closed(3, 1, 4)],
        );
        assert_eq!(lost.check(), Ok(()));
        // The tip revoked device 3 at the same head.
        let tip = manifest(4, vec![slot(1, 1), slot(2, 1)], vec![closed(3, 1, 4)]);
        assert_eq!(
            rebase_manifest(&lost_prev, &lost, &TIP_HASH, &tip, &[closed(3, 1, 4)]),
            None
        );
    }
}
