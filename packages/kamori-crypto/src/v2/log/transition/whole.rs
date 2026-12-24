//! The checks of the devices as the documents say them, over every device of
//! both manifests each time: what the checks by what changed must answer.

use super::*;

/// Every device of `section` has a known certificate of its member's account
/// and identity generation (2b «Допуск») that serves the space's module (Э4).
/// A certificate replaced in the same segment since `prev` succeeds the one
/// before (2b «Замена сертификата в составе»), and last, no new segment rolls
/// a certificate back.
pub(super) fn check_devices_known(
    prev: Option<&ManifestSection>,
    section: &ManifestSection,
    ctx: &TransitionContext<'_>,
) -> Result<(), ErrorCode> {
    let before = prev.map(devices_of);
    for member in &section.members {
        for slot in &member.devices {
            let certificate = known(&slot.device_certificate_hash, ctx.certificates)?;
            if certificate.device_id != slot.device_id
                || certificate.account_identity_hash != member.account_identity_hash
                || certificate.identity_generation != member.identity_generation
                || !certificate.device_modules.contains(&section.module_id)
            {
                return Err(ErrorCode::ManifestChangeNotPermitted);
            }
            let replaced = before
                .as_ref()
                .and_then(|(devices, index)| {
                    let i = index.get(&uuid_key(&slot.device_id))?;
                    Some(devices[i].1)
                })
                .filter(|old| old.chain_segment == slot.chain_segment);
            if let Some(old) = replaced {
                check_follows(
                    &old.device_certificate_hash,
                    &slot.device_certificate_hash,
                    ctx.certificates,
                )?;
            }
        }
    }
    check_no_rollback(section, ctx)
}

/// Invariants 4 and 6: a device keeps its segment unless it is closed, a new
/// segment is `seq`, a lower role or a removed device closes the segment. A
/// certificate replaced in the same segment is `check_devices_known`'s to
/// judge: it needs both certificates.
pub(super) fn check_devices(
    prev: &ManifestSection,
    next: &ManifestSection,
) -> Result<(), ErrorCode> {
    let refused = Err(ErrorCode::ManifestChangeNotPermitted);
    let (before, before_index) = devices_of(prev);
    let (after, after_index) = devices_of(next);
    for (member, slot) in &before {
        let closed = next.closure(&slot.chain()).is_some();
        let found = after_index
            .get(&uuid_key(&slot.device_id))
            .map(|i| after[i]);
        match found {
            None if !closed => return refused,
            None => {}
            Some((next_member, _))
                if next_member.account_identity_hash != member.account_identity_hash =>
            {
                return refused;
            }
            Some((next_member, next_slot)) if next_slot.chain_segment == slot.chain_segment => {
                if closed || next_member.role() < member.role() {
                    return refused;
                }
            }
            Some((_, next_slot)) if next_slot.chain_segment != next.manifest_seq || !closed => {
                return refused;
            }
            Some(_) => {}
        }
    }
    for (_, slot) in &after {
        if before_index.get(&uuid_key(&slot.device_id)).is_none()
            && slot.chain_segment != next.manifest_seq
        {
            return refused;
        }
    }
    Ok(())
}

/// The devices of a manifest with their members, and an index by device id:
/// a lookup per device, not a scan, for up to 2 048 devices.
fn devices_of(section: &ManifestSection) -> (Vec<(&Member, &DeviceSlot)>, Keys) {
    let mut devices = Vec::new();
    let mut index = Keys::default();
    for member in &section.members {
        for slot in &member.devices {
            index.insert(uuid_key(&slot.device_id), devices.len());
            devices.push((member, slot));
        }
    }
    (devices, index)
}
