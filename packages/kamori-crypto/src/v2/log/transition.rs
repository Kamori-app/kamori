//! The rules of a membership manifest (document 2a, «Проверка `seq 1`»,
//! «Инварианты перехода», «Кто меняет состав», «Закрытие»): what a manifest
//! may change against the one before it, and who may sign it.

use uuid::Uuid;

use super::bounds::MANIFEST_MEMBER_ADD_CLOSED_LIMIT;
use super::entry::{self, ChainId, EntryRef, LogEntry};
use super::keys::{Keys, uuid_key};
use super::manifest::{self, Closed, DeviceSlot, ForkProof, ManifestSection, Member, Role};
use crate::rotation_bounds::ROTATION_PACKAGE_MAX_COUNT;
use crate::v2::error::ErrorCode;
use crate::v2::identity::{self, DeviceCertificate};

/// The device certificates a check may name: only verified ones.
pub trait CertificateLookup {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate>;
}

/// The verified entries a check may name, by chain position and by hash. It
/// holds at most one entry per chain position: the store refuses a second one
/// as a fork (`log_fork`) before it can be named.
pub trait EntryLookup {
    fn at(&self, chain: &ChainId, position: u64) -> Option<&LogEntry>;
    fn by_hash(&self, hash: &[u8; 32]) -> Option<&LogEntry>;
}

/// Where the log lives: on the cloud server or in the user's own store (Э8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Cloud,
    OwnStore,
}

/// What a manifest check needs beyond the two manifests.
pub struct TransitionContext<'a> {
    pub profile: Profile,
    pub space_id: Uuid,
    pub log_generation: u32,
    pub certificates: &'a dyn CertificateLookup,
    pub entries: &'a dyn EntryLookup,
    /// The `frontier` of every accepted checkpoint: one in the cloud, more in
    /// the own store when checkpoints fork.
    pub accepted_frontiers: &'a [&'a [EntryRef]],
    /// The highest position of each chain that an entry of the linear history
    /// of manifests and checkpoints names (invariant 5, second condition), one
    /// pair per chain. Slices, not maps: each map type costs the WASM engine
    /// module kilobytes, and a lookup here runs once per closure.
    pub history_positions: &'a [(ChainId, u64)],
    /// The highest position of each chain that the signer's chain has named
    /// (invariant 5, third condition), one pair per chain.
    pub signer_seen: &'a [(ChainId, u64)],
    /// The server's head of each chain, on the server only (`cut_stale`).
    pub server_heads: Option<&'a [EntryRef]>,
    /// The own store's closures of the candidates of the levels below the
    /// manifest checked (2b «Унаследованное закрытие и инвариант 5»); empty
    /// in the cloud and on the server.
    pub inherited: &'a [Closed],
    /// The account of each device the manifests before this one in its line
    /// listed, one pair per device (invariant 9): in the own store its own
    /// branch, or a late file would change whether a candidate is valid. Only
    /// the devices the manifest opens in a new segment matter
    /// (`devices_of_line`). For the genesis of a generation both lists are
    /// empty: nothing stands before it in its line.
    pub device_accounts: &'a [(Uuid, [u8; 32])],
    /// The device, account and certificate hash of the slot each of those
    /// devices held in the most recent manifest of the line that listed it
    /// (2b «Откат сертификата запрещён»). The rule names the devices in a
    /// checkpoint's manifest too: nothing compares with those yet, so the
    /// genesis of the next generation may roll a certificate back.
    pub last_certificates: &'a [(Uuid, [u8; 32], [u8; 32])],
    /// The manifest before this one passed these rules with these very
    /// `certificates`: a slot it holds too is not looked up again.
    pub prev_passed: bool,
}

/// `device_accounts` and `last_certificates` of a `TransitionContext`.
#[derive(Default)]
pub(crate) struct LineDevices {
    pub accounts: Vec<(Uuid, [u8; 32])>,
    pub certificates: Vec<(Uuid, [u8; 32], [u8; 32])>,
}

#[cfg(test)]
impl LineDevices {
    /// Both say the same of every device.
    pub(crate) fn same_as(&self, other: &LineDevices) {
        let sorted = |listed: &LineDevices| {
            let (mut accounts, mut last) = (listed.accounts.clone(), listed.certificates.clone());
            accounts.sort();
            last.sort();
            (accounts, last)
        };
        assert_eq!(sorted(self), sorted(other));
    }
}

/// What the manifests `line`, oldest first, say of the devices `next` opens
/// in a new segment (its `seq`): any other device `next` holds stands in the
/// manifest right before it, which the transition compares anyway. One pass
/// over the line, and none when `next` opens nothing.
pub(crate) fn devices_of_line(line: &[&ManifestSection], next: &ManifestSection) -> LineDevices {
    let mut opened = Keys::default();
    for slot in next.members.iter().flat_map(|m| &m.devices) {
        if slot.chain_segment == next.manifest_seq {
            opened.insert(uuid_key(&slot.device_id), usize::MAX);
        }
    }
    let mut found = LineDevices::default();
    if opened.is_empty() {
        return found;
    }
    for member in line.iter().flat_map(|m| &m.members) {
        let account = member.account_identity_hash;
        for slot in &member.devices {
            let last = (slot.device_id, account, slot.device_certificate_hash);
            match opened.get(slot.device_id.as_bytes()) {
                None => {}
                Some(usize::MAX) => {
                    opened.insert(uuid_key(&slot.device_id), found.accounts.len());
                    found.accounts.push((slot.device_id, account));
                    found.certificates.push(last);
                }
                Some(i) => found.certificates[i] = last,
            }
        }
    }
    found
}

/// Every device the manifests of a line listed: `devices_of_line` without a
/// pass over the line.
#[derive(Default)]
pub(crate) struct LineIndex {
    index: Keys,
    list: Vec<Listed>,
}

struct Listed {
    device_id: Uuid,
    /// The account that had it first.
    account: [u8; 32],
    /// The account and the certificate of its last slot.
    last: ([u8; 32], [u8; 32]),
}

impl LineIndex {
    /// Adds the devices of `next`, which stands on `before`.
    pub(crate) fn note(&mut self, before: Option<&ManifestSection>, next: &ManifestSection) {
        for (member, slot) in new_slots(before, next) {
            let account = member.account_identity_hash;
            let last = (account, slot.device_certificate_hash);
            match self.index.get(slot.device_id.as_bytes()) {
                Some(i) => self.list[i].last = last,
                None => {
                    self.index
                        .insert(uuid_key(&slot.device_id), self.list.len());
                    self.list.push(Listed {
                        device_id: slot.device_id,
                        account,
                        last,
                    });
                }
            }
        }
    }

    /// What `devices_of_line` says of the line and `next`.
    pub(crate) fn opened_by(&self, next: &ManifestSection) -> LineDevices {
        let mut found = LineDevices::default();
        for slot in next.members.iter().flat_map(|m| &m.devices) {
            if slot.chain_segment == next.manifest_seq
                && let Some(i) = self.index.get(slot.device_id.as_bytes())
            {
                let listed = &self.list[i];
                let (account, certificate) = listed.last;
                found.accounts.push((listed.device_id, listed.account));
                found
                    .certificates
                    .push((listed.device_id, account, certificate));
            }
        }
        found
    }
}

/// The `generation-close` of the generation before and the certificate of
/// its author: who signs the genesis of the next one (2b «Открытие
/// следующего поколения»).
pub struct PreviousClose<'a> {
    pub close: &'a LogEntry,
    pub certificate: &'a DeviceCertificate,
    /// The `epoch_key_commitment` of the manifest the header of `close`
    /// names, in the epoch of that header.
    pub last_commitment: [u8; 32],
}

/// `next` opens the epoch after `last`: its number and another commitment.
fn next_epoch(last: (u32, [u8; 32]), next: (u32, [u8; 32])) -> bool {
    last.0.checked_add(1) == Some(next.0) && last.1 != next.1
}

/// The manifest of `seq 1` of a generation, checked against its own section
/// (2a «Проверка `seq 1`»). For a generation after the first, `previous` is
/// the close of the generation before, whose author signs this one.
pub fn check_genesis_manifest(
    entry: &LogEntry,
    section: &ManifestSection,
    anchor: &[u8; 32],
    previous: Option<&PreviousClose<'_>>,
    ctx: &TransitionContext<'_>,
) -> Result<(), ErrorCode> {
    section.check()?;
    check_recipients(section)?;
    check_place(entry, ctx)?;
    let genesis = manifest::manifest_genesis(&ctx.space_id, ctx.log_generation, anchor);
    if section.manifest_seq != 1
        || entry.manifest_hash != genesis
        || section.prev_manifest_hash != genesis
    {
        return Err(ErrorCode::ManifestStale);
    }
    if entry.position != 1 || entry.chain.chain_segment != 1 {
        return Err(ErrorCode::LogChainMismatch);
    }
    if entry.key_epoch != section.key_epoch
        || (ctx.log_generation == 1 && section.key_epoch != 1)
        || !section.closed_chains.is_empty()
        || section
            .members
            .iter()
            .flat_map(|m| &m.devices)
            .any(|slot| slot.chain_segment != 1)
    {
        return Err(ErrorCode::ManifestChangeNotPermitted);
    }
    match section.device(&entry.chain.device_id) {
        Some((member, slot))
            if member.role() == Role::Owner
                && slot.device_certificate_hash == entry.device_certificate_hash => {}
        _ => return Err(ErrorCode::LogAuthorNotPermitted),
    }
    if ctx.log_generation > 1 {
        // The author of the close signs (2b «Открытие следующего
        // поколения»): the same device and signing key, whatever the hash of
        // its certificate. It was an open owner of the last manifest, or the
        // close would not stand. The cloud opens the next epoch, the own
        // store keeps the last one.
        let previous = previous.ok_or(ErrorCode::LogReferenceUnknown)?;
        let last = (previous.close.key_epoch, previous.last_commitment);
        let follows = match ctx.profile {
            Profile::Cloud => next_epoch(last, section.epoch()),
            Profile::OwnStore => last == section.epoch(),
        };
        if !follows {
            return Err(ErrorCode::ManifestChangeNotPermitted);
        }
        let signer = ctx
            .certificates
            .certificate(&entry.device_certificate_hash)
            .ok_or(ErrorCode::LogReferenceUnknown)?;
        let author = previous.certificate;
        if entry.chain.device_id != previous.close.chain.device_id
            || signer.device_id != author.device_id
            || signer.sig_public_key.to_bytes() != author.sig_public_key.to_bytes()
        {
            return Err(ErrorCode::LogAuthorNotPermitted);
        }
    }
    check_devices_known(None, section, ctx)
}

/// The manifest `next`, carried by `entry`, against the manifest `prev` that
/// `entry.manifest_hash` names (2a «Инварианты перехода», «Кто меняет
/// состав»).
pub fn check_transition(
    prev: &ManifestSection,
    entry: &LogEntry,
    next: &ManifestSection,
    ctx: &TransitionContext<'_>,
) -> Result<(), ErrorCode> {
    next.check()?;
    check_recipients(next)?;
    check_place(entry, ctx)?;
    // Invariant 1.
    if prev.manifest_seq.checked_add(1) != Some(next.manifest_seq)
        || next.prev_manifest_hash != entry.manifest_hash
    {
        return Err(ErrorCode::ManifestStale);
    }
    // Invariant 8: an epoch and its commitment change together, by one, and
    // in the own store not at all yet. The header is still in the epoch of
    // `prev`.
    let rotates = next.epoch() != prev.epoch();
    if next.module_id != prev.module_id
        || entry.key_epoch != prev.key_epoch
        || (rotates
            && (ctx.profile == Profile::OwnStore || !next_epoch(prev.epoch(), next.epoch())))
    {
        return Err(ErrorCode::ManifestChangeNotPermitted);
    }
    // Invariant 2: the signer acts in `prev` with its open segment.
    let signer = match prev.device(&entry.chain.device_id) {
        Some((member, slot))
            if slot.chain_segment == entry.chain.chain_segment
                && slot.device_certificate_hash == entry.device_certificate_hash =>
        {
            member
        }
        _ => return Err(ErrorCode::LogAuthorNotPermitted),
    };
    if signer.role() != Role::Owner {
        if rotates {
            return Err(ErrorCode::ManifestChangeNotPermitted);
        }
        check_member_rights(prev, next, signer)?;
    }
    if !rotates && adds_account(prev, next) {
        return Err(ErrorCode::ManifestChangeNotPermitted);
    }
    check_accounts(next, ctx)?;
    let devices = check_devices(prev, next);
    #[cfg(test)]
    assert_eq!(devices, whole::check_devices(prev, next));
    devices?;
    // An owner keeps an open device: without one nobody signs a checkpoint,
    // a generation close or a manifest again (2a «Кто меняет состав»). Before
    // the closures: a manifest that loses the last owner is refused for that,
    // whatever its closures (2b «Что меняется в документе 2a»).
    if !next
        .members
        .iter()
        .any(|m| m.role() == Role::Owner && !m.devices.is_empty())
    {
        return Err(ErrorCode::ManifestChangeNotPermitted);
    }
    check_closures(prev, entry, next, ctx)?;
    // Last: an unknown certificate makes the check wait, so every refusal
    // that does not need one comes first.
    let known = check_devices_known(Some(prev), next, ctx);
    #[cfg(test)]
    assert_eq!(known, whole::check_devices_known(Some(prev), next, ctx));
    known
}

/// Whether `next` after `prev` is a closing manifest of the own store (2b
/// «Печать цепочки»): it only closes segments of devices other than the
/// close's author `close_author`, at least one, and takes those devices out.
/// Members, roles, sources, the epoch, the module and the closures of `prev`
/// stay as they are; it adds no device. Only such a manifest stands above an
/// acting seal.
pub fn is_closing_manifest(
    prev: &ManifestSection,
    next: &ManifestSection,
    close_author: &ChainId,
) -> bool {
    if next.module_id != prev.module_id
        || next.epoch() != prev.epoch()
        || next.members.len() != prev.members.len()
        || !prev
            .closed_chains
            .iter()
            .all(|c| next.closed_chains.contains(c))
    {
        return false;
    }
    let added: Vec<&Closed> = next
        .closed_chains
        .iter()
        .filter(|c| !prev.closed_chains.contains(c))
        .collect();
    if added.is_empty()
        || added
            .iter()
            .any(|c| c.chain.device_id == close_author.device_id)
    {
        return false;
    }
    prev.members
        .iter()
        .zip(&next.members)
        .all(|(before, after)| {
            let kept: Vec<&DeviceSlot> = before
                .devices
                .iter()
                .filter(|slot| !added.iter().any(|c| c.chain == slot.chain()))
                .collect();
            before.account_identity_hash == after.account_identity_hash
                && before.identity_generation == after.identity_generation
                && before.sources == after.sources
                && kept.len() == after.devices.len()
                && kept.iter().zip(&after.devices).all(|(a, b)| **a == *b)
        })
}

/// The recipients of a manifest: its devices plus its members (2a
/// «Получатели»). At most `ROTATION_PACKAGE_MAX_COUNT`.
pub fn recipients(section: &ManifestSection) -> usize {
    section.members.len()
        + section
            .members
            .iter()
            .map(|m| m.devices.len())
            .sum::<usize>()
}

/// The recipients fit (invariant 7, 2b «Допуск»), whoever adds one: before
/// any certificate, which may be unknown.
pub fn check_recipients(section: &ManifestSection) -> Result<(), ErrorCode> {
    if recipients(section) > ROTATION_PACKAGE_MAX_COUNT {
        return Err(ErrorCode::SpaceRecipientLimit);
    }
    Ok(())
}

/// Whether `next` has an account `prev` has not: it comes with a new epoch
/// only (invariant 10, 2b «Допуск»), so it never gets the key of an epoch
/// before it by being admitted.
fn adds_account(prev: &ManifestSection, next: &ManifestSection) -> bool {
    next.members.iter().any(|member| {
        let account = &member.account_identity_hash;
        let of = |m: &Member| m.account_identity_hash.cmp(account);
        prev.members.binary_search_by(of).is_err()
    })
}

/// Invariant 9: a device id stays with the account it had in the line of
/// manifests, removed or not (2b «Допуск»).
fn check_accounts(next: &ManifestSection, ctx: &TransitionContext<'_>) -> Result<(), ErrorCode> {
    if ctx.device_accounts.is_empty() {
        return Ok(());
    }
    let index = index_of(ctx.device_accounts.iter().map(|(device, _)| device));
    for member in &next.members {
        for slot in &member.devices {
            if let Some(i) = index.get(slot.device_id.as_bytes())
                && ctx.device_accounts[i].1 != member.account_identity_hash
            {
                return Err(ErrorCode::ManifestChangeNotPermitted);
            }
        }
    }
    Ok(())
}

/// A device the line of manifests listed names its last certificate or a
/// successor of it, in a new segment too (2b «Откат сертификата запрещён»).
/// Under another account the rule does not apply: that is document 3's.
fn check_no_rollback(
    section: &ManifestSection,
    ctx: &TransitionContext<'_>,
) -> Result<(), ErrorCode> {
    if ctx.last_certificates.is_empty() {
        return Ok(());
    }
    let index = index_of(ctx.last_certificates.iter().map(|(device, _, _)| device));
    for member in &section.members {
        for slot in &member.devices {
            let Some(i) = index.get(slot.device_id.as_bytes()) else {
                continue;
            };
            let (_, account, last) = &ctx.last_certificates[i];
            if *account == member.account_identity_hash {
                check_follows(last, &slot.device_certificate_hash, ctx.certificates)?;
            }
        }
    }
    Ok(())
}

/// The certificate `new` is `old` or succeeds it; while one of two different
/// ones is unknown the check waits.
pub(crate) fn check_follows(
    old: &[u8; 32],
    new: &[u8; 32],
    certificates: &dyn CertificateLookup,
) -> Result<(), ErrorCode> {
    if old == new {
        return Ok(());
    }
    let (old, new) = (known(old, certificates)?, known(new, certificates)?);
    identity::check_certificate_succession(old, new)
        .map_err(|_| ErrorCode::ManifestChangeNotPermitted)
}

/// The places of `devices` by device id: a lookup per device, not a scan.
fn index_of<'a>(devices: impl Iterator<Item = &'a Uuid>) -> Keys {
    let mut index = Keys::default();
    for (i, device) in devices.enumerate() {
        index.insert(uuid_key(device), i);
    }
    index
}

/// The entry belongs to this space and generation.
fn check_place(entry: &LogEntry, ctx: &TransitionContext<'_>) -> Result<(), ErrorCode> {
    if entry.space_id != ctx.space_id || entry.log_generation != ctx.log_generation {
        return Err(ErrorCode::LogChainMismatch);
    }
    Ok(())
}

/// Every device of `section` has a known certificate of its member's account
/// and identity generation (2b «Допуск») that serves the space's module (Э4).
/// A certificate replaced in the same segment since `prev` succeeds the one
/// before (2b «Замена сертификата в составе»), and last, no new segment rolls
/// a certificate back.
fn check_devices_known(
    prev: Option<&ManifestSection>,
    section: &ManifestSection,
    ctx: &TransitionContext<'_>,
) -> Result<(), ErrorCode> {
    let before = prev.map(|prev| Devices::apart(prev, section));
    let passed = prev.filter(|_| ctx.prev_passed);
    for (member, slot) in new_slots(passed, section) {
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
            .and_then(|devices| Some(devices.get(&slot.device_id)?.1))
            .filter(|old| old.chain_segment == slot.chain_segment);
        if let Some(old) = replaced {
            check_follows(
                &old.device_certificate_hash,
                &slot.device_certificate_hash,
                ctx.certificates,
            )?;
        }
    }
    check_no_rollback(section, ctx)
}

/// The certificate with `hash`; while it is unknown the check waits.
fn known<'a>(
    hash: &[u8; 32],
    certificates: &'a dyn CertificateLookup,
) -> Result<&'a DeviceCertificate, ErrorCode> {
    certificates
        .certificate(hash)
        .ok_or(ErrorCode::LogReferenceUnknown)
}

/// What a member that is not an owner may change: for its own account only,
/// add a device, close a segment of its own device (2a «Кто меняет состав»).
/// Whether an added device is the account's is `check_devices_known`'s to
/// judge: it needs the certificate, and no refusal here waits for one.
fn check_member_rights(
    prev: &ManifestSection,
    next: &ManifestSection,
    signer: &Member,
) -> Result<(), ErrorCode> {
    let account = signer.account_identity_hash;
    let own = |device_id: &Uuid| signer.devices.iter().any(|d| d.device_id == *device_id);
    if prev
        .closed_chains
        .iter()
        .any(|c| next.closure(&c.chain).is_none())
    {
        return Err(ErrorCode::LogAuthorNotPermitted);
    }
    if next
        .closed_chains
        .iter()
        .any(|c| prev.closure(&c.chain).is_none() && !own(&c.chain.device_id))
    {
        return Err(ErrorCode::LogAuthorNotPermitted);
    }
    if prev.members.len() != next.members.len() {
        return Err(ErrorCode::LogAuthorNotPermitted);
    }
    for (before, after) in prev.members.iter().zip(&next.members) {
        if before.account_identity_hash != after.account_identity_hash {
            return Err(ErrorCode::LogAuthorNotPermitted);
        }
        if before.account_identity_hash != account {
            if before != after {
                return Err(ErrorCode::LogAuthorNotPermitted);
            }
            continue;
        }
        if before.identity_generation != after.identity_generation
            || before.sources != after.sources
        {
            return Err(ErrorCode::LogAuthorNotPermitted);
        }
        // 64 places are the owner's. A device reopened in a new segment takes a
        // place like an added one, after a fork too: a member could fork its
        // own chain at will. The closure itself is never blocked; past the
        // limit an owner reopens the device.
        let kept = |slot: &DeviceSlot| {
            before
                .devices
                .iter()
                .any(|d| d.device_id == slot.device_id && d.chain_segment == slot.chain_segment)
        };
        if prev.closed_chains.len() >= MANIFEST_MEMBER_ADD_CLOSED_LIMIT
            && !after.devices.iter().all(kept)
        {
            return Err(ErrorCode::ManifestChangeNotPermitted);
        }
    }
    Ok(())
}

/// Invariants 4 and 6: a device keeps its segment unless it is closed, a new
/// segment is `seq`, a lower role or a removed device closes the segment. A
/// certificate replaced in the same segment is `check_devices_known`'s to
/// judge: it needs both certificates.
fn check_devices(prev: &ManifestSection, next: &ManifestSection) -> Result<(), ErrorCode> {
    let refused = Err(ErrorCode::ManifestChangeNotPermitted);
    let before = Devices::apart(prev, next);
    let after = Devices::apart(next, prev);
    // A member that stays as it is keeps its segments: none may be closed.
    if !next.closed_chains.is_empty()
        && both(prev, next)
            .flat_map(|member| &member.devices)
            .any(|slot| next.closure(&slot.chain()).is_some())
    {
        return refused;
    }
    for (member, slot) in &before.list {
        let closed = next.closure(&slot.chain()).is_some();
        match after.get(&slot.device_id) {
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
    for (_, slot) in &after.list {
        if before.get(&slot.device_id).is_none() && slot.chain_segment != next.manifest_seq {
            return refused;
        }
    }
    Ok(())
}

/// The devices of a manifest with their members, and an index by device id:
/// a lookup per device, not a scan, for up to 2 048 devices.
struct Devices<'a> {
    list: Vec<(&'a Member, &'a DeviceSlot)>,
    index: Keys,
}

impl<'a> Devices<'a> {
    /// Those of the members of `section` that `other` does not hold as they
    /// are. A device has one member (`check`), so what is asked of it here is
    /// never with a member both hold.
    fn apart(section: &'a ManifestSection, other: &ManifestSection) -> Devices<'a> {
        let mut same = both(section, other).peekable();
        let mut devices = Devices {
            list: Vec::new(),
            index: Keys::default(),
        };
        for member in &section.members {
            if same.next_if(|s| core::ptr::eq(*s, member)).is_some() {
                continue;
            }
            for slot in &member.devices {
                devices
                    .index
                    .insert(uuid_key(&slot.device_id), devices.list.len());
                devices.list.push((member, slot));
            }
        }
        devices
    }

    fn get(&self, device_id: &Uuid) -> Option<(&'a Member, &'a DeviceSlot)> {
        let i = self.index.get(device_id.as_bytes())?;
        Some(self.list[i])
    }
}

/// The members of `section` that `other` holds as they are: both lists stand
/// in the order of the accounts (`check`).
fn both<'a>(
    section: &'a ManifestSection,
    other: &ManifestSection,
) -> impl Iterator<Item = &'a Member> {
    let mut other = other.members.iter().peekable();
    section.members.iter().filter(move |member| {
        let account = &member.account_identity_hash;
        while other
            .next_if(|o| o.account_identity_hash < *account)
            .is_some()
        {}
        other.peek() == Some(member)
    })
}

/// The slots of `section` that `before` does not hold under the same account
/// and identity generation, with their members: all of them without `before`.
fn new_slots<'a>(
    before: Option<&ManifestSection>,
    section: &'a ManifestSection,
) -> Vec<(&'a Member, &'a DeviceSlot)> {
    let mut old = before.map_or(&[][..], |b| &b.members).iter().peekable();
    let mut new = Vec::new();
    for member in &section.members {
        let account = &member.account_identity_hash;
        while old
            .next_if(|o| o.account_identity_hash < *account)
            .is_some()
        {}
        let same = old.peek().filter(|o| {
            o.account_identity_hash == *account
                && o.identity_generation == member.identity_generation
        });
        let slots = same.map_or(&[][..], |o| &o.devices);
        if slots == member.devices {
            continue;
        }
        let mut slots = slots.iter().peekable();
        for slot in &member.devices {
            while slots.next_if(|s| s.device_id < slot.device_id).is_some() {}
            if slots.peek() != Some(&slot) {
                new.push((member, slot));
            }
        }
    }
    new
}

/// The position listed for `chain`.
fn position_of(list: &[(ChainId, u64)], chain: &ChainId) -> Option<u64> {
    list.iter()
        .find(|(listed, _)| listed == chain)
        .map(|(_, position)| *position)
}

/// Invariants 3 and 5, `cut_stale`, self-closure and fork closures.
fn check_closures(
    prev: &ManifestSection,
    entry: &LogEntry,
    next: &ManifestSection,
    ctx: &TransitionContext<'_>,
) -> Result<(), ErrorCode> {
    // Invariant 3: a closure stays as written until a checkpoint covers it.
    for closed in &prev.closed_chains {
        match next.closure(&closed.chain) {
            Some(kept) if kept == closed => {}
            Some(_) => return Err(ErrorCode::ManifestChangeNotPermitted),
            None => {
                let covered = ctx.accepted_frontiers.iter().any(|frontier| {
                    frontier.iter().any(|head| {
                        head.chain == closed.chain
                            && (head.position > closed.position
                                || (head.position == closed.position
                                    && head.entry_hash == closed.entry_hash))
                    })
                });
                if !covered {
                    return Err(ErrorCode::ManifestChangeNotPermitted);
                }
            }
        }
    }
    for closed in &next.closed_chains {
        if prev.closure(&closed.chain).is_some() {
            continue;
        }
        // A new closure closes a segment that is open in `prev`: not one that
        // no device holds, nor an old segment of a device.
        let slot = match prev.device(&closed.chain.device_id) {
            Some((_, slot)) if slot.chain_segment == closed.chain.chain_segment => slot,
            _ => return Err(ErrorCode::ManifestChangeNotPermitted),
        };
        // An inherited closure repeats one already in force: the history
        // and what the signer saw do not bind it, a checkpoint does (2b
        // «Унаследованное закрытие и инвариант 5»).
        let inherited = ctx.inherited.contains(closed);
        // Invariant 5: not below any accepted checkpoint or the history.
        let below_frontier = ctx.accepted_frontiers.iter().any(|frontier| {
            frontier
                .iter()
                .any(|head| head.chain == closed.chain && closed.position < head.position)
        });
        let below_history = !inherited
            && position_of(ctx.history_positions, &closed.chain)
                .is_some_and(|position| closed.position < position);
        if below_frontier || below_history {
            return Err(ErrorCode::CutBelowHistory);
        }
        match &closed.fork {
            Some(proof) => {
                // The signer's own chain: the manifest entry is the last of
                // the segment, so the closure stands right before it.
                if closed.chain == entry.chain
                    && (closed.position.checked_add(1) != Some(entry.position)
                        || closed.entry_hash != entry.prev_entry_hash)
                {
                    return Err(ErrorCode::CutStale);
                }
                check_fork_closure(closed, proof, &slot.device_certificate_hash, ctx)?
            }
            None => check_plain_closure(closed, entry, inherited, ctx)?,
        }
    }
    Ok(())
}

/// A plain closure: not below what the signer saw unless `inherited`, on
/// the server's head, and a self-closure names the position and hash before
/// its own entry.
fn check_plain_closure(
    closed: &Closed,
    entry: &LogEntry,
    inherited: bool,
    ctx: &TransitionContext<'_>,
) -> Result<(), ErrorCode> {
    if !inherited
        && position_of(ctx.signer_seen, &closed.chain)
            .is_some_and(|position| closed.position < position)
    {
        return Err(ErrorCode::CutBelowHistory);
    }
    if closed.chain == entry.chain {
        if closed.position.checked_add(1) != Some(entry.position)
            || closed.entry_hash != entry.prev_entry_hash
        {
            return Err(ErrorCode::CutStale);
        }
        return Ok(());
    }
    if let Some(heads) = ctx.server_heads {
        let head = heads.iter().find(|head| head.chain == closed.chain);
        let (position, entry_hash) = head.map_or_else(
            || {
                (
                    0,
                    entry::chain_genesis(&ctx.space_id, ctx.log_generation, &closed.chain),
                )
            },
            |head| (head.position, head.entry_hash),
        );
        if closed.position != position || closed.entry_hash != entry_hash {
            return Err(ErrorCode::CutStale);
        }
    }
    Ok(())
}

/// A fork closure stands right before the fork, and both entries of its proof
/// are of the closed segment at `fork_position`, after the closure's hash,
/// signed with the segment's key (`check_segment_key`). The lookup holds only
/// entries whose signature is verified under the certificate they name.
///
/// In the cloud neither is a manifest: a closure cuts no manifest of its own
/// level (2a, rule 3), so it does not end such a fork, a new generation does.
fn check_fork_closure(
    closed: &Closed,
    proof: &ForkProof,
    certificate_hash: &[u8; 32],
    ctx: &TransitionContext<'_>,
) -> Result<(), ErrorCode> {
    if proof.hash_a >= proof.hash_b || closed.position.checked_add(1) != Some(proof.fork_position) {
        return Err(ErrorCode::ForkProofInvalid);
    }
    if closed.position == 0
        && closed.entry_hash
            != entry::chain_genesis(&ctx.space_id, ctx.log_generation, &closed.chain)
    {
        return Err(ErrorCode::ForkProofInvalid);
    }
    for hash in [&proof.hash_a, &proof.hash_b] {
        // The entry travels beside the manifest; without it the check waits.
        let forked = ctx
            .entries
            .by_hash(hash)
            .ok_or(ErrorCode::LogReferenceUnknown)?;
        if ctx.profile == Profile::Cloud && forked.content_kind == entry::KIND_MANIFEST {
            return Err(ErrorCode::ForkProofInvalid);
        }
        if forked.space_id != ctx.space_id
            || forked.log_generation != ctx.log_generation
            || forked.chain != closed.chain
            || forked.position != proof.fork_position
            || forked.prev_entry_hash != closed.entry_hash
        {
            return Err(ErrorCode::ForkProofInvalid);
        }
        check_segment_key(&forked.device_certificate_hash, certificate_hash, ctx)?;
    }
    // The anchor is an entry of the chain at the closure's position: an
    // unknown one could never be covered, and would hold every check below
    // the closure for ever.
    if closed.position > 0 {
        match ctx.entries.by_hash(&closed.entry_hash) {
            Some(anchor) if anchor.chain == closed.chain && anchor.position == closed.position => {}
            Some(_) => return Err(ErrorCode::ForkProofInvalid),
            None => return Err(ErrorCode::LogReferenceUnknown),
        }
    }
    Ok(())
}

/// The certificate `hash` of a fork proof's entry is the one `own` of the
/// segment, or another known one of the same device, account and signing key:
/// a replaced one, or one of a manifest that lost (2b «Замена сертификата в
/// составе»). A device id alone is not an identity.
fn check_segment_key(
    hash: &[u8; 32],
    own: &[u8; 32],
    ctx: &TransitionContext<'_>,
) -> Result<(), ErrorCode> {
    if hash == own {
        return Ok(());
    }
    let (signer, own) = (
        known(hash, ctx.certificates)?,
        known(own, ctx.certificates)?,
    );
    if signer.device_id != own.device_id
        || signer.account_identity_hash != own.account_identity_hash
        || signer.sig_public_key != own.sig_public_key
    {
        return Err(ErrorCode::ForkProofInvalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod whole;
