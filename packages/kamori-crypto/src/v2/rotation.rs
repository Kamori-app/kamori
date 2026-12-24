//! A new epoch at its owner's device (2b «Порядок смены»): a fresh key, its
//! commitment for the manifest, and once that is signed a package for every
//! recipient it names. And the key of an epoch for who has none, outside a
//! rotation (2b «Выдача пакетов вне смены ключей»).

use rand_core::{OsRng, RngCore};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::epoch;
use super::error::ErrorCode;
use super::identity::{AccountIdentity, DeviceCertificate};
use super::kem_key::KemPublicKey;
use super::key_package::{self, Context, KEY_PACKAGE_BYTES, Kind, PackageFor, Recipient};
use super::log::client::VerifiedEpoch;
use super::log::entry::{self, LogEntry};
use super::log::manifest::{ManifestSection, Member};

/// A fresh key of an epoch. Not `Clone`: sealing consumes it, a retry draws
/// another. The server saw the packages of a refused attempt, and one of its
/// recipients may be out since.
///
/// ```
/// use kamori_crypto::v2::log::entry::LogEntry;
/// use kamori_crypto::v2::rotation::{NewEpoch, RecipientKeys};
/// fn once(new: NewEpoch, manifest: &LogEntry, keys: &dyn RecipientKeys) {
///     let _ = new.seal(manifest, keys);
/// }
/// ```
///
/// ```compile_fail,E0382
/// use kamori_crypto::v2::log::entry::LogEntry;
/// use kamori_crypto::v2::rotation::{NewEpoch, RecipientKeys};
/// fn twice(new: NewEpoch, manifest: &LogEntry, keys: &dyn RecipientKeys) {
///     let _ = new.seal(manifest, keys);
///     let _ = new.seal(manifest, keys);
/// }
/// ```
pub struct NewEpoch {
    space_id: Uuid,
    key_epoch: u32,
    key: Zeroizing<[u8; 32]>,
}

/// The key of an epoch and its packages, in the order the manifest names the
/// recipients. Kept with the entry until the operation is closed.
pub struct SealedEpoch {
    pub key: Zeroizing<[u8; 32]>,
    pub packages: Vec<(PackageFor, [u8; KEY_PACKAGE_BYTES])>,
}

/// Where the keys of the recipients come from. Not trusted: what it finds is
/// hashed again.
pub trait RecipientKeys {
    fn device(&self, certificate_hash: &[u8; 32]) -> Option<&DeviceCertificate>;
    fn account(&self, identity_hash: &[u8; 32]) -> Option<&AccountIdentity>;
}

impl NewEpoch {
    pub fn generate(space_id: Uuid, key_epoch: u32) -> Self {
        let mut key = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(&mut key[..]);
        NewEpoch {
            space_id,
            key_epoch,
            key,
        }
    }

    /// `generate` with the key given (vectors).
    #[cfg(feature = "vectors")]
    pub fn from_key(space_id: Uuid, key_epoch: u32, key: Zeroizing<[u8; 32]>) -> Self {
        NewEpoch {
            space_id,
            key_epoch,
            key,
        }
    }

    /// The `epoch_key_commitment` of the manifest that opens it.
    pub fn commitment(&self) -> [u8; 32] {
        epoch::key_commitment(&self.key, &self.space_id, self.key_epoch)
    }

    /// Seals the key to everyone `manifest` names, or to nobody:
    /// `key_package_recipient_mismatch` when that entry opens no epoch,
    /// `epoch_key_commitment_mismatch` when it opens another one,
    /// `log_reference_unknown` for a recipient that `keys` does not have, and
    /// `identity_mismatch` when what it has is not what the manifest names.
    pub fn seal(
        self,
        manifest: &LogEntry,
        keys: &dyn RecipientKeys,
    ) -> Result<SealedEpoch, ErrorCode> {
        self.seal_by(manifest, keys, key_package::seal)
    }

    /// `seal` with the encapsulation randomness of each package drawn from
    /// `randomness` (vectors).
    #[cfg(feature = "vectors")]
    pub fn seal_with_randomness(
        self,
        manifest: &LogEntry,
        keys: &dyn RecipientKeys,
        mut randomness: impl FnMut() -> [u8; 64],
    ) -> Result<SealedEpoch, ErrorCode> {
        self.seal_by(manifest, keys, |context, to, key| {
            key_package::seal_with_randomness(context, to, key, &randomness())
        })
    }

    fn seal_by(
        self,
        manifest: &LogEntry,
        keys: &dyn RecipientKeys,
        seal: impl FnMut(&Context, &KemPublicKey, &[u8; 32]) -> Result<Package, ErrorCode>,
    ) -> Result<SealedEpoch, ErrorCode> {
        let section = manifest
            .opens_epoch()
            .ok_or(ErrorCode::KeyPackageRecipientMismatch)?;
        if manifest.space_id != self.space_id
            || section.epoch() != (self.key_epoch, self.commitment())
        {
            return Err(ErrorCode::EpochKeyCommitmentMismatch);
        }
        let manifest_hash = entry::entry_hash(&manifest.encode()?);
        // Everyone is found before anything is sealed.
        let everyone = recipients(section, keys)?;
        let context = |to: &Recipient| to.context(self.space_id, self.key_epoch, manifest_hash);
        let packages = seal_each(&everyone, context, &self.key, seal)?;
        Ok(SealedEpoch {
            key: self.key,
            packages,
        })
    }
}

/// Seals `key`, the one of `epoch`, to each of `to` outside a rotation, or to
/// nobody. `section` is the current manifest of the view that gave `epoch`: the
/// key goes to who is in the space now, not to who was when the epoch opened.
/// `epoch_key_commitment_mismatch` for another key,
/// `key_package_recipient_mismatch` for a recipient `section` does not name or
/// `to` names twice, and `log_reference_unknown` and `identity_mismatch` as in
/// [`NewEpoch::seal`].
pub fn seal_epoch(
    epoch: &VerifiedEpoch,
    key: &[u8; 32],
    to: &[PackageFor],
    section: &ManifestSection,
    keys: &dyn RecipientKeys,
) -> Result<Vec<(PackageFor, [u8; KEY_PACKAGE_BYTES])>, ErrorCode> {
    seal_epoch_by(epoch, key, to, section, keys, key_package::seal)
}

/// `seal_epoch` with the encapsulation randomness of each package drawn from
/// `randomness` (vectors).
#[cfg(feature = "vectors")]
pub fn seal_epoch_with_randomness(
    epoch: &VerifiedEpoch,
    key: &[u8; 32],
    to: &[PackageFor],
    section: &ManifestSection,
    keys: &dyn RecipientKeys,
    mut randomness: impl FnMut() -> [u8; 64],
) -> Result<Vec<(PackageFor, [u8; KEY_PACKAGE_BYTES])>, ErrorCode> {
    seal_epoch_by(epoch, key, to, section, keys, |context, to, key| {
        key_package::seal_with_randomness(context, to, key, &randomness())
    })
}

fn seal_epoch_by(
    epoch: &VerifiedEpoch,
    key: &[u8; 32],
    to: &[PackageFor],
    section: &ManifestSection,
    keys: &dyn RecipientKeys,
    seal: impl FnMut(&Context, &KemPublicKey, &[u8; 32]) -> Result<Package, ErrorCode>,
) -> Result<Vec<(PackageFor, Package)>, ErrorCode> {
    if !epoch.matches_key(key) {
        return Err(ErrorCode::EpochKeyCommitmentMismatch);
    }
    // Everyone is found before anything is sealed.
    let mut everyone = Vec::with_capacity(to.len());
    for (i, one) in to.iter().enumerate() {
        let mut members = section.members.iter();
        let member = members
            .find(|m| m.recipients().any(|r| r == *one))
            .filter(|_| !to[..i].contains(one))
            .ok_or(ErrorCode::KeyPackageRecipientMismatch)?;
        everyone.push(recipient(member, *one, keys)?);
    }
    let context = |to: &Recipient| {
        let opened_by = *epoch.manifest_hash();
        to.context(epoch.space_id(), epoch.key_epoch(), opened_by)
    };
    seal_each(&everyone, context, key, seal)
}

type Package = [u8; KEY_PACKAGE_BYTES];

/// A package of `key` for each of `everyone`, under the context it has.
fn seal_each(
    everyone: &[(Recipient, &KemPublicKey)],
    context: impl Fn(&Recipient) -> Context,
    key: &[u8; 32],
    mut seal: impl FnMut(&Context, &KemPublicKey, &[u8; 32]) -> Result<Package, ErrorCode>,
) -> Result<Vec<(PackageFor, Package)>, ErrorCode> {
    let each = everyone.iter();
    each.map(|(to, public)| Ok((to.package_for(), seal(&context(to), public, key)?)))
        .collect()
}

/// The recipients of `section` with the KEM key of each, in the order of
/// [`ManifestSection::recipients`].
fn recipients<'a>(
    section: &ManifestSection,
    keys: &'a dyn RecipientKeys,
) -> Result<Vec<(Recipient, &'a KemPublicKey)>, ErrorCode> {
    let mut found = Vec::new();
    for member in &section.members {
        for to in member.recipients() {
            found.push(recipient(member, to, keys)?);
        }
    }
    Ok(found)
}

/// The recipient `to` of `member` and its KEM key, checked against the slot.
fn recipient<'a>(
    member: &Member,
    to: PackageFor,
    keys: &'a dyn RecipientKeys,
) -> Result<(Recipient, &'a KemPublicKey), ErrorCode> {
    let unknown = ErrorCode::LogReferenceUnknown;
    let (kind, key_hash, public, is_named) = match to {
        PackageFor::Recovery(hash) => {
            let identity = keys.account(&hash).ok_or(unknown)?;
            let is_named = identity.hash() == hash
                && identity.identity_generation == member.identity_generation;
            let public = &identity.recovery_kem_public_key;
            (Kind::Recovery, hash, public, is_named)
        }
        PackageFor::Device(hash) => {
            let certificate = keys.device(&hash).ok_or(unknown)?;
            let mut slots = member.devices.iter();
            let in_slot = slots.any(|slot| {
                slot.device_certificate_hash == hash && slot.device_id == certificate.device_id
            });
            let is_named = certificate.hash() == hash
                && in_slot
                && certificate.account_identity_hash == member.account_identity_hash
                && certificate.identity_generation == member.identity_generation;
            (Kind::Device, hash, &certificate.kem_public_key, is_named)
        }
    };
    if !is_named {
        return Err(ErrorCode::IdentityMismatch);
    }
    let to = Recipient {
        kind,
        account_identity_hash: member.account_identity_hash,
        identity_generation: member.identity_generation,
        key_hash,
    };
    Ok((to, public))
}

#[cfg(test)]
mod tests;
