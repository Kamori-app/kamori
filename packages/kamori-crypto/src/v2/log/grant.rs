//! What packages given outside a rotation have to be (2b «Выдача пакетов вне
//! смены ключей»). The server that takes the request and the device that seals
//! and sends it ask the same in the same order, so the device hears the code
//! the server would give it.

use uuid::Uuid;

use super::bounds::PACKAGE_GRANT_EPOCH_MAX;
use super::keys::Keys;
use super::manifest::{ManifestSection, Role};
use crate::rotation_bounds::{ROTATION_PACKAGE_MAX_COUNT, ROTATION_REQUEST_MAX_BYTES};
use crate::v2::error::ErrorCode;
use crate::v2::key_package::{self, PackageFor};

/// The manifest that opened the epoch, the recipient and the package.
pub(super) type Given<'a> = ([u8; 32], PackageFor, &'a [u8]);

/// Who gives, and the space as the one who asks knows it.
pub(super) struct Ground<'a> {
    /// The device of the session.
    pub issuer: &'a Uuid,
    pub closed: bool,
    pub current: Option<&'a ManifestSection>,
    /// Whether a manifest with this hash is accepted and opened an epoch of
    /// this generation.
    pub opened: &'a dyn Fn(&[u8; 32]) -> bool,
}

impl Ground<'_> {
    /// Whether `packages` may be given: the first refusal of
    /// [`Ground::check_names`], then the form of each package
    /// (`key_package_malformed`, `unsupported_suite`).
    pub(super) fn check(&self, packages: &[Given]) -> Result<(), ErrorCode> {
        self.check_names(packages)?;
        let mut packages = packages.iter();
        packages.try_for_each(|(.., package)| key_package::check_form(package))
    }

    /// The same before anything is sealed: all but the form. In this order:
    ///
    /// 1. more than 2 048 packages or 64 epochs, or a request longer than
    ///    `ROTATION_REQUEST_MAX_BYTES`: `encoding_length_exceeded`;
    /// 2. the generation is closed: `generation_closed`;
    /// 3. the issuer is not in the current manifest:
    ///    `log_author_not_permitted`;
    /// 4. then package by package, as they stand in the request:
    ///    - no manifest accepted here opened its epoch: `log_reference_unknown`;
    ///    - its recipient is not in the current manifest, or has another
    ///      package of that epoch before it: `key_package_recipient_mismatch`;
    ///    - an issuer that is no owner gives to another account:
    ///      `log_author_not_permitted`.
    pub(super) fn check_names(&self, packages: &[Given]) -> Result<(), ErrorCode> {
        // Each with the 64 bytes of its epoch and its recipient.
        let bytes: usize = packages.iter().map(|(.., p)| 64 + p.len()).sum();
        if packages.len() > ROTATION_PACKAGE_MAX_COUNT || bytes > ROTATION_REQUEST_MAX_BYTES {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        let mut epochs = Keys::default();
        for (epoch_manifest, ..) in packages {
            epochs.insert(epoch_manifest.to_vec(), 0);
        }
        if epochs.len() > PACKAGE_GRANT_EPOCH_MAX {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        if self.closed {
            return Err(ErrorCode::GenerationClosed);
        }
        // A manifest names no closed segment, so the issuer's is open.
        let (manifest, member) = self
            .current
            .and_then(|m| Some((m, m.device(self.issuer)?.0)))
            .ok_or(ErrorCode::LogAuthorNotPermitted)?;
        let all = recipient_keys(manifest.recipients());
        let own = recipient_keys(member.recipients());
        let mut given = Keys::default();
        for (epoch_manifest, to, _) in packages {
            if !(self.opened)(epoch_manifest) {
                return Err(ErrorCode::LogReferenceUnknown);
            }
            if all.get(&recipient_key(to)).is_none()
                || given.insert(held_key(epoch_manifest, to), 0).is_some()
            {
                return Err(ErrorCode::KeyPackageRecipientMismatch);
            }
            if member.role() != Role::Owner && own.get(&recipient_key(to)).is_none() {
                return Err(ErrorCode::LogAuthorNotPermitted);
            }
        }
        Ok(())
    }
}

/// The key of a recipient: its kind, then its hash.
pub(super) fn recipient_key(to: &PackageFor) -> Vec<u8> {
    let (kind, hash) = match to {
        PackageFor::Device(hash) => (1, hash),
        PackageFor::Recovery(hash) => (2, hash),
    };
    [&[kind], &hash[..]].concat()
}

/// The key of a package: the manifest that opened its epoch, then its
/// recipient.
pub(super) fn held_key(epoch_manifest: &[u8; 32], to: &PackageFor) -> Vec<u8> {
    [&epoch_manifest[..], &recipient_key(to)].concat()
}

pub(super) fn recipient_keys(recipients: impl Iterator<Item = PackageFor>) -> Keys {
    let mut keys = Keys::default();
    for to in recipients {
        keys.insert(recipient_key(&to), 0);
    }
    keys
}
