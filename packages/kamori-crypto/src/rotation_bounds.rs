//! The bounds of one key rotation, as the server enforces them and the clients check
//! them before anything is sent. They are constants of the protocol, not settings.
//!
//! The server refuses a rotation with more snapshots, or more snapshot ciphertext,
//! with 400 `rotation_too_large`, and a larger body with 413. A removal past them
//! goes without snapshots; an invite is refused.

/// The most snapshots one rotation may carry.
pub const ROTATION_SNAPSHOT_MAX_COUNT: usize = 10_000;
/// The most snapshot ciphertext one rotation may carry, all snapshots together.
pub const ROTATION_SNAPSHOT_MAX_BYTES: usize = 25 * 1024 * 1024;
/// The largest body of `POST /spaces/{id}/rotate-key` and
/// `POST /spaces/{id}/members/{user}/revoke`.
pub const ROTATION_BODY_MAX_BYTES: usize = 32 * 1024 * 1024;

// Stage 4 (document 1, «Пересчёт запаса C41»). The worst rotation — every
// bound below at once — is 32 788 480 bytes and fits `ROTATION_BODY_MAX_BYTES`
// with 765 952 bytes to spare. The server of the v2 log enforces
// `ROTATION_PACKAGE_MAX_COUNT` and `ROTATION_REQUEST_MAX_BYTES`; nothing
// enforces the others yet.

/// The most framing one snapshot adds beyond its ciphertext.
pub const ROTATION_SNAPSHOT_OVERHEAD_MAX: usize = 256;
/// The most key packages one rotation carries: the recipients of a space, all
/// device and recovery packages of all members together. An invariant of the
/// membership (admission past it is refused), not a bound a rotation can miss.
pub const ROTATION_PACKAGE_MAX_COUNT: usize = 2_048;
/// The largest key package with its transport fields (the package is 1 171 bytes).
pub const KEY_PACKAGE_WIRE_MAX: usize = 1_280;
/// The most streams one rotation may leave without snapshots (16 bytes each).
pub const ROTATION_UNSNAPSHOTTED_STREAM_MAX_COUNT: usize = 65_536;
/// The largest membership manifest body, without its signature.
pub const ROTATION_MANIFEST_MAX_BYTES: usize = 262_144;
// The manifest is a signed body: it must fit the signature layer's limit.
const _: () = assert!(ROTATION_MANIFEST_MAX_BYTES <= crate::v2::sig::BODY_MAX_LEN);
/// The largest rotation commitment body with its two signatures (commitment and
/// manifest).
pub const ROTATION_COMMITMENT_MAX_BYTES: usize = 16_384;
/// The owner is warned at 80 % of `ROTATION_PACKAGE_MAX_COUNT` recipients.
pub const SPACE_RECIPIENT_WARNING_COUNT: usize = 1_638;
/// The largest rotation request of version 2: the manifest, the commitment and
/// the packages; a request that closes a generation too (2b «Пересчёт C41»).
/// Snapshots are not in it.
pub const ROTATION_REQUEST_MAX_BYTES: usize = 4_194_304;

/// The bounds a client checks a rotation against before it is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationBounds {
    pub snapshots: usize,
    pub snapshot_bytes: usize,
    pub body_bytes: usize,
}

impl RotationBounds {
    /// The server's bounds; tests use smaller ones.
    pub const SERVER: Self = Self {
        snapshots: ROTATION_SNAPSHOT_MAX_COUNT,
        snapshot_bytes: ROTATION_SNAPSHOT_MAX_BYTES,
        body_bytes: ROTATION_BODY_MAX_BYTES,
    };

    /// Whether a rotation with these snapshot ciphertext lengths, encoded in
    /// `body_len` bytes, is past the bounds of one key change.
    pub fn exceeded(
        &self,
        mut snapshot_ciphertext_lens: impl ExactSizeIterator<Item = usize>,
        body_len: usize,
    ) -> bool {
        if snapshot_ciphertext_lens.len() > self.snapshots || body_len > self.body_bytes {
            return true;
        }
        snapshot_ciphertext_lens
            .try_fold(0usize, |total, len| total.checked_add(len))
            .is_none_or(|total| total > self.snapshot_bytes)
    }
}

/// [`RotationBounds::exceeded`] with the server's bounds.
pub fn exceeds_rotation_bounds(
    snapshot_ciphertext_lens: impl ExactSizeIterator<Item = usize>,
    body_len: usize,
) -> bool {
    RotationBounds::SERVER.exceeded(snapshot_ciphertext_lens, body_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rotation_at_the_bounds_fits() {
        assert!(!exceeds_rotation_bounds(
            std::iter::repeat_n(1, ROTATION_SNAPSHOT_MAX_COUNT),
            ROTATION_BODY_MAX_BYTES
        ));
        assert!(!exceeds_rotation_bounds(
            [ROTATION_SNAPSHOT_MAX_BYTES].into_iter(),
            ROTATION_BODY_MAX_BYTES
        ));
    }

    #[test]
    fn a_rotation_past_any_bound_is_too_large() {
        assert!(exceeds_rotation_bounds(
            std::iter::repeat_n(1, ROTATION_SNAPSHOT_MAX_COUNT + 1),
            1024
        ));
        assert!(exceeds_rotation_bounds(
            [ROTATION_SNAPSHOT_MAX_BYTES, 1].into_iter(),
            1024
        ));
        assert!(exceeds_rotation_bounds(
            [].into_iter(),
            ROTATION_BODY_MAX_BYTES + 1
        ));
    }

    /// Document 1, «Пересчёт запаса C41»: the worst stage 4 rotation fits the body.
    #[test]
    fn the_worst_rotation_fits_the_body() {
        let worst = ROTATION_SNAPSHOT_MAX_BYTES
            + ROTATION_SNAPSHOT_MAX_COUNT * ROTATION_SNAPSHOT_OVERHEAD_MAX
            + ROTATION_PACKAGE_MAX_COUNT * KEY_PACKAGE_WIRE_MAX
            + ROTATION_PACKAGE_MAX_COUNT * 32
            + ROTATION_UNSNAPSHOTTED_STREAM_MAX_COUNT * 16
            + ROTATION_MANIFEST_MAX_BYTES
            + ROTATION_COMMITMENT_MAX_BYTES;
        assert_eq!(worst, 32_788_480);
        assert!(worst <= ROTATION_BODY_MAX_BYTES);
        assert_eq!(ROTATION_BODY_MAX_BYTES - worst, 765_952);
    }

    /// 2b «Пересчёт C41»: the largest rotation request of version 2.
    #[test]
    fn a_rotation_request_fits_its_bound() {
        use crate::v2::log::bounds::CHECKPOINT_BODY_WORST;
        use crate::v2::sig::SIGNATURE_HYBRID_LEN;

        const SUM: usize = ROTATION_MANIFEST_MAX_BYTES
            + ROTATION_COMMITMENT_MAX_BYTES
            + ROTATION_PACKAGE_MAX_COUNT * (KEY_PACKAGE_WIRE_MAX + 32);
        assert_eq!(SUM, 2_965_504);
        assert_eq!(ROTATION_REQUEST_MAX_BYTES, 4_194_304);
        assert_eq!(ROTATION_REQUEST_MAX_BYTES - SUM, 1_228_800);
        // The request that closes a generation adds a checkpoint and a close.
        const {
            assert!(
                SUM + CHECKPOINT_BODY_WORST + 2 * SIGNATURE_HYBRID_LEN + 512
                    <= ROTATION_REQUEST_MAX_BYTES
            )
        };
    }

    #[test]
    fn a_key_package_fits_its_wire_bound() {
        const _: () = assert!(KEY_PACKAGE_WIRE_MAX >= crate::v2::key_package::KEY_PACKAGE_BYTES);
        assert_eq!(
            ROTATION_PACKAGE_MAX_COUNT,
            crate::v2::key_package::PACKAGE_SET_MAX
        );
        // The owner is warned at 80 % of the recipients.
        assert_eq!(
            SPACE_RECIPIENT_WARNING_COUNT,
            ROTATION_PACKAGE_MAX_COUNT * 8 / 10
        );
    }
}
