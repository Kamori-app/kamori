//! Keys under a space's epoch key (document 1, «Дерево»): each is `derive` of
//! the 32-byte random epoch key with its label and a context that names the
//! space and the epoch.

use uuid::Uuid;
use zeroize::Zeroizing;

use super::kdf::derive;
use crate::labels;

fn space_epoch(space_id: &Uuid, key_epoch: u32) -> [u8; 20] {
    let mut context = [0; 20];
    context[..16].copy_from_slice(space_id.as_bytes());
    context[16..].copy_from_slice(&key_epoch.to_be_bytes());
    context
}

/// `derive(epoch_key, stream-key, space_id ‖ stream_id ‖ u32(key_epoch))`.
pub fn stream_key(
    epoch_key: &[u8; 32],
    space_id: &Uuid,
    stream_id: &Uuid,
    key_epoch: u32,
) -> Zeroizing<[u8; 32]> {
    let mut context = [0; 36];
    context[..16].copy_from_slice(space_id.as_bytes());
    context[16..32].copy_from_slice(stream_id.as_bytes());
    context[32..].copy_from_slice(&key_epoch.to_be_bytes());
    derive(epoch_key, labels::EPOCH_STREAM_KEY, &context)
}

/// `derive(epoch_key, metadata-key, space_id ‖ u32(key_epoch))`.
pub fn metadata_key(epoch_key: &[u8; 32], space_id: &Uuid, key_epoch: u32) -> Zeroizing<[u8; 32]> {
    derive(
        epoch_key,
        labels::EPOCH_METADATA_KEY,
        &space_epoch(space_id, key_epoch),
    )
}

/// `derive(epoch_key, ephemeral-key, space_id ‖ u32(key_epoch))` (notes, 4Б).
pub fn ephemeral_key(epoch_key: &[u8; 32], space_id: &Uuid, key_epoch: u32) -> Zeroizing<[u8; 32]> {
    derive(
        epoch_key,
        labels::EPOCH_EPHEMERAL_KEY,
        &space_epoch(space_id, key_epoch),
    )
}

/// `epoch_key_commitment`: public, signed in `rotation-commitment` and
/// `package-grant`; it proves which epoch key a package must carry.
pub fn key_commitment(epoch_key: &[u8; 32], space_id: &Uuid, key_epoch: u32) -> [u8; 32] {
    *derive(
        epoch_key,
        labels::EPOCH_KEY_COMMITMENT,
        &space_epoch(space_id, key_epoch),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::kdf;

    #[test]
    fn each_key_is_its_labels_derive() {
        let key = [3; 32];
        let space = Uuid::from_u128(1);
        let stream = Uuid::from_u128(2);
        let mut context = space.as_bytes().to_vec();
        context.extend_from_slice(&5u32.to_be_bytes());
        assert_eq!(
            *metadata_key(&key, &space, 5),
            *kdf::derive(&key, labels::EPOCH_METADATA_KEY, &context)
        );
        assert_eq!(
            *ephemeral_key(&key, &space, 5),
            *kdf::derive(&key, labels::EPOCH_EPHEMERAL_KEY, &context)
        );
        assert_eq!(
            key_commitment(&key, &space, 5),
            *kdf::derive(&key, labels::EPOCH_KEY_COMMITMENT, &context)
        );
        let mut stream_context = space.as_bytes().to_vec();
        stream_context.extend_from_slice(stream.as_bytes());
        stream_context.extend_from_slice(&5u32.to_be_bytes());
        assert_eq!(
            *stream_key(&key, &space, &stream, 5),
            *kdf::derive(&key, labels::EPOCH_STREAM_KEY, &stream_context)
        );
    }

    #[test]
    fn keys_differ_by_space_epoch_and_stream() {
        let key = [3; 32];
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_ne!(key_commitment(&key, &a, 1), key_commitment(&key, &b, 1));
        assert_ne!(key_commitment(&key, &a, 1), key_commitment(&key, &a, 2));
        assert_ne!(*stream_key(&key, &a, &a, 1), *stream_key(&key, &a, &b, 1));
        assert_ne!(*metadata_key(&key, &a, 1), *ephemeral_key(&key, &a, 1));
    }
}
