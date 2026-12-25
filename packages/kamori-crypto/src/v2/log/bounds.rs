//! The bounds of document 2a, with the tests that the worst-case manifest and
//! checkpoint fit the signed body limit.

/// The most `entry_ref`s in `seen_heads` of one entry.
pub const SEEN_HEADS_MAX: usize = 64;
/// The most `parents` of one ordinary entry.
pub const PARENTS_MAX: usize = 16;
/// The most devices of one member in a manifest.
pub const MANIFEST_ACCOUNT_DEVICE_MAX: usize = 32;
/// The most `closed_chains` of one manifest.
pub const MANIFEST_CLOSED_CHAIN_MAX: usize = 512;
/// From this many closures on, half of the most, an owner's device signs a
/// checkpoint and a manifest that lets go of what it covers (2b «Пределы
/// пространства (Э7)»).
pub const CLOSED_CHAIN_CHECKPOINT_AT: usize = 256;
/// A member may not add a closure once the manifest holds this many; the rest
/// stays free for self-closures and the owner.
pub const MANIFEST_MEMBER_ADD_CLOSED_LIMIT: usize = 448;
/// The most `entry_ref`s in the `frontier` of one checkpoint, and heads in the
/// cloud's pins: one for each chain a manifest names, open or closed.
pub const FRONTIER_MAX: usize = 2_560;
/// The largest checkpoint state; a write that would make the next state larger
/// is refused (`space_state_full`).
pub const CHECKPOINT_STATE_MAX_BYTES: u64 = 16_777_216;
/// The largest page of a checkpoint state the server hands out.
pub const CHECKPOINT_STATE_PAGE_BYTES: u64 = 8_388_608;
/// Manifests per hour a non-owner may append; enforced by the server at hookup.
pub const MANIFEST_MEMBER_RATE: u32 = 4;
/// The owner's lease on manifest changes, in seconds; enforced at hookup.
pub const OWNER_LEASE_SECONDS: u32 = 120;
/// The largest `body` of a manifest entry.
pub const MANIFEST_BODY_WORST: usize = 222_024;
/// The largest `body` of a checkpoint entry.
pub const CHECKPOINT_BODY_WORST: usize = 184_615;
/// The most candidate manifests in the own store's pins (2b «Закрепления»);
/// a candidate past it is applied, not pinned, and the device writes only
/// what closes the generation (the write gate `pins_full`).
pub const PINS_MANIFEST_MAX: usize = 4_096;
/// At this many candidates, 80 % of the limit, the device offers to open the
/// next generation.
pub const PINS_MANIFEST_WARN: usize = 3_276;
/// The most manifests in `acknowledged` of the pins.
pub const PINS_ACKNOWLEDGED_MAX: usize = 256;
/// The constant part of the pins' bytes.
pub const PINS_FIXED_BYTES: usize = 104;
/// The most streams of one space in one generation (`space_stream_limit`).
pub const SPACE_STREAM_MAX: usize = 65_536;
/// The warning at 80 % of `SPACE_STREAM_MAX`; a client of an own store makes
/// no new stream from here on.
pub const SPACE_STREAM_WARNING_COUNT: usize = 52_428;
/// The warning at 80 % of `CHECKPOINT_STATE_MAX_BYTES`, with the same effect.
pub const SPACE_STATE_WARNING_BYTES: u64 = 13_421_772;
/// The most entries of one request.
pub const LOG_BATCH_MAX_ENTRIES: usize = 1_024;
/// The most bytes of one request's entries, with the entries that prove a
/// fork. The core sees no ciphertext, only its length: a route that takes them
/// in the same request counts them itself.
pub const LOG_BATCH_MAX_BYTES: usize = 8_388_608;
/// The most entries that prove forks in one request: two for each closure one
/// manifest may hold.
pub const FORK_PROOF_MAX_ENTRIES: usize = 1_024;
/// The most epochs of one package grant.
pub const PACKAGE_GRANT_EPOCH_MAX: usize = 64;
/// The most pending invites of one space.
pub const INVITE_PENDING_MAX: usize = 64;
/// The most devices in one invite claim.
pub const INVITE_CLAIM_DEVICE_MAX: usize = 32;
/// The days a claim waits to be admitted.
pub const INVITE_CLAIM_PENDING_DAYS: u64 = 30;
/// The largest content of an invite payload.
pub const INVITE_PAYLOAD_MAX_BYTES: usize = 1_024;
/// The most note spaces of one cascade.
pub const CASCADE_SPACE_MAX: usize = 50;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rotation_bounds::{ROTATION_MANIFEST_MAX_BYTES, ROTATION_PACKAGE_MAX_COUNT};
    use crate::v2::sig::BODY_MAX_LEN;

    /// The header of a log entry with a checkpoint reference and no
    /// `seen_heads`, the size of one `entry_ref`, and the largest `ext`.
    const HEADER: usize = 206;
    const ENTRY_REF: usize = 64;
    const EXT_WORST: usize = 16_384 + 4;

    #[test]
    fn bounds_fit_body_limit() {
        assert_eq!(MANIFEST_BODY_WORST, 222_024);
        const { assert!(MANIFEST_BODY_WORST < 262_144) };
        const { assert!(CHECKPOINT_BODY_WORST < 262_144) };
        const { assert!(MANIFEST_BODY_WORST <= ROTATION_MANIFEST_MAX_BYTES) };
        const { assert!(MANIFEST_BODY_WORST <= BODY_MAX_LEN) };
    }

    #[test]
    fn worst_sizes_follow_from_fields() {
        // 2a «Состав»: 2 048 members with two sources and no devices (64 B each),
        // 512 fork closures (137 B each), the constant part (118 B).
        let manifest_section = 2_048 * 64 + MANIFEST_CLOSED_CHAIN_MAX * 137 + 118;
        let manifest = HEADER + SEEN_HEADS_MAX * ENTRY_REF + manifest_section + EXT_WORST;
        assert_eq!(manifest, MANIFEST_BODY_WORST);
        // 2a «Контрольная точка»: the constant part (85 B) and 2 560 frontier refs.
        let checkpoint_section = 85 + FRONTIER_MAX * ENTRY_REF;
        let checkpoint = HEADER + SEEN_HEADS_MAX * ENTRY_REF + checkpoint_section + EXT_WORST;
        assert_eq!(checkpoint, CHECKPOINT_BODY_WORST);
    }

    #[test]
    fn pins_bounds() {
        // 2b «Закрепления»: 40 B a candidate, 4 096 of them, a warning at 80 %.
        assert_eq!(PINS_MANIFEST_MAX * 40, 163_840);
        assert_eq!(PINS_MANIFEST_WARN, PINS_MANIFEST_MAX * 4 / 5);
        assert_eq!(PINS_ACKNOWLEDGED_MAX, 256);
        assert_eq!(PINS_FIXED_BYTES, 104);
        // The heads of the cloud: a device is a recipient of the key.
        assert_eq!(
            FRONTIER_MAX,
            ROTATION_PACKAGE_MAX_COUNT + MANIFEST_CLOSED_CHAIN_MAX
        );
    }

    #[test]
    fn the_stream_limit_fits_the_state() {
        // A stream of one branch and a snapshot takes 182 bytes, the frame 8.
        assert_eq!(SPACE_STREAM_MAX as u64 * 182 + 8, 11_927_560);
        const { assert!(SPACE_STREAM_MAX as u64 * 182 + 8 <= CHECKPOINT_STATE_MAX_BYTES) };
    }

    #[test]
    fn membership_bounds() {
        // 2b «Пределы пространства», «Приглашения», «Каскад»; the warnings at 80 %.
        assert_eq!(SPACE_STREAM_MAX, 65_536);
        assert_eq!(SPACE_STREAM_WARNING_COUNT, 52_428);
        assert_eq!(SPACE_STREAM_WARNING_COUNT, SPACE_STREAM_MAX * 4 / 5);
        assert_eq!(SPACE_STATE_WARNING_BYTES, 13_421_772);
        assert_eq!(
            SPACE_STATE_WARNING_BYTES,
            CHECKPOINT_STATE_MAX_BYTES * 4 / 5
        );
        assert_eq!(LOG_BATCH_MAX_ENTRIES, 1_024);
        assert_eq!(LOG_BATCH_MAX_BYTES, 8_388_608);
        assert_eq!(FORK_PROOF_MAX_ENTRIES, 1_024);
        assert_eq!(FORK_PROOF_MAX_ENTRIES, 2 * MANIFEST_CLOSED_CHAIN_MAX);
        assert_eq!(PACKAGE_GRANT_EPOCH_MAX, 64);
        assert_eq!(INVITE_PENDING_MAX, 64);
        assert_eq!(INVITE_CLAIM_DEVICE_MAX, 32);
        assert_eq!(INVITE_CLAIM_PENDING_DAYS, 30);
        assert_eq!(INVITE_PAYLOAD_MAX_BYTES, 1_024);
        assert_eq!(CASCADE_SPACE_MAX, 50);
    }

    #[test]
    fn member_limits_leave_room_for_self_closure() {
        const { assert!(MANIFEST_MEMBER_ADD_CLOSED_LIMIT < MANIFEST_CLOSED_CHAIN_MAX) };
        assert_eq!(MANIFEST_MEMBER_ADD_CLOSED_LIMIT, 448);
        assert_eq!(CHECKPOINT_STATE_PAGE_BYTES * 2, CHECKPOINT_STATE_MAX_BYTES);
    }

    /// The worst manifest and checkpoint, built as entries: their bodies are
    /// exactly the constants, and they parse back.
    #[test]
    fn worst_entries_have_the_constant_sizes() {
        use crate::v2::log::checkpoint::CheckpointSection;
        use crate::v2::log::entry::{ChainId, EntryRef, LogEntry, Section};
        use crate::v2::log::manifest::{
            Closed, ForkProof, ManifestSection, Member, Role, Source, SourceKind,
        };
        use crate::v2::tlv::Tlv;
        use uuid::Uuid;

        let id = |n: u128| Uuid::from_u128(n + 1);
        let entry_ref = |n: u128| EntryRef {
            chain: ChainId {
                device_id: id(n),
                chain_segment: 1,
            },
            position: 1,
            entry_hash: [7; 32],
        };
        let mut ext = Tlv::default();
        ext.set(1, vec![0; crate::v2::codec::EXT_MAX_LEN - 6]);
        let header = |kind: u8, section: Section| LogEntry {
            content_kind: kind,
            space_id: id(1_000_000),
            log_generation: 1,
            chain: ChainId {
                device_id: id(2_000_000),
                chain_segment: 1,
            },
            position: 5,
            prev_entry_hash: [1; 32],
            device_certificate_hash: [2; 32],
            op_id: id(3_000_000),
            key_epoch: 1,
            manifest_hash: [3; 32],
            checkpoint_ref: Some([4; 32]),
            seen_heads: (0..SEEN_HEADS_MAX as u128).map(entry_ref).collect(),
            section,
            ext: ext.clone(),
        };
        let members = (0..2_048u32)
            .map(|i| {
                let mut hash = [0; 32];
                hash[..4].copy_from_slice(&i.to_be_bytes());
                Member {
                    account_identity_hash: hash,
                    identity_generation: 1,
                    sources: vec![
                        Source {
                            kind: SourceKind::Direct,
                            role: Role::Editor,
                            category_space_id: None,
                        },
                        Source {
                            kind: SourceKind::Category,
                            role: Role::Reader,
                            category_space_id: Some(id(5)),
                        },
                    ],
                    devices: vec![],
                }
            })
            .collect();
        let closed_chains = (0..MANIFEST_CLOSED_CHAIN_MAX as u128)
            .map(|n| Closed {
                chain: entry_ref(n).chain,
                position: 1,
                entry_hash: [8; 32],
                fork: Some(ForkProof {
                    fork_position: 2,
                    hash_a: [1; 32],
                    hash_b: [2; 32],
                }),
            })
            .collect();
        let manifest = header(
            0x81,
            Section::Manifest(ManifestSection {
                manifest_seq: 2,
                prev_manifest_hash: [3; 32],
                key_epoch: 1,
                epoch_key_commitment: [0xEC; 32],
                module_id: "m".repeat(32),
                members,
                closed_chains,
            }),
        );
        let body = manifest.encode().unwrap();
        assert_eq!(body.len(), MANIFEST_BODY_WORST);
        assert_eq!(LogEntry::parse(&body), Ok(manifest));
        let checkpoint = header(
            0x82,
            Section::Checkpoint(CheckpointSection {
                checkpoint_seq: 1,
                prev_checkpoint_hash: [4; 32],
                frontier: (0..FRONTIER_MAX as u128).map(entry_ref).collect(),
                replaces_prefix: 0,
                state_len: 0,
                state_sha256: [0; 32],
            }),
        );
        let body = checkpoint.encode().unwrap();
        assert_eq!(body.len(), CHECKPOINT_BODY_WORST);
        assert_eq!(LogEntry::parse(&body), Ok(checkpoint));
    }
}
