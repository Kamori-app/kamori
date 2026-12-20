//! The cases of `pins.json` (2b «Закрепления (`Pins`)»): the bytes of the
//! pins of both profiles, their refusals, and the check when they are loaded.

use kamori_crypto::v2::error::ErrorCode;
use kamori_crypto::v2::log::bounds::PINS_MANIFEST_MAX;
use kamori_crypto::v2::log::entry::{ChainId, EntryRef};
use kamori_crypto::v2::log::pins::{Finality, GenesisSource, Pins};
use kamori_crypto::v2::log::testkit::pins_bytes;
use kamori_crypto::v2::log::transition::Profile;
use kamori_crypto::v2::tlv::Tlv;
use kamori_crypto::v2::vectors::pins_json;
use serde_json::{Value, json};
use uuid::Uuid;

use super::case;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(0x6b61_6d6f_7269_0000_0000_0000_0000_0000 + n)
}

const SPACE: u128 = 0x50;
const GENESIS: [u8; 32] = [0x61; 32];
const ANCHOR: [u8; 32] = [0xA7; 32];

fn head(device: u128, segment: u64, position: u64) -> EntryRef {
    EntryRef {
        chain: ChainId {
            device_id: id(device),
            chain_segment: segment,
        },
        position,
        entry_hash: [0xE0 + position as u8; 32],
    }
}

/// The cloud's pins of generation 1: the genesis only, nothing seen yet.
fn cloud_genesis() -> Pins {
    Pins {
        space_id: id(SPACE),
        log_generation: 1,
        anchor: [0; 32],
        genesis_source: GenesisSource::OwnCreation,
        trusted_genesis: GENESIS,
        manifests: vec![(1, GENESIS)],
        acknowledged: vec![],
        chain_heads: vec![],
        checkpoint: None,
        generation_close: None,
        ext: Tlv::default(),
    }
}

/// The cloud's pins with the genesis and the last accepted manifest.
fn cloud_last() -> Pins {
    Pins {
        manifests: vec![(1, GENESIS), (9, [0x09; 32])],
        chain_heads: vec![head(0x10, 1, 4), head(0x20, 2, 1)],
        checkpoint: Some((3, [0xC3; 32])),
        ..cloud_genesis()
    }
}

/// The pins an invited device makes in generation 2: the genesis and the
/// manifest at the time of the invitation.
fn invited() -> Pins {
    Pins {
        log_generation: 2,
        anchor: ANCHOR,
        genesis_source: GenesisSource::Invitation,
        manifests: vec![(1, GENESIS), (4, [0x04; 32])],
        ..cloud_genesis()
    }
}

/// The own store's pins of generation 3 with every field: candidates of
/// three levels with a fork at level 2, a lifted alarm, heads, a checkpoint,
/// a preliminary closure and an unknown noncritical `ext` tag.
fn own_store() -> Pins {
    let mut ext = Tlv::default();
    ext.set(0x0007, b"later".to_vec());
    Pins {
        space_id: id(SPACE),
        log_generation: 3,
        anchor: ANCHOR,
        genesis_source: GenesisSource::GenerationSuccession,
        trusted_genesis: GENESIS,
        manifests: vec![
            (1, GENESIS),
            (2, [0x02; 32]),
            (2, [0x03; 32]),
            (3, [0x04; 32]),
        ],
        acknowledged: vec![[0x03; 32]],
        chain_heads: vec![head(0x10, 1, 5), head(0x10, 2, 2), head(0x30, 1, 3)],
        checkpoint: Some((2, [0xC2; 32])),
        generation_close: Some(([0xCC; 32], Finality::Preliminary)),
        ext,
    }
}

fn parse_case(id: &str, description: &str, bytes: &[u8]) -> Value {
    let expect = match Pins::parse(bytes) {
        Ok(pins) => {
            assert_eq!(pins.encode().as_deref(), Ok(bytes), "{id}");
            json!({ "ok": { "pins": pins_json(&pins) } })
        }
        Err(code) => panic!("{id}: {}", code.as_str()),
    };
    case(
        id.into(),
        "deterministic",
        description,
        json!({ "operation": "parse_pins", "bytes": hex::encode(bytes) }),
        expect,
    )
}

fn refuse_case(id: &str, description: &str, bytes: &[u8], code: ErrorCode) -> Value {
    assert_eq!(Pins::parse(bytes).err(), Some(code), "{id}");
    case(
        id.into(),
        "deterministic",
        description,
        json!({ "operation": "parse_pins", "bytes": hex::encode(bytes) }),
        json!({ "error": code.as_str() }),
    )
}

fn check_case(
    id: &str,
    description: &str,
    bytes: &[u8],
    profile: Profile,
    space_id: Uuid,
    expect: Result<(), ErrorCode>,
) -> Value {
    let pins = Pins::parse(bytes).expect("the bytes of a check case parse");
    assert_eq!(
        pins.check_for(profile, &space_id, pins.log_generation, &pins.anchor),
        expect,
        "{id}"
    );
    case(
        id.into(),
        "deterministic",
        description,
        json!({
            "operation": "check_pins",
            "bytes": hex::encode(bytes),
            "profile": match profile {
                Profile::Cloud => "cloud",
                Profile::OwnStore => "own_store",
            },
            "space_id": hex::encode(space_id.as_bytes()),
            "log_generation": pins.log_generation,
            "anchor": hex::encode(pins.anchor),
        }),
        match expect {
            Ok(()) => json!({ "ok": {} }),
            Err(code) => json!({ "error": code.as_str() }),
        },
    )
}

pub fn pins_cases() -> Vec<Value> {
    use ErrorCode::*;
    let encoded = |p: &Pins| p.encode().expect("valid pins");
    let mut cases = vec![
        parse_case(
            "pins-001",
            "the cloud's pins with the genesis only",
            &encoded(&cloud_genesis()),
        ),
        parse_case(
            "pins-002",
            "the cloud's pins with the genesis and the last manifest, heads and a checkpoint",
            &encoded(&cloud_last()),
        ),
        parse_case(
            "pins-003",
            "the pins of an invited device: the genesis and the manifest of the invitation",
            &encoded(&invited()),
        ),
        parse_case(
            "pins-004",
            "the own store's pins with every field and an unknown noncritical ext tag",
            &encoded(&own_store()),
        ),
    ];

    let mut version = encoded(&cloud_genesis());
    version[0] = 0x02;
    cases.push(refuse_case(
        "pins-101",
        "an unknown pins_version",
        &version,
        EncodingUnknownEnum,
    ));
    let not_listed = Pins {
        manifests: vec![(1, [0x62; 32])],
        ..cloud_genesis()
    };
    cases.push(refuse_case(
        "pins-102",
        "the trusted genesis is not a candidate of seq 1",
        &pins_bytes(&not_listed),
        EncodingNonCanonical,
    ));
    let unordered = Pins {
        manifests: vec![(2, [0x02; 32]), (1, GENESIS)],
        ..cloud_genesis()
    };
    cases.push(refuse_case(
        "pins-103",
        "candidates out of order",
        &pins_bytes(&unordered),
        EncodingNonCanonical,
    ));
    // Every other field is valid: the code does not depend on the order of checks.
    let too_many = Pins {
        manifests: (1..=PINS_MANIFEST_MAX as u64 + 1)
            .map(|seq| {
                let mut hash = GENESIS;
                if seq > 1 {
                    hash[..8].copy_from_slice(&seq.to_be_bytes());
                }
                (seq, hash)
            })
            .collect(),
        ..own_store()
    };
    cases.push(refuse_case(
        "pins-104",
        "4 097 candidates, the rest valid",
        &pins_bytes(&too_many),
        EncodingLengthExceeded,
    ));
    let mut finality = encoded(&own_store());
    let ext_len = 4 + own_store().ext.encode().len();
    let at = finality.len() - ext_len - 1;
    assert_eq!(finality[at], Finality::Preliminary as u8);
    finality[at] = 0x03;
    cases.push(refuse_case(
        "pins-105",
        "a finality of 0x03",
        &finality,
        EncodingUnknownEnum,
    ));

    let three = encoded(&Pins {
        genesis_source: GenesisSource::OwnCreation,
        manifests: vec![(1, GENESIS), (2, [0x02; 32]), (3, [0x04; 32])],
        acknowledged: vec![],
        generation_close: None,
        ..own_store()
    });
    cases.push(check_case(
        "pins-201",
        "three candidates loaded by the cloud's client",
        &three,
        Profile::Cloud,
        id(SPACE),
        Err(EncodingNonCanonical),
    ));
    cases.push(check_case(
        "pins-202",
        "pins of another space",
        &encoded(&cloud_genesis()),
        Profile::Cloud,
        id(SPACE + 1),
        Err(EncodingNonCanonical),
    ));
    cases.push(check_case(
        "pins-203",
        "the bytes of pins-201 loaded in the own store",
        &three,
        Profile::OwnStore,
        id(SPACE),
        Ok(()),
    ));
    cases
}
