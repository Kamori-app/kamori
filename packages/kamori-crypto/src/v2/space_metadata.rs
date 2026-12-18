//! The plaintext of a space's metadata in version 2: `0x02 ‖ entry*`, at most
//! 65 536 bytes (document 1, «Расширяемый блок TLV»). Tag `0x0001` is the kind
//! and `0x0002` the name (UTF-8 both), `0x0003` the `unsnapshotted` marker
//! `u64(base_space_seq) ‖ u32(key_epoch) ‖ u8(reason)`. Every other tag is the
//! business of document 2; an unknown non-critical one survives a rewrite.

use super::codec::Reader;
use super::error::ErrorCode;
use super::tlv::Tlv;
use crate::space_metadata::{Unsnapshotted, UnsnapshottedReason};

/// The version byte of the plaintext.
const VERSION: u8 = 0x02;
/// The limit of the whole plaintext, the version byte included.
pub const METADATA_MAX_LEN: usize = 65_536;

const TAG_KIND: u16 = 0x0001;
const TAG_NAME: u16 = 0x0002;
const TAG_UNSNAPSHOTTED: u16 = 0x0003;
const KNOWN: &[u16] = &[TAG_KIND, TAG_NAME, TAG_UNSNAPSHOTTED];

const REASON_NO_ROOM: u8 = 0x01;
const REASON_TOO_LARGE: u8 = 0x02;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceMetadataV2 {
    pub kind: Option<String>,
    pub name: Option<String>,
    pub unsnapshotted: Option<Unsnapshotted>,
    /// All entries as read, the unknown ones included; `encode` writes the
    /// three fields above over their tags.
    pub tlv: Tlv,
}

fn text(value: &[u8]) -> Result<String, ErrorCode> {
    String::from_utf8(value.to_vec()).map_err(|_| ErrorCode::TlvMalformed)
}

/// The space's kind is a module id (document 1, «Модули устройства»): the
/// admission of a device compares it with the certificate's modules.
/// The rule is on the bytes: a module id is ASCII, so bytes that are not
/// UTF-8 are refused by the same rule, with the same code.
fn kind(value: &[u8]) -> Result<String, ErrorCode> {
    if !super::identity::is_module_id(value) {
        return Err(ErrorCode::EncodingNonCanonical);
    }
    text(value)
}

/// The marker's value is exactly 13 bytes; another length is `tlv_malformed`,
/// like any malformed value of a known tag.
const MARKER_LEN: usize = 8 + 4 + 1;

fn decode_marker(value: &[u8]) -> Result<Unsnapshotted, ErrorCode> {
    if value.len() != MARKER_LEN {
        return Err(ErrorCode::TlvMalformed);
    }
    let mut r = Reader::new(value);
    let base_space_seq = r.u64()?;
    let key_epoch = r.counter()?;
    let reason = match r.enumeration(&[REASON_NO_ROOM, REASON_TOO_LARGE])? {
        REASON_NO_ROOM => UnsnapshottedReason::NoRoom,
        _ => UnsnapshottedReason::TooLarge,
    };
    r.finish()?;
    Ok(Unsnapshotted {
        base_space_seq,
        key_epoch,
        reason,
    })
}

fn encode_marker(marker: &Unsnapshotted) -> Vec<u8> {
    let mut bytes = marker.base_space_seq.to_be_bytes().to_vec();
    bytes.extend_from_slice(&marker.key_epoch.to_be_bytes());
    bytes.push(match marker.reason {
        UnsnapshottedReason::NoRoom => REASON_NO_ROOM,
        UnsnapshottedReason::TooLarge => REASON_TOO_LARGE,
    });
    bytes
}

impl SpaceMetadataV2 {
    pub fn decode(plaintext: &[u8]) -> Result<SpaceMetadataV2, ErrorCode> {
        if plaintext.len() > METADATA_MAX_LEN {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        let (version, entries) = plaintext
            .split_first()
            .ok_or(ErrorCode::EncodingTruncated)?;
        if *version != VERSION {
            return Err(ErrorCode::EncodingUnknownEnum);
        }
        let tlv = Tlv::parse(entries, KNOWN, METADATA_MAX_LEN - 1)?;
        Ok(SpaceMetadataV2 {
            kind: tlv.get(TAG_KIND).map(kind).transpose()?,
            name: tlv.get(TAG_NAME).map(text).transpose()?,
            unsnapshotted: tlv.get(TAG_UNSNAPSHOTTED).map(decode_marker).transpose()?,
            tlv,
        })
    }

    /// The plaintext; a result over 65 536 bytes is `encoding_length_exceeded`.
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        if self
            .unsnapshotted
            .is_some_and(|marker| marker.key_epoch == 0)
        {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        // Readers refuse a kind that is not a module id; never write one.
        if self
            .kind
            .as_ref()
            .is_some_and(|kind| !super::identity::is_module_id(kind.as_bytes()))
        {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        let mut tlv = self.tlv.clone();
        let mut put = |tag, value: Option<Vec<u8>>| match value {
            Some(value) => tlv.set(tag, value),
            None => tlv.remove(tag),
        };
        put(
            TAG_KIND,
            self.kind.as_ref().map(|kind| kind.as_bytes().to_vec()),
        );
        put(
            TAG_NAME,
            self.name.as_ref().map(|name| name.as_bytes().to_vec()),
        );
        put(
            TAG_UNSNAPSHOTTED,
            self.unsnapshotted.as_ref().map(encode_marker),
        );
        let mut bytes = vec![VERSION];
        bytes.extend_from_slice(&tlv.encode());
        if bytes.len() > METADATA_MAX_LEN {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(tag: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = tag.to_be_bytes().to_vec();
        bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
        bytes.extend_from_slice(value);
        bytes
    }

    const MARKER: Unsnapshotted = Unsnapshotted {
        base_space_seq: 42,
        key_epoch: 3,
        reason: UnsnapshottedReason::TooLarge,
    };

    fn plaintext() -> Vec<u8> {
        [
            vec![0x02],
            entry(1, b"pim"),
            entry(2, "Семья".as_bytes()),
            entry(0x0100, b"\x00later\xff"),
        ]
        .concat()
    }

    #[test]
    fn decodes_the_known_tags() {
        let metadata = SpaceMetadataV2::decode(&plaintext()).unwrap();
        assert_eq!(metadata.kind.as_deref(), Some("pim"));
        assert_eq!(metadata.name.as_deref(), Some("Семья"));
        assert_eq!(metadata.unsnapshotted, None);
        assert_eq!(metadata.encode().unwrap(), plaintext());
    }

    #[test]
    fn unknown_noncritical_tag_survives_rewrite() {
        let mut metadata = SpaceMetadataV2::decode(&plaintext()).unwrap();
        metadata.unsnapshotted = Some(MARKER);
        let rewritten = metadata.encode().unwrap();
        let marker = [42u64.to_be_bytes().as_slice(), &3u32.to_be_bytes(), &[0x02]].concat();
        let expected = [
            vec![0x02],
            entry(1, b"pim"),
            entry(2, "Семья".as_bytes()),
            entry(3, &marker),
            entry(0x0100, b"\x00later\xff"),
        ]
        .concat();
        assert_eq!(rewritten, expected);
        assert_eq!(
            SpaceMetadataV2::decode(&rewritten).unwrap().unsnapshotted,
            Some(MARKER)
        );
        // Clearing the marker removes its entry and nothing else.
        metadata.unsnapshotted = None;
        assert_eq!(metadata.encode().unwrap(), plaintext());
    }

    #[test]
    fn metadata_longer_than_65536_rejected() {
        let long = [
            vec![0x02],
            entry(0x0100, &vec![0; METADATA_MAX_LEN - 1 - 6 + 1]),
        ]
        .concat();
        assert_eq!(long.len(), METADATA_MAX_LEN + 1);
        assert_eq!(
            SpaceMetadataV2::decode(&long),
            Err(ErrorCode::EncodingLengthExceeded)
        );
        let fits = [
            vec![0x02],
            entry(0x0100, &vec![0; METADATA_MAX_LEN - 1 - 6]),
        ]
        .concat();
        assert!(SpaceMetadataV2::decode(&fits).is_ok());
        let mut metadata = SpaceMetadataV2::decode(&fits).unwrap();
        metadata.name = Some("x".into());
        assert_eq!(metadata.encode(), Err(ErrorCode::EncodingLengthExceeded));
    }

    #[test]
    fn name_with_invalid_utf8_rejected() {
        // The name is text: `tlv_malformed`. The kind follows the module id
        // rule, bytes and all: `encoding_non_canonical` (revision 1).
        for (tag, code) in [
            (1, ErrorCode::EncodingNonCanonical),
            (2, ErrorCode::TlvMalformed),
        ] {
            let bytes = [vec![0x02], entry(tag, b"\xff\xfe")].concat();
            assert_eq!(SpaceMetadataV2::decode(&bytes), Err(code), "{tag}");
        }
    }

    #[test]
    fn marker_is_checked() {
        let marker = |reason: u8, epoch: u32, extra: &[u8]| {
            let value = [
                42u64.to_be_bytes().as_slice(),
                &epoch.to_be_bytes(),
                &[reason],
                extra,
            ]
            .concat();
            [vec![0x02], entry(3, &value)].concat()
        };
        assert!(SpaceMetadataV2::decode(&marker(1, 3, b"")).is_ok());
        assert_eq!(
            SpaceMetadataV2::decode(&marker(3, 3, b"")),
            Err(ErrorCode::EncodingUnknownEnum)
        );
        assert_eq!(
            SpaceMetadataV2::decode(&marker(1, 0, b"")),
            Err(ErrorCode::EncodingNonCanonical)
        );
        assert_eq!(
            SpaceMetadataV2::decode(&marker(1, 3, b"x")),
            Err(ErrorCode::TlvMalformed)
        );
        let short = [vec![0x02], entry(3, &[0; 12])].concat();
        assert_eq!(
            SpaceMetadataV2::decode(&short),
            Err(ErrorCode::TlvMalformed)
        );
        let zero_epoch = SpaceMetadataV2 {
            unsnapshotted: Some(Unsnapshotted {
                key_epoch: 0,
                ..MARKER
            }),
            ..SpaceMetadataV2::decode(&[0x02]).unwrap()
        };
        assert_eq!(zero_epoch.encode(), Err(ErrorCode::EncodingNonCanonical));
    }

    #[test]
    fn version_and_cuts() {
        assert_eq!(
            SpaceMetadataV2::decode(&[]),
            Err(ErrorCode::EncodingTruncated)
        );
        assert_eq!(
            SpaceMetadataV2::decode(&[0x01]),
            Err(ErrorCode::EncodingUnknownEnum)
        );
        assert!(SpaceMetadataV2::decode(&[0x02]).is_ok());
        // A cut is an error, except on the boundary of two entries, where it is
        // shorter metadata that encodes back to the same bytes.
        let bytes = plaintext();
        let boundaries = [1, 1 + 6 + 3, 1 + 6 + 3 + 6 + "Семья".len()];
        for len in 1..bytes.len() {
            match SpaceMetadataV2::decode(&bytes[..len]) {
                Ok(shorter) => {
                    assert!(boundaries.contains(&len), "cut at {len} parsed");
                    assert_eq!(shorter.encode().unwrap(), &bytes[..len]);
                }
                Err(_) => assert!(!boundaries.contains(&len), "cut at {len} refused"),
            }
        }
    }

    #[test]
    fn encode_refuses_a_kind_that_is_not_a_module_id() {
        for kind in ["Calendar", "calendar_event", ""] {
            let metadata = SpaceMetadataV2 {
                kind: Some(kind.into()),
                name: None,
                unsnapshotted: None,
                tlv: Tlv::default(),
            };
            assert_eq!(
                metadata.encode().err(),
                Some(ErrorCode::EncodingNonCanonical),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn metadata_kind_follows_module_id() {
        for kind in ["Calendar", "2fa", "a b", ""] {
            let mut plaintext = vec![0x02];
            plaintext.extend_from_slice(&0x0001u16.to_be_bytes());
            plaintext.extend_from_slice(&u32::try_from(kind.len()).unwrap().to_be_bytes());
            plaintext.extend_from_slice(kind.as_bytes());
            assert_eq!(
                SpaceMetadataV2::decode(&plaintext).err(),
                Some(ErrorCode::EncodingNonCanonical),
                "{kind:?}"
            );
        }
    }
}
