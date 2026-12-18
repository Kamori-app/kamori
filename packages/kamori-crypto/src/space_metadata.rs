//! The plaintext of a space's encrypted metadata, which every key rotation replaces.
//!
//! It is a MessagePack map. Besides the name it may carry `unsnapshotted`: a removal
//! that the server had no room for, or that was past the bounds of one key change,
//! went through without snapshots of the items, so
//! devices that connect later do not see the older ones yet. The rotation that did it
//! sets the marker, and the next rotation that leaves no item out clears it. Metadata
//! without the field reads as "not degraded".

use serde::{Deserialize, Serialize};

/// Where a rotation without snapshots left the space: the log before `base_space_seq`
/// is read only by devices that hold it already; `key_epoch` is the epoch it began;
/// `reason` says why the snapshots were left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unsnapshotted {
    pub base_space_seq: u64,
    pub key_epoch: u32,
    #[serde(default)]
    pub reason: UnsnapshottedReason,
}

/// Why a removal went without snapshots. The first is lifted when the operator gives
/// the space more room; the second only by stage 4's staged rotation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsnapshottedReason {
    /// The space is past the bounds of one key change (`rotation_too_large`).
    TooLarge,
    /// The server had no room for the snapshots (`removal_too_large`). A marker
    /// without a reason, or with one this version does not know, reads as this.
    #[default]
    #[serde(other)]
    NoRoom,
}

/// What a rotation does to the marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerChange {
    /// No snapshots were sent: the marker names this rotation.
    Set(Unsnapshotted),
    /// Every item went out as a snapshot: the space is whole again.
    Clear,
    /// Some items were left out but the others were sent: what was there stays.
    Keep,
}

#[derive(Default, Serialize, Deserialize)]
struct Fields {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unsnapshotted: Option<Unsnapshotted>,
}

fn decode(plaintext: &[u8]) -> Option<Fields> {
    rmp_serde::from_slice(plaintext).ok()
}

/// The marker of decrypted metadata, if it has one. Metadata that is no map, or whose
/// marker cannot be read, has none.
pub fn unsnapshotted(plaintext: &[u8]) -> Option<Unsnapshotted> {
    decode(plaintext)?.unsnapshotted
}

/// The decrypted metadata that a rotation seals with the new key. Only the marker
/// changes; metadata this version cannot read is kept as it is unless a marker has to
/// be set, and then the marker is all it holds.
pub fn with_marker(plaintext: &[u8], change: MarkerChange) -> Vec<u8> {
    let fields = decode(plaintext);
    let fields = match (change, fields) {
        (MarkerChange::Keep, _) | (MarkerChange::Clear, None) => return plaintext.to_vec(),
        (MarkerChange::Clear, Some(fields)) if fields.unsnapshotted.is_none() => {
            return plaintext.to_vec();
        }
        (MarkerChange::Clear, Some(fields)) => Fields {
            unsnapshotted: None,
            ..fields
        },
        (MarkerChange::Set(marker), fields) => Fields {
            unsnapshotted: Some(marker),
            ..fields.unwrap_or_default()
        },
    };
    rmp_serde::to_vec_named(&fields).expect("metadata fields always encode")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str) -> Vec<u8> {
        #[derive(Serialize)]
        struct Old<'a> {
            version: u8,
            kind: &'a str,
            name: &'a str,
        }
        rmp_serde::to_vec_named(&Old {
            version: 1,
            kind: "pim",
            name,
        })
        .unwrap()
    }

    const MARKER: Unsnapshotted = Unsnapshotted {
        base_space_seq: 42,
        key_epoch: 3,
        reason: UnsnapshottedReason::NoRoom,
    };

    #[test]
    fn metadata_without_the_marker_is_not_degraded() {
        assert_eq!(unsnapshotted(&named("Home")), None);
        assert_eq!(unsnapshotted(b"metadata"), None);
        assert_eq!(unsnapshotted(&[]), None);
    }

    #[test]
    fn the_marker_round_trips_and_keeps_the_name() {
        let marked = with_marker(&named("Home"), MarkerChange::Set(MARKER));
        assert_eq!(unsnapshotted(&marked), Some(MARKER));
        #[derive(Deserialize)]
        struct Named {
            version: u8,
            kind: String,
            name: String,
        }
        let read: Named = rmp_serde::from_slice(&marked).unwrap();
        assert_eq!(
            (read.version, read.kind.as_str(), read.name.as_str()),
            (1, "pim", "Home")
        );
        // The field is a map with these two numbers and the reason, as the web app
        // writes it.
        let value: serde_json::Value = rmp_serde::from_slice(&marked).unwrap();
        assert_eq!(
            value["unsnapshotted"],
            serde_json::json!({"base_space_seq": 42, "key_epoch": 3, "reason": "no_room"})
        );

        let cleared = with_marker(&marked, MarkerChange::Clear);
        assert_eq!(unsnapshotted(&cleared), None);
        let read: Named = rmp_serde::from_slice(&cleared).unwrap();
        assert_eq!(read.name, "Home");
        assert_eq!(with_marker(&marked, MarkerChange::Keep), marked);
    }

    #[test]
    fn the_marker_names_why_no_snapshots_were_sent() {
        let too_large = Unsnapshotted {
            reason: UnsnapshottedReason::TooLarge,
            ..MARKER
        };
        let marked = with_marker(&named("Home"), MarkerChange::Set(too_large));
        assert_eq!(unsnapshotted(&marked), Some(too_large));
        let value: serde_json::Value = rmp_serde::from_slice(&marked).unwrap();
        assert_eq!(
            value["unsnapshotted"],
            serde_json::json!({"base_space_seq": 42, "key_epoch": 3, "reason": "too_large"})
        );
    }

    #[test]
    fn a_marker_without_a_known_reason_reads_as_no_room() {
        #[derive(Serialize)]
        struct Marker<'a> {
            base_space_seq: u64,
            key_epoch: u32,
            #[serde(skip_serializing_if = "Option::is_none")]
            reason: Option<&'a str>,
        }
        #[derive(Serialize)]
        struct Marked<'a> {
            name: &'a str,
            unsnapshotted: Marker<'a>,
        }
        for reason in [None, Some("later_reason")] {
            let marked = rmp_serde::to_vec_named(&Marked {
                name: "Home",
                unsnapshotted: Marker {
                    base_space_seq: 42,
                    key_epoch: 3,
                    reason,
                },
            })
            .unwrap();
            assert_eq!(unsnapshotted(&marked), Some(MARKER), "{reason:?}");
        }
    }

    #[test]
    fn unreadable_metadata_is_kept_unless_a_marker_is_set() {
        assert_eq!(with_marker(b"metadata", MarkerChange::Clear), b"metadata");
        assert_eq!(with_marker(b"metadata", MarkerChange::Keep), b"metadata");
        let marked = with_marker(b"metadata", MarkerChange::Set(MARKER));
        assert_eq!(unsnapshotted(&marked), Some(MARKER));
        // Unchanged bytes when there is nothing to clear.
        let plain = named("Home");
        assert_eq!(with_marker(&plain, MarkerChange::Clear), plain);
    }
}
