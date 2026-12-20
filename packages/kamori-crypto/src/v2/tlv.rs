//! The extension block (document 1, «Расширяемый блок TLV»):
//! `entry = u16(tag) ‖ u32(len) ‖ value`, tags strictly ascending, no tag 0.
//! An unknown tag below `0x8000` is kept and written back byte for byte in its
//! place; an unknown tag from `0x8000` up is critical and refuses the structure.

use super::error::ErrorCode;

const CRITICAL: u16 = 0x8000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tlv {
    /// The entries, ascending by tag.
    entries: Vec<(u16, Vec<u8>)>,
}

impl Tlv {
    /// Parses `entry*` (without the block's own length prefix). `max_len` limits
    /// the whole of `bytes`; `known` are the tags the caller understands.
    pub fn parse(bytes: &[u8], known: &[u16], max_len: usize) -> Result<Tlv, ErrorCode> {
        Tlv::parse_with(bytes, Some(known), max_len)
    }

    /// Parses `entry*` and keeps an unknown critical tag too: the `ext` of a
    /// log entry, whose reader decides what such a tag means (2b M-4). Order,
    /// repeats and lengths are checked as by [`Tlv::parse`].
    pub fn parse_keeping_critical(bytes: &[u8], max_len: usize) -> Result<Tlv, ErrorCode> {
        Tlv::parse_with(bytes, None, max_len)
    }

    /// Whether a tag from `0x8000` up is present.
    pub fn has_critical(&self) -> bool {
        self.entries.last().is_some_and(|(tag, _)| *tag >= CRITICAL)
    }

    /// `known: None` keeps every critical tag.
    fn parse_with(bytes: &[u8], known: Option<&[u16]>, max_len: usize) -> Result<Tlv, ErrorCode> {
        if bytes.len() > max_len {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        let malformed = ErrorCode::TlvMalformed;
        let mut entries: Vec<(u16, Vec<u8>)> = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let (header, tail) = rest.split_first_chunk::<6>().ok_or(malformed)?;
            let tag = u16::from_be_bytes([header[0], header[1]]);
            let len = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
            let len = usize::try_from(len).map_err(|_| malformed)?;
            if len > tail.len() {
                return Err(malformed);
            }
            if tag == 0 || entries.last().is_some_and(|(last, _)| *last >= tag) {
                return Err(malformed);
            }
            if tag >= CRITICAL && known.is_some_and(|known| !known.contains(&tag)) {
                return Err(ErrorCode::TlvUnknownCritical);
            }
            let (value, tail) = tail.split_at(len);
            entries.push((tag, value.to_vec()));
            rest = tail;
        }
        Ok(Tlv { entries })
    }

    pub fn get(&self, tag: u16) -> Option<&[u8]> {
        self.position(tag)
            .ok()
            .map(|index| self.entries[index].1.as_slice())
    }

    /// Sets the value of `tag`, in its place among the others. Tag 0 is a
    /// programming error.
    pub fn set(&mut self, tag: u16, value: Vec<u8>) {
        assert_ne!(tag, 0, "tag 0 is not allowed");
        match self.position(tag) {
            Ok(index) => self.entries[index].1 = value,
            Err(index) => self.entries.insert(index, (tag, value)),
        }
    }

    pub fn remove(&mut self, tag: u16) {
        if let Ok(index) = self.position(tag) {
            self.entries.remove(index);
        }
    }

    /// The tags present, ascending.
    pub fn tags(&self) -> impl Iterator<Item = u16> + '_ {
        self.entries.iter().map(|(tag, _)| *tag)
    }

    /// `entry*`, ascending by tag; kept entries come back as they were read.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (tag, value) in &self.entries {
            bytes.extend_from_slice(&tag.to_be_bytes());
            bytes.extend_from_slice(
                &u32::try_from(value.len())
                    .expect("a value fits u32")
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(value);
        }
        bytes
    }

    fn position(&self, tag: u16) -> Result<usize, usize> {
        self.entries.binary_search_by_key(&tag, |(entry, _)| *entry)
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

    #[test]
    fn known_and_unknown_noncritical_parse_and_round_trip() {
        let bytes = [
            entry(0x0001, b"a"),
            entry(0x0100, b"later"),
            entry(0x7FFF, b""),
        ]
        .concat();
        let tlv = Tlv::parse(&bytes, &[0x0001], 1024).unwrap();
        assert_eq!(tlv.get(0x0001), Some(&b"a"[..]));
        assert_eq!(tlv.get(0x0100), Some(&b"later"[..]));
        assert_eq!(tlv.encode(), bytes);
    }

    #[test]
    fn tag_zero_rejected() {
        assert_eq!(
            Tlv::parse(&entry(0, b"x"), &[0], 1024),
            Err(ErrorCode::TlvMalformed)
        );
    }

    #[test]
    fn critical_unknown_rejected() {
        assert_eq!(
            Tlv::parse(&entry(0x8001, b"x"), &[], 1024),
            Err(ErrorCode::TlvUnknownCritical)
        );
        assert!(Tlv::parse(&entry(0x8001, b"x"), &[0x8001], 1024).is_ok());
    }

    #[test]
    fn order_and_repeats_rejected() {
        let descending = [entry(2, b""), entry(1, b"")].concat();
        assert_eq!(
            Tlv::parse(&descending, &[], 1024),
            Err(ErrorCode::TlvMalformed)
        );
        let repeated = [entry(1, b""), entry(1, b"")].concat();
        assert_eq!(
            Tlv::parse(&repeated, &[], 1024),
            Err(ErrorCode::TlvMalformed)
        );
    }

    #[test]
    fn length_past_the_block_rejected_before_allocation() {
        // Review Focus 4: u32(len) = 0xFFFF_FFFF with nothing after the header.
        let huge = [0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3];
        assert_eq!(Tlv::parse(&huge, &[], 1024), Err(ErrorCode::TlvMalformed));
        let mut cut = entry(1, b"abc");
        cut.pop();
        assert_eq!(Tlv::parse(&cut, &[], 1024), Err(ErrorCode::TlvMalformed));
        assert_eq!(
            Tlv::parse(&[0, 1, 0], &[], 1024),
            Err(ErrorCode::TlvMalformed)
        );
    }

    #[test]
    fn block_over_its_limit_rejected() {
        let bytes = entry(1, &[0; 10]);
        assert_eq!(
            Tlv::parse(&bytes, &[], bytes.len() - 1),
            Err(ErrorCode::EncodingLengthExceeded)
        );
    }

    #[test]
    fn set_keeps_the_order_and_remove_removes() {
        let mut tlv = Tlv::parse(&[entry(1, b"a"), entry(5, b"e")].concat(), &[], 1024).unwrap();
        tlv.set(3, b"c".to_vec());
        tlv.set(5, b"E".to_vec());
        assert_eq!(
            tlv.encode(),
            [entry(1, b"a"), entry(3, b"c"), entry(5, b"E")].concat()
        );
        tlv.remove(1);
        tlv.remove(9);
        assert_eq!(tlv.tags().collect::<Vec<_>>(), [3, 5]);
    }
}
