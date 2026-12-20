//! The canonical encoding of signed `body` structures (document 1, «Правила
//! кодирования `body`»).
//!
//! 1. Integers are fixed width, big-endian. Counters that start at 1 refuse 0.
//! 2. A UUID is 16 bytes in RFC 4122 order; the nil UUID is refused.
//! 3. Hashes and keys are fixed length, without a prefix.
//! 4. A variable byte string is `u32(len) ‖ bytes`, or `u16(len) ‖ bytes` where
//!    the format says so; every field has its own limit.
//! 5. Text is only `service_scope` (task 5).
//! 6. A list is `u32(count) ‖ elements`, strictly ascending by the encoded bytes
//!    of each element, without repeats.
//! 7. An enumeration is a `u8` of listed values; an optional field is `0x00` or
//!    `0x01 ‖ value`.
//!
//! Every length read from the input is checked against the limit and against
//! the bytes that remain before anything is allocated.

use uuid::Uuid;

use super::error::ErrorCode;
use super::tlv::Tlv;

/// The limit of the `ext` block of a signed structure.
pub const EXT_MAX_LEN: usize = 16_384;

#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer::default()
    }

    pub fn u8(&mut self, value: u8) -> &mut Writer {
        self.buf.push(value);
        self
    }

    pub fn u16(&mut self, value: u16) -> &mut Writer {
        self.buf.extend_from_slice(&value.to_be_bytes());
        self
    }

    pub fn u32(&mut self, value: u32) -> &mut Writer {
        self.buf.extend_from_slice(&value.to_be_bytes());
        self
    }

    pub fn u64(&mut self, value: u64) -> &mut Writer {
        self.buf.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// A counter that starts at 1; 0 is a programming error.
    pub fn counter(&mut self, value: u32) -> &mut Writer {
        assert_ne!(value, 0, "counters start at 1");
        self.u32(value)
    }

    /// A 64-bit counter that starts at 1; 0 is a programming error.
    pub fn counter64(&mut self, value: u64) -> &mut Writer {
        assert_ne!(value, 0, "counters start at 1");
        self.u64(value)
    }

    /// A UUID; the nil UUID is a programming error.
    pub fn uuid(&mut self, value: &Uuid) -> &mut Writer {
        assert!(!value.is_nil(), "the nil UUID is not encodable");
        self.fixed(value.as_bytes())
    }

    pub fn fixed(&mut self, bytes: &[u8]) -> &mut Writer {
        self.buf.extend_from_slice(bytes);
        self
    }

    pub fn bytes16(&mut self, bytes: &[u8]) -> &mut Writer {
        self.u16(u16::try_from(bytes.len()).expect("a short byte string fits u16"));
        self.fixed(bytes)
    }

    pub fn bytes32(&mut self, bytes: &[u8]) -> &mut Writer {
        self.u32(u32::try_from(bytes.len()).expect("a byte string fits u32"));
        self.fixed(bytes)
    }

    /// `0x00`, or `0x01` and the value.
    pub fn optional<T>(
        &mut self,
        value: Option<&T>,
        write: impl FnOnce(&mut Writer, &T),
    ) -> &mut Writer {
        match value {
            None => self.u8(0x00),
            Some(value) => {
                self.u8(0x01);
                write(self, value);
                self
            }
        }
    }

    /// `u32(count)` and the elements, sorted by their encoded bytes. Two equal
    /// elements are a programming error.
    pub fn list<T>(&mut self, items: &[T], write: impl Fn(&mut Writer, &T)) -> &mut Writer {
        self.sorted_list(None, items, write)
    }

    /// A list whose elements start with a `key_len`-byte key (rule 6): sorted
    /// like [`Writer::list`], and two elements with one key are a programming
    /// error even when the rest of them differ.
    pub fn keyed_list<T>(
        &mut self,
        key_len: usize,
        items: &[T],
        write: impl Fn(&mut Writer, &T),
    ) -> &mut Writer {
        self.sorted_list(Some(key_len), items, write)
    }

    fn sorted_list<T>(
        &mut self,
        key_len: Option<usize>,
        items: &[T],
        write: impl Fn(&mut Writer, &T),
    ) -> &mut Writer {
        let encoded = items
            .iter()
            .map(|item| {
                let mut element = Writer::new();
                write(&mut element, item);
                element.finish()
            })
            .collect();
        self.put_sorted(key_len, encoded)
    }

    /// The part of [`Writer::sorted_list`] that does not depend on the element
    /// type, kept out of the generic function so that each list type does not
    /// carry its own copy (stage 4 gate В2).
    fn put_sorted(&mut self, key_len: Option<usize>, mut encoded: Vec<Vec<u8>>) -> &mut Writer {
        encoded.sort();
        assert!(
            encoded.windows(2).all(|pair| pair[0] != pair[1]),
            "a list repeats an element"
        );
        if let Some(key_len) = key_len {
            assert!(
                encoded.iter().all(|element| element.len() >= key_len),
                "a keyed list element is shorter than its key"
            );
            assert!(
                encoded
                    .windows(2)
                    .all(|pair| pair[0][..key_len] != pair[1][..key_len]),
                "a keyed list repeats a key"
            );
        }
        self.u32(u32::try_from(encoded.len()).expect("a list fits u32"));
        for element in &encoded {
            self.fixed(element);
        }
        self
    }

    /// The `ext` block: `u32(len) ‖ entry*`.
    pub fn ext(&mut self, tlv: &Tlv) -> &mut Writer {
        self.bytes32(&tlv.encode())
    }

    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }
}

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn fixed(&mut self, len: usize) -> Result<&'a [u8], ErrorCode> {
        if len > self.remaining() {
            return Err(ErrorCode::EncodingTruncated);
        }
        let bytes = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(bytes)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ErrorCode> {
        Ok(self.fixed(N)?.try_into().expect("fixed length"))
    }

    pub fn u8(&mut self) -> Result<u8, ErrorCode> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16, ErrorCode> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32, ErrorCode> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64, ErrorCode> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A counter that starts at 1: 0 is `encoding_non_canonical`.
    pub fn counter(&mut self) -> Result<u32, ErrorCode> {
        match self.u32()? {
            0 => Err(ErrorCode::EncodingNonCanonical),
            value => Ok(value),
        }
    }

    /// A 64-bit counter that starts at 1: 0 is `encoding_non_canonical`.
    pub fn counter64(&mut self) -> Result<u64, ErrorCode> {
        match self.u64()? {
            0 => Err(ErrorCode::EncodingNonCanonical),
            value => Ok(value),
        }
    }

    /// A UUID; the nil UUID is `encoding_non_canonical`.
    pub fn uuid(&mut self) -> Result<Uuid, ErrorCode> {
        let uuid = Uuid::from_bytes(self.array()?);
        if uuid.is_nil() {
            Err(ErrorCode::EncodingNonCanonical)
        } else {
            Ok(uuid)
        }
    }

    fn sized(&mut self, len: usize, max: usize) -> Result<&'a [u8], ErrorCode> {
        if len > max {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        self.fixed(len)
    }

    /// `u16(len) ‖ bytes` with `len ≤ max`.
    pub fn bytes16(&mut self, max: usize) -> Result<&'a [u8], ErrorCode> {
        let len = usize::from(self.u16()?);
        self.sized(len, max)
    }

    /// `u32(len) ‖ bytes` with `len ≤ max`.
    pub fn bytes32(&mut self, max: usize) -> Result<&'a [u8], ErrorCode> {
        let len = usize::try_from(self.u32()?).map_err(|_| ErrorCode::EncodingLengthExceeded)?;
        self.sized(len, max)
    }

    /// A `u8` that must be one of `allowed`.
    pub fn enumeration(&mut self, allowed: &[u8]) -> Result<u8, ErrorCode> {
        let value = self.u8()?;
        if allowed.contains(&value) {
            Ok(value)
        } else {
            Err(ErrorCode::EncodingUnknownEnum)
        }
    }

    /// `0x00` is absent, `0x01` is followed by the value; any other byte is
    /// `encoding_non_canonical`.
    pub fn optional<T>(
        &mut self,
        read: impl FnOnce(&mut Reader<'a>) -> Result<T, ErrorCode>,
    ) -> Result<Option<T>, ErrorCode> {
        match self.u8()? {
            0x00 => Ok(None),
            0x01 => read(self).map(Some),
            _ => Err(ErrorCode::EncodingNonCanonical),
        }
    }

    /// `u32(count)` with `count ≤ max_count` and the elements, each strictly
    /// greater than the one before by its encoded bytes.
    pub fn list<T>(
        &mut self,
        max_count: usize,
        read: impl FnMut(&mut Reader<'a>) -> Result<T, ErrorCode>,
    ) -> Result<Vec<T>, ErrorCode> {
        self.sorted_list(max_count, None, read)
    }

    /// A list whose format names a key (rule 6): each element starts with a
    /// `key_len`-byte key, the elements ascend like [`Reader::list`], and a
    /// repeated key is `encoding_non_canonical` even when the rest differs.
    pub fn keyed_list<T>(
        &mut self,
        max_count: usize,
        key_len: usize,
        read: impl FnMut(&mut Reader<'a>) -> Result<T, ErrorCode>,
    ) -> Result<Vec<T>, ErrorCode> {
        self.sorted_list(max_count, Some(key_len), read)
    }

    fn sorted_list<T>(
        &mut self,
        max_count: usize,
        key_len: Option<usize>,
        mut read: impl FnMut(&mut Reader<'a>) -> Result<T, ErrorCode>,
    ) -> Result<Vec<T>, ErrorCode> {
        // The capacity grows with what is read: an element may be far larger in
        // memory than its one-byte minimum on the wire.
        let mut items = Vec::new();
        self.read_sorted(max_count, key_len, &mut |r| {
            items.push(read(r)?);
            Ok(())
        })?;
        Ok(items)
    }

    /// The part of [`Reader::sorted_list`] that does not depend on the element
    /// type: the count, its bounds and the order of the encoded elements, with
    /// `each` reading one element (stage 4 gate В2).
    fn read_sorted(
        &mut self,
        max_count: usize,
        key_len: Option<usize>,
        each: &mut dyn FnMut(&mut Reader<'a>) -> Result<(), ErrorCode>,
    ) -> Result<(), ErrorCode> {
        let count = usize::try_from(self.u32()?).map_err(|_| ErrorCode::EncodingLengthExceeded)?;
        if count > max_count {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        // Every element takes at least one byte; a count past the rest is a cut input.
        if count > self.remaining() {
            return Err(ErrorCode::EncodingTruncated);
        }
        let mut previous: Option<&'a [u8]> = None;
        for _ in 0..count {
            let start = self.pos;
            each(self)?;
            let encoded = &self.data[start..self.pos];
            if let Some(key_len) = key_len {
                // The key is the element's first field; a shorter element has none.
                if encoded.len() < key_len {
                    return Err(ErrorCode::EncodingTruncated);
                }
                if previous.is_some_and(|previous| previous[..key_len] == encoded[..key_len]) {
                    return Err(ErrorCode::EncodingNonCanonical);
                }
            }
            if previous.is_some_and(|previous| previous >= encoded) {
                return Err(ErrorCode::EncodingNonCanonical);
            }
            previous = Some(encoded);
        }
        Ok(())
    }

    /// The `ext` block of a signed structure: `u32(len) ‖ entry*`, at most
    /// 16 384 bytes, with the tags this version knows.
    pub fn ext(&mut self, known: &[u16]) -> Result<Tlv, ErrorCode> {
        let entries = self.bytes32(EXT_MAX_LEN)?;
        Tlv::parse(entries, known, EXT_MAX_LEN)
    }

    /// The `ext` of a log entry: an unknown critical tag is kept, not refused
    /// (2b M-4).
    pub fn ext_keeping_critical(&mut self) -> Result<Tlv, ErrorCode> {
        let entries = self.bytes32(EXT_MAX_LEN)?;
        Tlv::parse_keeping_critical(entries, EXT_MAX_LEN)
    }

    /// Bytes left after the last field are `encoding_trailing_bytes`.
    pub fn finish(self) -> Result<(), ErrorCode> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(ErrorCode::EncodingTrailingBytes)
        }
    }
}

/// The re-encoding of a parsed structure must equal the bytes received.
pub fn check_canonical(received: &[u8], reencoded: &[u8]) -> Result<(), ErrorCode> {
    if received == reencoded {
        Ok(())
    } else {
        Err(ErrorCode::EncodingNonCanonical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter64_starts_at_one() {
        let bytes = Writer::new().counter64(7).finish();
        assert_eq!(bytes, 7u64.to_be_bytes());
        assert_eq!(Reader::new(&bytes).counter64(), Ok(7));
        assert_eq!(
            Reader::new(&0u64.to_be_bytes()).counter64(),
            Err(ErrorCode::EncodingNonCanonical)
        );
        assert_eq!(
            Reader::new(&[0; 7]).counter64(),
            Err(ErrorCode::EncodingTruncated)
        );
    }

    /// A structure with one field of every kind, used by the tests and by the
    /// cut-at-every-byte loop.
    #[derive(Debug, PartialEq)]
    struct Example {
        version: u8,
        tag: u16,
        size: u32,
        time: u64,
        generation: u32,
        id: Uuid,
        hash: [u8; 32],
        short: Vec<u8>,
        long: Vec<u8>,
        kind: u8,
        note: Option<u16>,
        members: Vec<Uuid>,
        ext: Tlv,
    }

    fn example() -> Example {
        let mut ext = Tlv::default();
        ext.set(0x0100, b"later".to_vec());
        Example {
            version: 2,
            tag: 0x1234,
            size: 7,
            time: 1_700_000_000,
            generation: 3,
            id: Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef),
            hash: [0x11; 32],
            short: b"abc".to_vec(),
            long: vec![0x22; 300],
            kind: 0x02,
            note: Some(9),
            members: vec![Uuid::from_u128(2), Uuid::from_u128(1), Uuid::from_u128(3)],
            ext,
        }
    }

    fn encode(value: &Example) -> Vec<u8> {
        Writer::new()
            .u8(value.version)
            .u16(value.tag)
            .u32(value.size)
            .u64(value.time)
            .counter(value.generation)
            .uuid(&value.id)
            .fixed(&value.hash)
            .bytes16(&value.short)
            .bytes32(&value.long)
            .u8(value.kind)
            .optional(value.note.as_ref(), |w, note| {
                w.u16(*note);
            })
            .list(&value.members, |w, member| {
                w.uuid(member);
            })
            .ext(&value.ext)
            .finish()
    }

    fn decode(bytes: &[u8]) -> Result<Example, ErrorCode> {
        let mut r = Reader::new(bytes);
        let value = Example {
            version: r.u8()?,
            tag: r.u16()?,
            size: r.u32()?,
            time: r.u64()?,
            generation: r.counter()?,
            id: r.uuid()?,
            hash: r.fixed(32)?.try_into().expect("32"),
            short: r.bytes16(255)?.to_vec(),
            long: r.bytes32(1024)?.to_vec(),
            kind: r.enumeration(&[0x01, 0x02])?,
            note: r.optional(|r| r.u16())?,
            members: r.list(16, |r| r.uuid())?,
            ext: r.ext(&[])?,
        };
        r.finish()?;
        check_canonical(bytes, &encode(&value))?;
        Ok(value)
    }

    fn sorted(mut value: Example) -> Example {
        value.members.sort_by_key(|member| *member.as_bytes());
        value
    }

    #[test]
    fn example_round_trips() {
        let bytes = encode(&example());
        assert_eq!(decode(&bytes), Ok(sorted(example())));
    }

    #[test]
    fn rule_1_integers_are_big_endian_and_counters_refuse_zero() {
        assert_eq!(
            Writer::new().u16(0x0102).u32(0x03040506).u64(7).finish(),
            [1, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0, 0, 0, 7]
        );
        assert_eq!(
            Reader::new(&[0, 0, 0, 0]).counter(),
            Err(ErrorCode::EncodingNonCanonical)
        );
        assert_eq!(Reader::new(&[0, 0, 0, 1]).counter(), Ok(1));
    }

    #[test]
    fn rule_2_uuid_in_rfc_order_and_nil_refused() {
        let id = Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let bytes = Writer::new().uuid(&id).finish();
        assert_eq!(hex::encode(&bytes), "00112233445566778899aabbccddeeff");
        assert_eq!(Reader::new(&bytes).uuid(), Ok(id));
        assert_eq!(
            Reader::new(&[0; 16]).uuid(),
            Err(ErrorCode::EncodingNonCanonical)
        );
    }

    #[test]
    fn rule_3_fixed_fields_have_no_prefix() {
        assert_eq!(Writer::new().fixed(&[9; 32]).finish(), vec![9; 32]);
        assert_eq!(
            Reader::new(&[9; 31]).fixed(32),
            Err(ErrorCode::EncodingTruncated)
        );
    }

    #[test]
    fn rule_4_byte_strings_check_limit_and_rest() {
        assert_eq!(Writer::new().bytes16(b"ab").finish(), [0, 2, b'a', b'b']);
        assert_eq!(
            Writer::new().bytes32(b"ab").finish(),
            [0, 0, 0, 2, b'a', b'b']
        );
        assert_eq!(
            Reader::new(&[0, 3, 1, 2, 3]).bytes16(2),
            Err(ErrorCode::EncodingLengthExceeded)
        );
        assert_eq!(
            Reader::new(&[0, 3, 1, 2]).bytes16(255),
            Err(ErrorCode::EncodingTruncated)
        );
    }

    #[test]
    fn huge_length_is_refused_before_allocation() {
        // Review Focus 4: u32(len) = 0xFFFF_FFFF with 3 bytes left.
        let input = [0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3];
        assert_eq!(
            Reader::new(&input).bytes32(usize::MAX),
            Err(ErrorCode::EncodingTruncated)
        );
        assert_eq!(
            Reader::new(&input).bytes32(1024),
            Err(ErrorCode::EncodingLengthExceeded)
        );
        assert_eq!(
            Reader::new(&input).list(usize::MAX, |r| r.u8()),
            Err(ErrorCode::EncodingTruncated)
        );
        assert_eq!(
            Reader::new(&input).list(16, |r| r.u8()),
            Err(ErrorCode::EncodingLengthExceeded)
        );
    }

    #[test]
    fn rule_6_lists_are_strictly_ascending() {
        let encoded = |items: &[u8]| {
            let mut w = Writer::new();
            w.u32(items.len() as u32);
            for item in items {
                w.u8(*item);
            }
            w.finish()
        };
        assert_eq!(
            Reader::new(&encoded(&[1, 2, 3])).list(8, |r| r.u8()),
            Ok(vec![1, 2, 3])
        );
        assert_eq!(
            Reader::new(&encoded(&[2, 1])).list(8, |r| r.u8()),
            Err(ErrorCode::EncodingNonCanonical)
        );
        assert_eq!(
            Reader::new(&encoded(&[1, 1])).list(8, |r| r.u8()),
            Err(ErrorCode::EncodingNonCanonical)
        );
        assert_eq!(
            Reader::new(&encoded(&[1, 2, 3])).list(2, |r| r.u8()),
            Err(ErrorCode::EncodingLengthExceeded)
        );
        // The writer sorts what it gets.
        assert_eq!(
            Writer::new()
                .list(&[3u8, 1, 2], |w, v| {
                    w.u8(*v);
                })
                .finish(),
            encoded(&[1, 2, 3])
        );
    }

    #[test]
    fn rule_7_enumerations_and_optionals() {
        assert_eq!(
            Reader::new(&[3]).enumeration(&[1, 2]),
            Err(ErrorCode::EncodingUnknownEnum)
        );
        assert_eq!(Reader::new(&[2]).enumeration(&[1, 2]), Ok(2));
        assert_eq!(Reader::new(&[0]).optional(|r| r.u8()), Ok(None));
        assert_eq!(Reader::new(&[1, 7]).optional(|r| r.u8()), Ok(Some(7)));
        assert_eq!(
            Reader::new(&[2, 7]).optional(|r| r.u8()),
            Err(ErrorCode::EncodingNonCanonical)
        );
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let mut bytes = encode(&example());
        bytes.push(0);
        assert_eq!(decode(&bytes), Err(ErrorCode::EncodingTrailingBytes));
    }

    #[test]
    fn unsorted_list_is_not_canonical() {
        // The members encoded in the order given, not sorted.
        let value = example();
        let mut bytes = encode(&Example {
            members: vec![],
            ..example()
        });
        let ext_len = 4 + value.ext.encode().len();
        let tail = bytes.split_off(bytes.len() - ext_len - 4);
        let mut members = Writer::new();
        members.u32(3);
        for member in &value.members {
            members.uuid(member);
        }
        bytes.extend_from_slice(&members.finish());
        bytes.extend_from_slice(&tail[4..]);
        assert_eq!(decode(&bytes), Err(ErrorCode::EncodingNonCanonical));
    }

    #[test]
    fn every_cut_is_an_error_not_a_panic() {
        // Review Focus 3: the example cut at every byte.
        let bytes = encode(&example());
        for len in 0..bytes.len() {
            assert!(decode(&bytes[..len]).is_err(), "cut at {len}");
        }
    }

    #[test]
    fn ext_longer_than_16384_rejected() {
        let mut ext = Tlv::default();
        ext.set(0x0100, vec![0; EXT_MAX_LEN]);
        let bytes = Writer::new().ext(&ext).finish();
        assert_eq!(
            Reader::new(&bytes).ext(&[]),
            Err(ErrorCode::EncodingLengthExceeded)
        );
    }

    /// Rule 6: a repeated key is an error even when the rest of the elements differ.
    #[test]
    fn keyed_list_refuses_a_repeated_key() {
        let read = |bytes: &[u8]| {
            let mut r = Reader::new(bytes);
            let items = r.keyed_list(8, 2, |r| r.fixed(3).map(<[u8]>::to_vec))?;
            r.finish()?;
            Ok::<_, ErrorCode>(items)
        };
        let ascending = [&[0, 0, 0, 2][..], &[1, 1, 9], &[1, 2, 0]].concat();
        assert_eq!(read(&ascending), Ok(vec![vec![1, 1, 9], vec![1, 2, 0]]));
        let same_key = [&[0, 0, 0, 2][..], &[1, 1, 0], &[1, 1, 9]].concat();
        assert_eq!(read(&same_key), Err(ErrorCode::EncodingNonCanonical));
        let unordered = [&[0, 0, 0, 2][..], &[1, 2, 0], &[1, 1, 9]].concat();
        assert_eq!(read(&unordered), Err(ErrorCode::EncodingNonCanonical));
        // The plain list takes the same bytes: only its elements must differ.
        let mut r = Reader::new(&same_key);
        assert!(r.list(8, |r| r.fixed(3).map(<[u8]>::to_vec)).is_ok());

        let mut w = Writer::new();
        w.keyed_list(2, &[[1u8, 2, 0], [1, 1, 9]], |w, e| {
            w.fixed(e);
        });
        assert_eq!(w.finish(), ascending);
    }

    #[test]
    #[should_panic(expected = "a keyed list repeats a key")]
    fn keyed_list_writer_refuses_a_repeated_key() {
        Writer::new().keyed_list(2, &[[1u8, 1, 0], [1, 1, 9]], |w, e| {
            w.fixed(e);
        });
    }
}
