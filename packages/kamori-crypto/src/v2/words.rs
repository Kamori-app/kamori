//! Codes of 24 English BIP-39 words (document 1, «Код из 24 слов»): the
//! recovery kit (`cs = SHA-256(entropy)[0]`) and the invite code
//! (`cs = SHA-256(secret)[0] XOR 0xA5`). The core computes the checksum itself
//! to tell a typo from a code of the other kind, before any network request.
//!
//! Input, as a person pastes it: the characters of [`is_invisible`] are
//! removed, then a word is a maximal run of ASCII letters in any case and every
//! other character separates (whitespace, digits, punctuation, quotes, other
//! letters). So `1. inner 2. swing`, `inner, swing` and a quoted phrase read
//! the same; prose around the words does not. The list and the checksum
//! validate the result: the rule gives the right 32 bytes or an error.

use bip39::Language;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::error::ErrorCode;

/// The invite checksum differs from the kit's by this constant (non-zero, so no
/// phrase passes both).
const INVITE_CHECKSUM_XOR: u8 = 0xA5;
const WORDS: usize = 24;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Kit,
    Invite,
}

fn checksum(bytes: &[u8; 32], kind: Kind) -> u8 {
    let cs = Sha256::digest(bytes)[0];
    match kind {
        Kind::Kit => cs,
        Kind::Invite => cs ^ INVITE_CHECKSUM_XOR,
    }
}

/// `bytes ‖ cs`, 264 bits, in 24 groups of 11 bits, high bit first.
fn encode(bytes: &[u8; 32], kind: Kind) -> Zeroizing<String> {
    let mut bits = Zeroizing::new([0u8; 33]);
    bits[..32].copy_from_slice(bytes);
    bits[32] = checksum(bytes, kind);
    let list = Language::English.word_list();
    let mut phrase = Zeroizing::new(String::with_capacity(WORDS * (WORD_MAX_LEN + 1)));
    for w in 0..WORDS {
        let index = (0..11).fold(0usize, |acc, b| {
            let bit = w * 11 + b;
            (acc << 1) | usize::from((bits[bit / 8] >> (7 - bit % 8)) & 1)
        });
        if w > 0 {
            phrase.push(' ');
        }
        phrase.push_str(list[index]);
    }
    phrase
}

/// The longest word of the English list.
const WORD_MAX_LEN: usize = 8;

/// Characters a person cannot see, ignored wherever they stand in pasted words
/// or a pasted link: soft hyphen, Arabic letter mark, zero-width and
/// direction marks, bidi embeddings and isolates, word joiner and invisible
/// operators, byte order mark. A fixed list, not a Unicode property, so it does
/// not move with the Unicode version.
pub(super) fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// What the words say, before any meaning: the 32 bytes and the checksum byte,
/// or `None` when the input is not 24 words of the list. A word is collected,
/// lower-cased, in a wiped stack buffer, never in a new string.
fn parse(input: &str) -> Option<Zeroizing<[u8; 33]>> {
    let mut bits = Zeroizing::new([0u8; 33]);
    let mut count = 0;
    let mut word = Zeroizing::new([0u8; WORD_MAX_LEN]);
    let mut len = 0usize;
    let chars = input.chars().filter(|c| !is_invisible(*c));
    for c in chars.chain(std::iter::once(' ')) {
        if c.is_ascii_alphabetic() {
            if len < WORD_MAX_LEN {
                word[len] = c.to_ascii_lowercase() as u8;
            }
            len = len.saturating_add(1);
            continue;
        }
        if len == 0 {
            continue;
        }
        if len > WORD_MAX_LEN || count == WORDS {
            return None;
        }
        let index = Language::English.find_word(std::str::from_utf8(&word[..len]).ok()?)?;
        for b in 0..11 {
            if (index >> (10 - b)) & 1 == 1 {
                let bit = count * 11 + b;
                bits[bit / 8] |= 1 << (7 - bit % 8);
            }
        }
        count += 1;
        len = 0;
    }
    (count == WORDS).then_some(bits)
}

/// The kind whose checksum the words carry, if any.
fn decode(input: &str) -> Result<(Zeroizing<[u8; 32]>, Option<Kind>), ()> {
    let bits = parse(input).ok_or(())?;
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(&bits[..32]);
    let kind = [Kind::Kit, Kind::Invite]
        .into_iter()
        .find(|kind| checksum(&bytes, *kind) == bits[32]);
    Ok((bytes, kind))
}

/// The recovery kit: the same 24 words as `recovery::encode_master_key`.
pub fn encode_kit(mk: &[u8; 32]) -> Zeroizing<String> {
    encode(mk, Kind::Kit)
}

pub fn decode_kit(input: &str) -> Result<Zeroizing<[u8; 32]>, ErrorCode> {
    match decode(input).map_err(|()| ErrorCode::RecoveryKitMalformed)? {
        (mk, Some(Kind::Kit)) => Ok(mk),
        (_, Some(Kind::Invite)) => Err(ErrorCode::RecoveryKitIsInviteCode),
        (_, None) => Err(ErrorCode::RecoveryKitChecksum),
    }
}

/// The invite code.
pub fn encode_invite(secret: &[u8; 32]) -> Zeroizing<String> {
    encode(secret, Kind::Invite)
}

pub fn decode_invite(input: &str) -> Result<Zeroizing<[u8; 32]>, ErrorCode> {
    match decode(input).map_err(|()| ErrorCode::InviteCodeMalformed)? {
        (secret, Some(Kind::Invite)) => Ok(secret),
        (_, Some(Kind::Kit)) => Err(ErrorCode::InviteCodeIsRecoveryKit),
        (_, None) => Err(ErrorCode::InviteCodeChecksum),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counting() -> [u8; 32] {
        std::array::from_fn(|i| i as u8)
    }

    #[test]
    fn a_word_is_ascii_letters_only() {
        assert!(
            Language::English
                .word_list()
                .iter()
                .all(|w| w.len() <= WORD_MAX_LEN && w.bytes().all(|b| b.is_ascii_lowercase()))
        );
        // The Kelvin sign folds to K in Unicode, but here it separates: "EY" is no word.
        let invite = (0..=255u8)
            .map(|b| encode_invite(&[b; 32]))
            .find(|phrase| phrase.contains('k'))
            .expect("a phrase with a k");
        let kelvin = invite.replacen('k', "\u{212A}", 1);
        assert_eq!(decode_invite(&kelvin), Err(ErrorCode::InviteCodeMalformed));
        // A list word of 8 letters with one more letter: refused.
        let (phrase, eight) = (0..=255u8)
            .map(|b| encode_invite(&[b; 32]))
            .find_map(|phrase| {
                let word = phrase
                    .split(' ')
                    .find(|w| w.len() == WORD_MAX_LEN)?
                    .to_owned();
                Some((phrase, word))
            })
            .expect("a phrase with an 8-letter word");
        let long = phrase.replacen(eight.as_str(), &format!("{eight}s"), 1);
        assert_eq!(decode_invite(&long), Err(ErrorCode::InviteCodeMalformed));
    }

    #[test]
    fn invisible_set_is_the_fixed_list() {
        let listed: Vec<char> = ['\u{00AD}', '\u{061C}']
            .into_iter()
            .chain('\u{200B}'..='\u{200F}')
            .chain('\u{202A}'..='\u{202E}')
            .chain('\u{2060}'..='\u{2064}')
            .chain('\u{2066}'..='\u{2069}')
            .chain(['\u{FEFF}'])
            .collect();
        assert_eq!(listed.len(), 22);
        let found: Vec<char> = ('\0'..=char::MAX).filter(|c| is_invisible(*c)).collect();
        assert_eq!(found, listed);
    }

    #[test]
    fn kit_words_equal_existing_encoding() {
        use rand_core::RngCore;
        for _ in 0..200 {
            let mut key = [0; 32];
            rand_core::OsRng.fill_bytes(&mut key);
            assert_eq!(
                *encode_kit(&key),
                crate::recovery::encode_master_key(&key).unwrap()
            );
        }
        let key = counting();
        assert_eq!(
            *encode_kit(&key),
            crate::recovery::encode_master_key(&key).unwrap()
        );
        assert_eq!(*decode_kit(&encode_kit(&key)).unwrap(), key);
        assert_eq!(
            crate::recovery::decode_master_key(&encode_kit(&key)).unwrap(),
            key
        );
    }

    #[test]
    fn invite_checksum_is_bip39_xor_a5() {
        let secret = counting();
        let phrase = encode_invite(&secret);
        let words: Vec<&str> = phrase.split(' ').collect();
        assert_eq!(words.len(), 24);
        // The last word carries the last 3 bits of the secret and the 8 checksum bits.
        let last = Language::English.find_word(words[23]).unwrap();
        let cs = Sha256::digest(secret)[0] ^ 0xA5;
        assert_eq!(last & 0xFF, u16::from(cs));
        assert_eq!(last >> 8, u16::from(secret[31] & 0x07));
        // The first 23 words are the kit's.
        let kit = encode_kit(&secret);
        assert_eq!(
            kit.split(' ').take(23).collect::<Vec<_>>(),
            words[..23].to_vec()
        );
        assert_ne!(kit.split(' ').nth(23), Some(words[23]));
    }

    #[test]
    fn invite_roundtrip() {
        for secret in [[0; 32], counting(), [0xFF; 32]] {
            assert_eq!(*decode_invite(&encode_invite(&secret)).unwrap(), secret);
            assert_eq!(*decode_kit(&encode_kit(&secret)).unwrap(), secret);
        }
    }

    #[test]
    fn kit_as_invite() {
        assert_eq!(
            decode_invite(&encode_kit(&counting())),
            Err(ErrorCode::InviteCodeIsRecoveryKit)
        );
    }

    #[test]
    fn invite_as_kit() {
        assert_eq!(
            decode_kit(&encode_invite(&counting())),
            Err(ErrorCode::RecoveryKitIsInviteCode)
        );
    }

    #[test]
    fn no_phrase_passes_both() {
        use rand_core::RngCore;
        for _ in 0..1000 {
            let mut secret = [0; 32];
            rand_core::OsRng.fill_bytes(&mut secret);
            let invite = encode_invite(&secret);
            let kit = encode_kit(&secret);
            assert_eq!(*decode_invite(&invite).unwrap(), secret);
            assert_eq!(decode_kit(&invite), Err(ErrorCode::RecoveryKitIsInviteCode));
            assert_eq!(*decode_kit(&kit).unwrap(), secret);
            assert_eq!(decode_invite(&kit), Err(ErrorCode::InviteCodeIsRecoveryKit));
        }
    }

    /// Replaces word `index` with the next word of the list.
    fn with_typo(phrase: &str, index: usize) -> String {
        let mut words: Vec<String> = phrase.split(' ').map(String::from).collect();
        let n = Language::English.find_word(&words[index]).unwrap();
        words[index] = Language::English.word_list()[usize::from((n + 1) % 2048)].to_string();
        words.join(" ")
    }

    #[test]
    fn typo_in_one_word() {
        // A typo whose checksum matches neither kind: find one deterministically.
        let secret = counting();
        let (invite_typo, kit_typo) = (0..23)
            .map(|i| {
                (
                    with_typo(&encode_invite(&secret), i),
                    with_typo(&encode_kit(&secret), i),
                )
            })
            .find(|(a, b)| {
                decode_invite(a) == Err(ErrorCode::InviteCodeChecksum)
                    && decode_kit(b) == Err(ErrorCode::RecoveryKitChecksum)
            })
            .expect("a typo that matches neither kind");
        assert_eq!(
            decode_invite(&invite_typo),
            Err(ErrorCode::InviteCodeChecksum)
        );
        assert_eq!(decode_kit(&kit_typo), Err(ErrorCode::RecoveryKitChecksum));
    }

    #[test]
    fn twenty_three_words_and_unknown_word() {
        let invite = encode_invite(&counting());
        let short: Vec<&str> = invite.split(' ').take(23).collect();
        assert_eq!(
            decode_invite(&short.join(" ")),
            Err(ErrorCode::InviteCodeMalformed)
        );
        let long = format!("{} abandon", invite.as_str());
        assert_eq!(decode_invite(&long), Err(ErrorCode::InviteCodeMalformed));
        let unknown = invite.replacen(invite.split(' ').next().unwrap(), "kamori", 1);
        assert_eq!(decode_invite(&unknown), Err(ErrorCode::InviteCodeMalformed));
        assert_eq!(decode_invite(""), Err(ErrorCode::InviteCodeMalformed));
        let kit = encode_kit(&counting());
        let short: Vec<&str> = kit.split(' ').take(23).collect();
        assert_eq!(
            decode_kit(&short.join(" ")),
            Err(ErrorCode::RecoveryKitMalformed)
        );
    }

    #[test]
    fn input_takes_runs_of_ascii_letters() {
        // Review Focus 1 and the pre-freeze review (M3, N1): what a person pastes.
        let secret = counting();
        let invite = encode_invite(&secret);
        let words: Vec<&str> = invite.split(' ').collect();
        let numbered: Vec<String> = words
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}. {w}", i + 1))
            .collect();
        let mut zero_width_inside = words.clone().join(" ");
        zero_width_inside.insert(2, '\u{200B}');
        let variants = [
            invite.to_uppercase(),
            format!("  \t{}\n ", invite.as_str()),
            words.join("\n"),
            words.join("\t"),
            words.join("\u{00A0}"),
            words.join(" \r\n  "),
            numbered.join(" "),
            numbered.join("\n"),
            words.join(","),
            words.join(", "),
            words.join("-"),
            format!("\"{}\".", invite.as_str()),
            format!("\u{FEFF}{}", invite.as_str()),
            format!("\u{2068}{}\u{2069}", invite.as_str()),
            zero_width_inside,
        ];
        for variant in variants {
            assert_eq!(*decode_invite(&variant).unwrap(), secret, "{variant:?}");
        }
        let cyrillic = invite.replacen('a', "\u{0430}", 1);
        for refused in [
            format!("My code is {}", invite.as_str()),
            words.join("\u{200B}"),
            words.concat(),
            cyrillic,
        ] {
            assert_eq!(
                decode_invite(&refused),
                Err(ErrorCode::InviteCodeMalformed),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn kit_file_lines_paste_back() {
        // The recovery kit file and the sign-up page write `1. word` … `24. word`.
        let key = counting();
        let kit = encode_kit(&key);
        let lines: Vec<String> = kit
            .split(' ')
            .enumerate()
            .map(|(i, w)| format!("{}. {w}", i + 1))
            .collect();
        assert_eq!(*decode_kit(&lines.join("\n")).unwrap(), key);
        assert_eq!(
            decode_kit(&format!("Recovery words:\n{}", lines.join("\n"))),
            Err(ErrorCode::RecoveryKitMalformed)
        );
    }
}
