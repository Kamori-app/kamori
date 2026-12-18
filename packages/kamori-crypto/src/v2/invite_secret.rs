//! The invite secret (document 1, «Секрет приглашения»): 32 random bytes,
//! written as a link with the secret in the fragment, a QR of that link, or 24
//! words. Three keys are derived from it under separate labels.
//!
//! ```text
//! https://<web origin>/app#invite-v2=<43 base64url characters, no padding>
//! ```

use std::fmt;

use zeroize::Zeroizing;

use super::error::ErrorCode;
use super::kdf::derive;
use super::sig::SigningKey;
use super::words;
use crate::labels;

const FRAGMENT_PREFIX: &str = "invite-v2=";
const LINK_MARKER: &str = "#invite-v2=";
const ENCODED_LEN: usize = 43;
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding: 32 bytes are 43 characters, the last two bits zero.
fn encode_base64url(bytes: &[u8; 32]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(ENCODED_LEN));
    for c in 0..ENCODED_LEN {
        let value = (0..6).fold(0usize, |acc, b| {
            let bit = c * 6 + b;
            let set = bit < 256 && (bytes[bit / 8] >> (7 - bit % 8)) & 1 == 1;
            (acc << 1) | usize::from(set)
        });
        out.push(char::from(ALPHABET[value]));
    }
    out
}

fn decode_base64url(text: &[u8]) -> Result<Zeroizing<[u8; 32]>, ErrorCode> {
    let malformed = ErrorCode::InviteLinkMalformed;
    if text.len() != ENCODED_LEN {
        return Err(malformed);
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    for (c, ch) in text.iter().enumerate() {
        let value = ALPHABET.iter().position(|a| a == ch).ok_or(malformed)?;
        for b in 0..6 {
            let bit = c * 6 + b;
            let set = (value >> (5 - b)) & 1 == 1;
            match (bit < 256, set) {
                (true, true) => bytes[bit / 8] |= 1 << (7 - bit % 8),
                (false, true) => return Err(malformed),
                _ => {}
            }
        }
    }
    Ok(bytes)
}

/// The 43 characters after `invite-v2=`, as a person pastes them: a base64url
/// character is collected, an invisible character ([`words::is_invisible`]) is
/// skipped, `=`, `+` or `/` is an error, and any other character ends the
/// token; the rest of the input is ignored. A visible break inside the 43
/// characters therefore ends the token early: the link has no checksum, so
/// visible pieces are never joined into a secret nobody sent.
fn read_token(after_marker: &str) -> Result<Zeroizing<[u8; 32]>, ErrorCode> {
    let malformed = ErrorCode::InviteLinkMalformed;
    let mut token = Zeroizing::new([0u8; ENCODED_LEN]);
    let mut len = 0;
    for c in after_marker.chars() {
        if words::is_invisible(c) {
            continue;
        }
        if matches!(c, '=' | '+' | '/') {
            return Err(malformed);
        }
        if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) {
            break;
        }
        if len == ENCODED_LEN {
            return Err(malformed);
        }
        token[len] = c as u8;
        len += 1;
    }
    decode_base64url(&token[..len])
}

pub struct InviteSecret(Zeroizing<[u8; 32]>);

impl InviteSecret {
    pub fn generate() -> InviteSecret {
        let mut bytes = Zeroizing::new([0; 32]);
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes[..]);
        InviteSecret(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> InviteSecret {
        InviteSecret(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `<web_origin>/app#invite-v2=<43 characters>`; a trailing `/` of the
    /// origin is dropped.
    pub fn to_link(&self, web_origin: &str) -> Zeroizing<String> {
        let origin = web_origin.trim_end_matches('/');
        let encoded = encode_base64url(&self.0);
        let mut link = Zeroizing::new(String::with_capacity(
            origin.len() + "/app#".len() + FRAGMENT_PREFIX.len() + ENCODED_LEN,
        ));
        link.push_str(origin);
        link.push_str("/app#");
        link.push_str(FRAGMENT_PREFIX);
        link.push_str(&encoded);
        link
    }

    /// Reads the secret from pasted text that holds the link: everything before
    /// the first `#invite-v2=` is ignored, then [`read_token`] reads the 43
    /// characters and ignores what follows them. No `#invite-v2=` (the secret
    /// in the query, say) is `invite_link_malformed`. The part before the
    /// marker is not checked: the secret proves itself, and callers never
    /// navigate to the string they read.
    pub fn from_link(text: &str) -> Result<InviteSecret, ErrorCode> {
        let (_, after) = text
            .split_once(LINK_MARKER)
            .ok_or(ErrorCode::InviteLinkMalformed)?;
        read_token(after).map(InviteSecret)
    }

    /// Reads the secret from a fragment, with or without the leading `#`;
    /// leading whitespace and invisible characters are dropped.
    pub fn from_fragment(fragment: &str) -> Result<InviteSecret, ErrorCode> {
        let fragment =
            fragment.trim_start_matches(|c: char| c.is_whitespace() || words::is_invisible(c));
        let fragment = fragment.strip_prefix('#').unwrap_or(fragment);
        let after = fragment
            .strip_prefix(FRAGMENT_PREFIX)
            .ok_or(ErrorCode::InviteLinkMalformed)?;
        read_token(after).map(InviteSecret)
    }

    /// The 24-word invite code.
    pub fn to_words(&self) -> Zeroizing<String> {
        words::encode_invite(&self.0)
    }

    pub fn from_words(input: &str) -> Result<InviteSecret, ErrorCode> {
        words::decode_invite(input).map(InviteSecret)
    }

    /// `lookup_id = derive(secret, lookup-id, "")`: what the server sees.
    pub fn lookup_id(&self) -> [u8; 32] {
        *derive(&self.0[..], labels::INVITE_LOOKUP_ID, b"")
    }

    /// `payload_key = derive(secret, payload-key, "")`: XChaCha20-Poly1305 key
    /// of the invite's content.
    pub fn payload_key(&self) -> Zeroizing<[u8; 32]> {
        derive(&self.0[..], labels::INVITE_PAYLOAD_KEY, b"")
    }

    /// The invite's signing key (0x0002) from `derive(secret, signing-seed, "")`.
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_seed(&derive(&self.0[..], labels::INVITE_SIGNING_SEED, b""))
    }
}

impl fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteSecret(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::kdf;

    const ORIGIN: &str = "https://kamori.app";

    fn secret() -> InviteSecret {
        InviteSecret::from_bytes(std::array::from_fn(|i| i as u8))
    }

    fn fragment_chars(link: &str) -> &str {
        link.split_once("#invite-v2=").unwrap().1
    }

    #[test]
    fn link_roundtrip() {
        let link = secret().to_link(ORIGIN).as_str().to_owned();
        assert_eq!(
            link,
            "https://kamori.app/app#invite-v2=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        );
        assert_eq!(fragment_chars(&link).len(), 43);
        assert_eq!(
            InviteSecret::from_link(&link).unwrap().as_bytes(),
            secret().as_bytes()
        );
        for bytes in [[0; 32], [0xFF; 32], [0xFB; 32]] {
            let s = InviteSecret::from_bytes(bytes);
            assert_eq!(
                InviteSecret::from_link(s.to_link(ORIGIN).as_str())
                    .unwrap()
                    .as_bytes(),
                &bytes
            );
        }
        let generated = InviteSecret::generate();
        assert_eq!(
            InviteSecret::from_link(generated.to_link(ORIGIN).as_str())
                .unwrap()
                .as_bytes(),
            generated.as_bytes()
        );
    }

    #[test]
    fn fragment_with_or_without_hash() {
        let link = secret().to_link(ORIGIN).as_str().to_owned();
        let chars = fragment_chars(&link);
        for fragment in [format!("#invite-v2={chars}"), format!("invite-v2={chars}")] {
            assert_eq!(
                InviteSecret::from_fragment(&fragment).unwrap().as_bytes(),
                secret().as_bytes()
            );
        }
        assert_eq!(
            InviteSecret::from_fragment(chars).err(),
            Some(ErrorCode::InviteLinkMalformed)
        );
    }

    #[test]
    fn link_and_words_decode_to_same_secret() {
        let s = secret();
        let from_link = InviteSecret::from_link(s.to_link(ORIGIN).as_str()).unwrap();
        let from_words = InviteSecret::from_words(s.to_words().as_str()).unwrap();
        assert_eq!(from_link.as_bytes(), from_words.as_bytes());
        assert_eq!(from_link.lookup_id(), from_words.lookup_id());
    }

    #[test]
    fn malformed_links_rejected() {
        let link = secret().to_link(ORIGIN).as_str().to_owned();
        let chars = fragment_chars(&link).to_string();
        let base = "https://kamori.app/app#invite-v2=";
        let mut low_bits = chars.clone();
        low_bits.pop();
        low_bits.push('9'); // 61 = 0b111101: low bit set
        let mut second_bit = chars.clone();
        second_bit.pop();
        second_bit.push('6'); // 58 = 0b111010: second-lowest bit set
        let mut bad_char = chars.clone();
        bad_char.replace_range(5..6, "+");
        let mut slash = chars.clone();
        slash.replace_range(5..6, "/");
        let cases = [
            format!("{base}{chars}="),
            format!("{base}{}", &chars[..42]),
            format!("{base}{chars}A"),
            format!("{base}{low_bits}"),
            format!("{base}{second_bit}"),
            format!("{base}{bad_char}"),
            format!("{base}{slash}"),
            format!("{base}{}\n{}", &chars[..20], &chars[20..]),
            format!("{base}{} {}", &chars[..20], &chars[20..]),
            format!("{base}{chars}/"),
            format!("{base}{chars}+x"),
            format!("{base}{chars}-"),
            format!("https://kamori.app/app#{chars}"),
            format!("https://kamori.app/app#invite-v1={chars}"),
            format!("https://kamori.app/app?invite-v2={chars}"),
            "https://kamori.app/app".to_string(),
            String::new(),
        ];
        for case in cases {
            assert_eq!(
                InviteSecret::from_link(&case).err(),
                Some(ErrorCode::InviteLinkMalformed),
                "{case:?}"
            );
        }
    }

    #[test]
    fn link_forgives_surrounding_whitespace() {
        // Review Focus 1.
        let link = secret().to_link(ORIGIN).as_str().to_owned();
        for padded in [
            format!("  {link}\n"),
            format!("\t{link}\r\n"),
            format!("\u{00A0}{link} "),
        ] {
            assert_eq!(
                InviteSecret::from_link(&padded).unwrap().as_bytes(),
                secret().as_bytes(),
                "{padded:?}"
            );
        }
    }

    #[test]
    fn link_tolerates_what_a_paste_carries() {
        // Pre-freeze review M3: text around the link, invisible characters inside.
        let link = secret().to_link(ORIGIN).as_str().to_owned();
        let chars = fragment_chars(&link).to_string();
        let base = "https://kamori.app/app#invite-v2=";
        for pasted in [
            format!("{link} see you there"),
            format!("{link}."),
            format!("<{link}>"),
            format!("({link})"),
            format!("\"{link}\""),
            format!("{link}&utm_source=x"),
            format!(
                "\u{2068}{base}{}\u{200B}{}\u{2069}",
                &chars[..20],
                &chars[20..]
            ),
            format!("Invite #2: {link}"),
            format!("https://kamori.app/app##invite-v2={chars}"),
            format!("{link}\nSee you"),
        ] {
            assert_eq!(
                InviteSecret::from_link(&pasted).unwrap().as_bytes(),
                secret().as_bytes(),
                "{pasted:?}"
            );
        }
        for fragment in [
            format!(" \u{FEFF}#invite-v2={chars}"),
            format!("invite-v2={chars}."),
        ] {
            assert_eq!(
                InviteSecret::from_fragment(&fragment).unwrap().as_bytes(),
                secret().as_bytes(),
                "{fragment:?}"
            );
        }
        assert_eq!(
            InviteSecret::from_fragment(&format!("x#invite-v2={chars}")).err(),
            Some(ErrorCode::InviteLinkMalformed)
        );
    }

    #[test]
    fn three_derivations_differ() {
        let s = secret();
        let lookup = s.lookup_id();
        let payload = *s.payload_key();
        let seed = *kdf::derive(s.as_bytes(), labels::INVITE_SIGNING_SEED, b"");
        assert_eq!(
            lookup,
            *kdf::derive(s.as_bytes(), labels::INVITE_LOOKUP_ID, b"")
        );
        assert_eq!(
            payload,
            *kdf::derive(s.as_bytes(), labels::INVITE_PAYLOAD_KEY, b"")
        );
        assert_eq!(
            s.signing_key().public_key(),
            SigningKey::from_seed(&seed).public_key()
        );
        assert_ne!(lookup, payload);
        assert_ne!(lookup, seed);
        assert_ne!(payload, seed);
    }
}
