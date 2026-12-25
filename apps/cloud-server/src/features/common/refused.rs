//! A decoder whose error keeps no text. Serde writes the value it refuses into
//! the error, a control character as six: a string of 32 MiB where a list
//! belongs would take 200 MiB, for a text that nobody reads. The type of the
//! error is the decoder's, and every value inside meets its visitor through
//! it, so each of serde's traits is wrapped here; all of them only forward,
//! except that a name which is not UTF-8 is replaced, see `Name`.

use std::fmt;

use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor,
};

/// The body does not decode.
#[derive(Debug)]
pub(super) struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("refused")
    }
}

impl std::error::Error for Refused {}

impl de::Error for Refused {
    fn custom<T: fmt::Display>(_text: T) -> Self {
        Refused
    }
}

/// The error of the decoder below, which wants a text.
fn refuse<E: de::Error>(_: Refused) -> E {
    E::custom(Refused)
}

/// Wraps a decoder, and what serde passes to it and gets from it.
pub(super) struct Textless<T>(pub(super) T);

macro_rules! forward_deserializer {
    ($($method:ident($($arg:ident: $type:ty),*))*) => {$(
        fn $method<V: Visitor<'de>>(self, $($arg: $type,)* visitor: V) -> Result<V::Value, Refused> {
            self.0.$method($($arg,)* Textless(visitor)).map_err(|_| Refused)
        }
    )*};
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Textless<D> {
    type Error = Refused;

    forward_deserializer! {
        deserialize_any() deserialize_bool() deserialize_char()
        deserialize_i8() deserialize_i16() deserialize_i32() deserialize_i64() deserialize_i128()
        deserialize_u8() deserialize_u16() deserialize_u32() deserialize_u64() deserialize_u128()
        deserialize_f32() deserialize_f64()
        deserialize_str() deserialize_string() deserialize_bytes() deserialize_byte_buf()
        deserialize_option() deserialize_unit() deserialize_seq() deserialize_map()
        deserialize_ignored_any()
        deserialize_unit_struct(name: &'static str)
        deserialize_newtype_struct(name: &'static str)
        deserialize_tuple(len: usize)
        deserialize_tuple_struct(name: &'static str, len: usize)
        deserialize_struct(name: &'static str, fields: &'static [&'static str])
        deserialize_enum(name: &'static str, variants: &'static [&'static str])
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        self.0
            .deserialize_identifier(Name(Textless(visitor)))
            .map_err(|_| Refused)
    }

    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }
}

/// Takes the name of a field or a variant. For the error, serde's visitors
/// first copy an unknown name out of its bytes, each that is not UTF-8 as
/// three. No name matches such bytes, so a single one stands for them all.
/// Only what the visitors of names take is forwarded; `#[serde(flatten)]`
/// takes more and keeps the bytes, so no request may use it.
struct Name<V>(V);

fn name_or_none(bytes: &[u8]) -> &[u8] {
    if std::str::from_utf8(bytes).is_ok() {
        bytes
    } else {
        &[0xff]
    }
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Name<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.expecting(f)
    }

    fn visit_u64<E: de::Error>(self, index: u64) -> Result<V::Value, E> {
        self.0.visit_u64(index)
    }

    fn visit_str<E: de::Error>(self, name: &str) -> Result<V::Value, E> {
        self.0.visit_str(name)
    }

    fn visit_bytes<E: de::Error>(self, name: &[u8]) -> Result<V::Value, E> {
        self.0.visit_bytes(name_or_none(name))
    }
}

macro_rules! forward_visitor {
    ($($method:ident($type:ty))*) => {$(
        fn $method<E: de::Error>(self, value: $type) -> Result<V::Value, E> {
            self.0.$method(value).map_err(refuse)
        }
    )*};
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Textless<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.expecting(f)
    }

    forward_visitor! {
        visit_bool(bool) visit_char(char)
        visit_i8(i8) visit_i16(i16) visit_i32(i32) visit_i64(i64) visit_i128(i128)
        visit_u8(u8) visit_u16(u16) visit_u32(u32) visit_u64(u64) visit_u128(u128)
        visit_f32(f32) visit_f64(f64)
        visit_str(&str) visit_borrowed_str(&'de str) visit_string(String)
        visit_bytes(&[u8]) visit_borrowed_bytes(&'de [u8]) visit_byte_buf(Vec<u8>)
    }

    fn visit_none<E: de::Error>(self) -> Result<V::Value, E> {
        self.0.visit_none().map_err(refuse)
    }

    fn visit_unit<E: de::Error>(self) -> Result<V::Value, E> {
        self.0.visit_unit().map_err(refuse)
    }

    fn visit_some<D: Deserializer<'de>>(self, value: D) -> Result<V::Value, D::Error> {
        self.0.visit_some(Textless(value)).map_err(refuse)
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, value: D) -> Result<V::Value, D::Error> {
        self.0.visit_newtype_struct(Textless(value)).map_err(refuse)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, items: A) -> Result<V::Value, A::Error> {
        self.0.visit_seq(Textless(items)).map_err(refuse)
    }

    fn visit_map<A: MapAccess<'de>>(self, fields: A) -> Result<V::Value, A::Error> {
        self.0.visit_map(Textless(fields)).map_err(refuse)
    }

    fn visit_enum<A: EnumAccess<'de>>(self, variant: A) -> Result<V::Value, A::Error> {
        self.0.visit_enum(Textless(variant)).map_err(refuse)
    }
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Textless<S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, value: D) -> Result<S::Value, D::Error> {
        self.0.deserialize(Textless(value)).map_err(refuse)
    }
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Textless<A> {
    type Error = Refused;

    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, Refused> {
        self.0
            .next_element_seed(Textless(seed))
            .map_err(|_| Refused)
    }

    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Textless<A> {
    type Error = Refused;

    fn next_key_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, Refused> {
        self.0.next_key_seed(Textless(seed)).map_err(|_| Refused)
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, Refused> {
        self.0.next_value_seed(Textless(seed)).map_err(|_| Refused)
    }

    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

impl<'de, A: EnumAccess<'de>> EnumAccess<'de> for Textless<A> {
    type Error = Refused;
    type Variant = Textless<A::Variant>;

    fn variant_seed<S: DeserializeSeed<'de>>(
        self,
        seed: S,
    ) -> Result<(S::Value, Self::Variant), Refused> {
        let (value, variant) = self.0.variant_seed(Textless(seed)).map_err(|_| Refused)?;
        Ok((value, Textless(variant)))
    }
}

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for Textless<A> {
    type Error = Refused;

    fn unit_variant(self) -> Result<(), Refused> {
        self.0.unit_variant().map_err(|_| Refused)
    }

    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, Refused> {
        self.0
            .newtype_variant_seed(Textless(seed))
            .map_err(|_| Refused)
    }

    forward_deserializer! {
        tuple_variant(len: usize)
        struct_variant(fields: &'static [&'static str])
    }
}
