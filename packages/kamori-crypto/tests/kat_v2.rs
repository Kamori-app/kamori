//! External known answers for the stage 4 primitives (`vectors/v2/kat`, see its
//! `SOURCES.md`): NIST ACVP ML-KEM-768 and ML-DSA-65, the X-Wing draft vectors
//! and the HPKE-PQ X-Wing / HKDF-SHA256 / ChaCha20-Poly1305 cases of drafts -04
//! and -05. Every vector of `vectors/v2/*.json` is produced by this crate; these
//! are the cases that tie it to the standards.

// ACVP gives ML-KEM and ML-DSA private keys in their expanded form; the
// crates mark those entry points deprecated in favour of seeds.
#![allow(deprecated)]

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

#[derive(Deserialize)]
struct Compact {
    mlkem_keygen: Vec<KemKeyGen>,
    mlkem_encap: Vec<KemEncap>,
    mlkem_decap: Vec<KemDecap>,
    mlkem_ek_check: Vec<KemEkCheck>,
    mlkem_dk_check: Vec<KemDkCheck>,
    mldsa_keygen: Vec<DsaKeyGen>,
    mldsa_siggen: Vec<DsaSigGen>,
    mldsa_sigver: Vec<DsaSigVer>,
    xwing: Vec<XWingCase>,
    hpke: Vec<HpkeCase>,
}
#[derive(Deserialize)]
struct KemKeyGen {
    #[serde(rename = "tcId")]
    id: u32,
    d: String,
    z: String,
    ek: String,
    dk: String,
}
#[derive(Deserialize)]
struct KemEncap {
    #[serde(rename = "tcId")]
    id: u32,
    ek: String,
    m: String,
    c: String,
    k: String,
}
#[derive(Deserialize)]
struct KemDecap {
    #[serde(rename = "tcId")]
    id: u32,
    dk: String,
    c: String,
    k: String,
}
#[derive(Deserialize)]
struct KemEkCheck {
    #[serde(rename = "tcId")]
    id: u32,
    ek: String,
    ok: bool,
}
#[derive(Deserialize)]
struct KemDkCheck {
    #[serde(rename = "tcId")]
    id: u32,
    dk: String,
    ok: bool,
}
#[derive(Deserialize)]
struct DsaKeyGen {
    #[serde(rename = "tcId")]
    id: u32,
    seed: String,
    pk: String,
    sk: String,
}
#[derive(Deserialize)]
struct DsaSigGen {
    #[serde(rename = "tcId")]
    id: u32,
    external: bool,
    sk: String,
    message: String,
    context: String,
    rnd: String,
    signature: String,
}
#[derive(Deserialize)]
struct DsaSigVer {
    #[serde(rename = "tcId")]
    id: u32,
    external: bool,
    pk: String,
    message: String,
    context: String,
    signature: String,
    ok: bool,
}
#[derive(Deserialize)]
struct XWingCase {
    seed: String,
    eseed: String,
    ss: String,
    sk: String,
    pk: String,
    ct: String,
}
#[derive(Deserialize)]
struct HpkeEncryption {
    aad: String,
    ct: String,
    pt: String,
}
#[derive(Deserialize)]
struct HpkeExport {
    exporter_context: String,
    #[serde(rename = "L")]
    len: usize,
    exported_value: String,
}
#[derive(Deserialize)]
struct HpkeCase {
    info: String,
    #[serde(rename = "ikmE")]
    ikm_e: String,
    #[serde(rename = "ikmR")]
    ikm_r: String,
    #[serde(rename = "skRm")]
    sk_rm: String,
    #[serde(rename = "pkRm")]
    pk_rm: String,
    enc: String,
    encryptions: Vec<HpkeEncryption>,
    exports: Vec<HpkeExport>,
}

/// The SHA-256 of `compact.json`, as the last row of `SOURCES.md` records it.
const COMPACT_SHA256: &str = "d183340e5e5e7398390abcb1a3138e1099305dee18be145471868a5ff18258d5";

/// `compact.json` is 2.7 MB on one line and cannot be reviewed as a diff: each
/// test reads it only after its hash matches the recorded one.
fn compact() -> Compact {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/v2/kat");
    let bytes = fs::read(dir.join("compact.json")).expect("kat/compact.json");
    assert_eq!(hex::encode(Sha256::digest(&bytes)), COMPACT_SHA256);
    let sources = fs::read_to_string(dir.join("SOURCES.md")).expect("SOURCES.md");
    assert!(
        sources.contains(&format!(
            "| `compact.json` | derived | `{COMPACT_SHA256}` |"
        )),
        "SOURCES.md records another hash"
    );
    serde_json::from_slice(&bytes).expect("compact.json")
}

/// Collects failures so that one run names every failing case.
#[derive(Default)]
struct Report {
    passed: usize,
    failed: Vec<String>,
}

impl Report {
    fn check(&mut self, group: &str, id: impl core::fmt::Display, ok: bool) {
        if ok {
            self.passed += 1;
        } else {
            self.failed.push(format!("{group} {id}"));
        }
    }

    fn assert(self, expected: usize) {
        assert!(self.failed.is_empty(), "failed: {:?}", self.failed);
        assert_eq!(self.passed, expected, "case count");
    }
}

#[test]
fn ml_kem_768_matches_acvp() {
    use ml_kem::{
        Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding, KeyExport, MlKem768,
    };
    type Dk = DecapsulationKey<MlKem768>;
    type Ek = EncapsulationKey<MlKem768>;
    let c = compact();
    let mut r = Report::default();
    for t in &c.mlkem_keygen {
        let mut seed = h(&t.d);
        seed.extend(h(&t.z));
        let dk = Dk::from_seed(seed.as_slice().try_into().unwrap());
        let ok = dk.encapsulation_key().to_bytes().as_slice() == h(&t.ek).as_slice()
            && dk.to_expanded_bytes().as_slice() == h(&t.dk).as_slice();
        r.check("keygen", t.id, ok);
    }
    for t in &c.mlkem_encap {
        let ek = Ek::new(h(&t.ek).as_slice().try_into().unwrap()).unwrap();
        let (ct, k) = ek.encapsulate_deterministic(h(&t.m).as_slice().try_into().unwrap());
        r.check(
            "encap",
            t.id,
            ct.as_slice() == h(&t.c).as_slice() && k.as_slice() == h(&t.k).as_slice(),
        );
    }
    for t in &c.mlkem_decap {
        let ok = match Dk::from_expanded(h(&t.dk).as_slice().try_into().unwrap()) {
            Ok(dk) => {
                dk.decapsulate(h(&t.c).as_slice().try_into().unwrap())
                    .as_slice()
                    == h(&t.k).as_slice()
            }
            Err(_) => false,
        };
        r.check("decap", t.id, ok);
    }
    for t in &c.mlkem_ek_check {
        let bytes = h(&t.ek);
        let parsed = bytes
            .as_slice()
            .try_into()
            .ok()
            .map(|a| Ek::new(a).is_ok())
            .unwrap_or(false);
        r.check("ek_check", t.id, parsed == t.ok);
    }
    for t in &c.mlkem_dk_check {
        let bytes = h(&t.dk);
        let parsed = bytes
            .as_slice()
            .try_into()
            .ok()
            .map(|a| Dk::from_expanded(a).is_ok())
            .unwrap_or(false);
        r.check("dk_check", t.id, parsed == t.ok);
    }
    r.assert(80);
}

#[test]
fn ml_dsa_65_matches_acvp() {
    use ml_dsa::{ExpandedSigningKey, MlDsa65, Signature, SigningKey, VerifyingKey};
    let c = compact();
    let mut r = Report::default();
    for t in &c.mldsa_keygen {
        let sk = SigningKey::<MlDsa65>::from_seed(h(&t.seed).as_slice().try_into().unwrap());
        let ok = sk.expanded_key().verifying_key().encode().as_slice() == h(&t.pk).as_slice()
            && sk.expanded_key().to_expanded().as_slice() == h(&t.sk).as_slice();
        r.check("keygen", t.id, ok);
    }
    for t in &c.mldsa_siggen {
        let sk =
            ExpandedSigningKey::<MlDsa65>::from_expanded(h(&t.sk).as_slice().try_into().unwrap());
        let msg = h(&t.message);
        let ctx = h(&t.context);
        let pre = [0u8, ctx.len() as u8];
        let parts: Vec<&[u8]> = if t.external {
            vec![&pre, &ctx, &msg]
        } else {
            vec![&msg]
        };
        let sig = sk.sign_internal(&parts, h(&t.rnd).as_slice().try_into().unwrap());
        r.check(
            "siggen",
            t.id,
            sig.encode().as_slice() == h(&t.signature).as_slice(),
        );
    }
    for t in &c.mldsa_sigver {
        let vk = VerifyingKey::<MlDsa65>::decode(h(&t.pk).as_slice().try_into().unwrap());
        let sig_bytes = h(&t.signature);
        let ok = match Signature::<MlDsa65>::try_from(sig_bytes.as_slice()) {
            Ok(sig) => {
                let msg = h(&t.message);
                if t.external {
                    vk.verify_with_context(&msg, &h(&t.context), &sig)
                } else {
                    vk.verify_internal(&msg, &sig)
                }
            }
            Err(_) => false,
        };
        r.check("sigver", t.id, ok == t.ok);
    }
    r.assert(115);
}

#[test]
fn x_wing_matches_the_draft() {
    use x_wing::{Decapsulate, DecapsulationKey, Decapsulator, KeyExport};
    let c = compact();
    let mut r = Report::default();
    for (i, t) in c.xwing.iter().enumerate() {
        let seed: [u8; 32] = h(&t.seed).try_into().unwrap();
        let dk = DecapsulationKey::from(seed);
        let ek = dk.encapsulation_key();
        let (ct, ss) = ek.encapsulate_deterministic(h(&t.eseed).as_slice().try_into().unwrap());
        let ss2 = dk.decapsulate(&ct);
        let ok = dk.as_bytes().as_slice() == h(&t.sk).as_slice()
            && ek.to_bytes().as_slice() == h(&t.pk).as_slice()
            && ct.as_slice() == h(&t.ct).as_slice()
            && ss.as_slice() == h(&t.ss).as_slice()
            && ss2.as_slice() == h(&t.ss).as_slice();
        r.check("xwing", i, ok);
    }
    r.assert(3);
}

/// Returns the case's `ikmE`; X-Wing encapsulation inside HPKE draws exactly 64 bytes.
struct FixedRng(Vec<u8>);

impl hpke::rand_core::TryRng for FixedRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        assert!(dst.len() <= self.0.len(), "rng exhausted");
        let rest = self.0.split_off(dst.len());
        dst.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

impl hpke::rand_core::TryCryptoRng for FixedRng {}

fn hpke_with<K: hpke::Kem>(c: &Compact, r: &mut Report, group: &str) {
    use hpke::{
        Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
        kdf::HkdfSha256,
    };
    for (i, t) in c.hpke.iter().enumerate() {
        let (sk, pk) = K::derive_keypair(&h(&t.ikm_r));
        let mut ok = pk.to_bytes().as_slice() == h(&t.pk_rm).as_slice()
            && sk.to_bytes().as_slice() == h(&t.sk_rm).as_slice();
        let enc = <K as Kem>::EncappedKey::from_bytes(&h(&t.enc)).unwrap();
        let mut rx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, K>(
            &OpModeR::Base,
            &sk,
            &enc,
            &h(&t.info),
        )
        .unwrap();
        for e in &t.encryptions {
            ok &= rx
                .open(&h(&e.ct), &h(&e.aad))
                .map(|pt| pt == h(&e.pt))
                .unwrap_or(false);
        }
        for x in &t.exports {
            let mut out = vec![0u8; x.len];
            rx.export(&h(&x.exporter_context), &mut out).unwrap();
            ok &= out == h(&x.exported_value);
        }
        let mut rng = FixedRng(h(&t.ikm_e));
        let (enc_s, mut tx) = hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, K>(
            &OpModeS::Base,
            &pk,
            &h(&t.info),
            &mut rng,
        )
        .unwrap();
        ok &= enc_s.to_bytes().as_slice() == h(&t.enc).as_slice();
        if let Some(e) = t.encryptions.first() {
            ok &= tx
                .seal(&h(&e.pt), &h(&e.aad))
                .map(|ct| ct == h(&e.ct))
                .unwrap_or(false);
        }
        r.check(group, i, ok);
    }
}

#[test]
fn hpke_x_wing_matches_drafts_04_and_05() {
    let c = compact();
    let mut r = Report::default();
    hpke_with::<hpke::kem::XWing>(&c, &mut r, "xwing");
    // The design's choice: refuses non-contributory encapsulations, and still
    // opens every honest case.
    hpke_with::<hpke::kem::XWingRejectNonContrib>(&c, &mut r, "xwing-reject-non-contrib");
    r.assert(4);
}
