//! A software passkey for tests that sign in over the real WebAuthn checks.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, PointConversionForm},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    sign::Signer,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// The same JSON, `length` bytes long.
pub fn padded(mut json: Vec<u8>, length: usize) -> Vec<u8> {
    assert!(json.len() <= length);
    json.resize(length, b' ');
    json
}

/// Minimal software authenticator: fresh ES256 key, discoverable user handle,
/// UV+UP flags, none attestation and real SHA-256/ECDSA assertion signatures.
/// CBOR is deliberately limited to this fixed, documented fixture shape.
pub struct SoftwareAuthenticator {
    key: PKey<Private>,
    pub credential_id: Vec<u8>,
    user_id: Uuid,
    rp_id: String,
    origin: String,
}

impl SoftwareAuthenticator {
    pub fn new(user_id: Uuid, rp_id: &str, origin: &str) -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        Self {
            key: PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap(),
            credential_id: Uuid::new_v4().as_bytes().to_vec(),
            user_id,
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
        }
    }

    fn client_data(&self, challenge: &[u8], kind: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"type": kind, "challenge": URL_SAFE_NO_PAD.encode(challenge), "origin": self.origin, "crossOrigin": false})).unwrap()
    }

    fn auth_data(&self, flags: u8, counter: u32) -> Vec<u8> {
        let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&counter.to_be_bytes());
        data
    }

    pub fn registration(&self, challenge: &[u8]) -> Vec<u8> {
        let ec = self.key.ec_key().unwrap();
        let point = ec
            .public_key()
            .to_bytes(
                ec.group(),
                PointConversionForm::UNCOMPRESSED,
                &mut BigNumContext::new().unwrap(),
            )
            .unwrap();
        // COSE EC2 key: {1:2, 3:-7, -1:1, -2:x, -3:y}.
        let mut cose = hex::decode("a5010203262001215820").unwrap();
        cose.extend_from_slice(&point[1..33]);
        cose.extend_from_slice(&[0x22, 0x58, 0x20]);
        cose.extend_from_slice(&point[33..65]);
        let mut data = self.auth_data(0x45, 0); // UP | UV | AT
        data.extend_from_slice(&[0; 16]); // AAGUID
        data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        data.extend_from_slice(&self.credential_id);
        data.extend_from_slice(&cose);
        // {"fmt":"none", "attStmt":{}, "authData": h'...'}.
        let mut attestation =
            hex::decode("a363666d74646e6f6e656761747453746d74a068617574684461746158").unwrap();
        attestation.push(u8::try_from(data.len()).unwrap());
        attestation.extend_from_slice(&data);
        serde_json::to_vec(&serde_json::json!({"id": URL_SAFE_NO_PAD.encode(&self.credential_id), "rawId": URL_SAFE_NO_PAD.encode(&self.credential_id), "type":"public-key", "response": {"attestationObject": URL_SAFE_NO_PAD.encode(attestation), "clientDataJSON": URL_SAFE_NO_PAD.encode(self.client_data(challenge, "webauthn.create"))}, "clientExtensionResults": {"credProps": {"rk": true}}})).unwrap()
    }

    /// Each assertion of one passkey needs a larger `counter` than the last.
    pub fn assertion(&self, challenge: &[u8], counter: u32) -> Vec<u8> {
        let client_data = self.client_data(challenge, "webauthn.get");
        let data = self.auth_data(0x05, counter); // UP | UV
        let mut signer = Signer::new(MessageDigest::sha256(), &self.key).unwrap();
        signer.update(&data).unwrap();
        signer.update(&Sha256::digest(&client_data)).unwrap();
        let signature = signer.sign_to_vec().unwrap();
        serde_json::to_vec(&serde_json::json!({"id": URL_SAFE_NO_PAD.encode(&self.credential_id), "rawId": URL_SAFE_NO_PAD.encode(&self.credential_id), "type":"public-key", "response": {"authenticatorData": URL_SAFE_NO_PAD.encode(data), "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data), "signature": URL_SAFE_NO_PAD.encode(signature), "userHandle": URL_SAFE_NO_PAD.encode(self.user_id.as_bytes())}, "clientExtensionResults": {}})).unwrap()
    }
}
