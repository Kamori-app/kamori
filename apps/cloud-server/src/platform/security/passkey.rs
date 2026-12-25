//! Passkey authentication helpers backed by Valkey state storage.

use crate::platform::config::Config;
use crate::platform::state_store::{StateStore, StateStoreError};
use anyhow::{Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::Sha512;
use std::sync::Arc;
use std::time::Duration;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    AuthenticationResult, DiscoverableAuthentication, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential, Webauthn,
    WebauthnBuilder,
};

/// The longest response of an authenticator, as JSON, that is parsed. Without
/// attestation, which is all this server asks for, a response usually takes less
/// than two kilobytes. One that comes with a statement nobody asked for, signed with
/// ML-DSA-87 through a chain of four such certificates, still fits
/// (`the_largest_responses_are_parsed`).
pub(crate) const CREDENTIAL_MAX_BYTES: usize = 64 * 1024;

/// Parses the response of an authenticator; `None` if it is too long or not
/// one. The error of `serde_json` would quote the text it refuses, so a long one
/// must not get that far.
pub(crate) fn parse_credential<T: DeserializeOwned>(json: &[u8]) -> Option<T> {
    if json.len() > CREDENTIAL_MAX_BYTES {
        return None;
    }
    serde_json::from_slice(json).ok()
}

/// In-memory passkey service state using Valkey for challenge storage.
#[derive(Clone)]
pub struct PasskeyService {
    webauthn: Webauthn,
    state_store: Arc<dyn StateStore>,
    challenge_ttl: Duration,
}

/// Envelope for passkey challenge and options.
#[derive(Debug, Clone)]
pub struct PasskeyChallenge {
    /// Raw challenge bytes.
    pub challenge: Vec<u8>,
    /// Serialized PublicKeyCredentialRequestOptions.
    pub public_key_credential_request_options: Vec<u8>,
}

/// Envelope for passkey registration challenge and options.
#[derive(Debug, Clone)]
pub struct PasskeyRegistrationChallenge {
    /// Raw challenge bytes.
    pub challenge: Vec<u8>,
    /// Serialized PublicKeyCredentialCreationOptions.
    pub public_key_credential_creation_options: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
struct UserPasskeyRegistrationState {
    user_id: Uuid,
    registration: PasskeyRegistration,
}

impl PasskeyService {
    /// Builds a passkey service instance using Valkey state storage.
    pub fn new(config: &Config, state_store: Arc<dyn StateStore>) -> Result<Self> {
        let webauthn = build_webauthn(
            &config.webauthn_rp_id,
            &config.webauthn_rp_origin,
            &config.webauthn_rp_name,
        )?;
        Ok(Self {
            webauthn,
            state_store,
            challenge_ttl: Duration::from_secs(config.valkey_ttl_seconds),
        })
    }

    /// Builds the separate operator WebAuthn verifier with an exact admin origin.
    pub fn new_admin(config: &Config, state_store: Arc<dyn StateStore>) -> Result<Self> {
        let webauthn = build_webauthn(
            &config.webauthn_rp_id,
            &config.admin_webauthn_rp_origin,
            &config.admin_webauthn_rp_name,
        )?;
        Ok(Self {
            webauthn,
            state_store,
            challenge_ttl: Duration::from_secs(config.valkey_ttl_seconds),
        })
    }

    /// Returns the underlying Webauthn instance.
    pub fn webauthn(&self) -> &Webauthn {
        &self.webauthn
    }

    /// Starts passkey registration and stores state under `flow_id`.
    pub async fn start_registration(
        &self,
        flow_id: Uuid,
        user_id: Uuid,
        username: &str,
        display_name: &str,
    ) -> Result<PasskeyRegistrationChallenge> {
        let (creation_options, state) = self
            .webauthn
            .start_passkey_registration(user_id, username, display_name, None)
            .map_err(|e| anyhow!("passkey registration start failed: {e:?}"))?;

        // `webauthn-rs` intentionally treats its generic `Passkey` flow as
        // passwordless, but not necessarily usernameless: it emits
        // `residentKey: "discouraged"`. Kamori's login flow has no username
        // input and therefore can only work with a discoverable credential.
        // Keep the library's audited registration state and verification, but
        // make that product requirement explicit in the browser options. A
        // conforming client must fail creation when it cannot store one.
        let mut creation_options_value = serde_json::to_value(&creation_options.public_key)
            .map_err(|e| anyhow!("serialize passkey creation options: {e}"))?;
        require_discoverable_credential(&mut creation_options_value)?;

        let state_bytes = serde_json::to_vec(&UserPasskeyRegistrationState {
            user_id,
            registration: state,
        })
        .map_err(|e| anyhow!("serialize passkey state: {e}"))?;
        let key = registration_flow_key(flow_id);
        self.state_store
            .put(&key, &state_bytes, self.challenge_ttl)
            .await
            .map_err(map_store_error)?;

        // The API field is explicitly a PublicKeyCredentialCreationOptions
        // payload. `webauthn-rs` wraps it in CredentialCreationOptions as
        // `{ "publicKey": ... }` for direct browser use, so serialize the
        // inner value here and keep the transport contract unambiguous.
        let creation_options_bytes = serde_json::to_vec(&creation_options_value)
            .map_err(|e| anyhow!("serialize passkey creation options: {e}"))?;
        let challenge = extract_challenge_from_json(&creation_options_bytes)?;

        Ok(PasskeyRegistrationChallenge {
            challenge,
            public_key_credential_creation_options: creation_options_bytes,
        })
    }

    /// Finishes passkey registration by `flow_id`.
    pub async fn finish_registration(
        &self,
        flow_id: Uuid,
        expected_user_id: Uuid,
        credential: RegisterPublicKeyCredential,
    ) -> Result<Passkey> {
        let key = registration_flow_key(flow_id);
        let state_bytes = self
            .state_store
            .take(&key)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| anyhow!("missing passkey registration state"))?;

        let state: UserPasskeyRegistrationState = serde_json::from_slice(&state_bytes)
            .map_err(|e| anyhow!("deserialize passkey state: {e}"))?;
        if state.user_id != expected_user_id {
            anyhow::bail!("passkey registration account mismatch");
        }

        self.webauthn
            .finish_passkey_registration(&credential, &state.registration)
            .map_err(|e| anyhow!("passkey registration finish failed: {e:?}"))
    }

    /// Starts username-less discoverable passkey authentication and stores state under `flow_id`.
    pub async fn start_discoverable_authentication(
        &self,
        flow_id: Uuid,
    ) -> Result<PasskeyChallenge> {
        let (request_options, state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(|e| anyhow!("passkey discoverable login start failed: {e:?}"))?;

        let state_bytes =
            serde_json::to_vec(&state).map_err(|e| anyhow!("serialize passkey state: {e}"))?;
        let key = discoverable_authentication_key(flow_id);
        self.state_store
            .put(&key, &state_bytes, self.challenge_ttl)
            .await
            .map_err(map_store_error)?;

        let request_options_bytes = serde_json::to_vec(&request_options.public_key)
            .map_err(|e| anyhow!("serialize passkey request options: {e}"))?;
        let challenge = extract_challenge_from_json(&request_options_bytes)?;

        Ok(PasskeyChallenge {
            challenge,
            public_key_credential_request_options: request_options_bytes,
        })
    }

    /// Finishes username-less discoverable passkey authentication.
    ///
    /// The caller looks up the stored `passkey` by the credential ID the
    /// client presented; the verifier rejects the response unless that ID
    /// matches the passkey's own.
    pub async fn finish_discoverable_authentication(
        &self,
        flow_id: Uuid,
        credential: PublicKeyCredential,
        passkey: &Passkey,
    ) -> Result<AuthenticationResult> {
        let key = discoverable_authentication_key(flow_id);
        let state_bytes = self
            .state_store
            .take(&key)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| anyhow!("missing passkey discoverable authentication state"))?;

        let state: DiscoverableAuthentication = serde_json::from_slice(&state_bytes)
            .map_err(|e| anyhow!("deserialize passkey state: {e}"))?;

        self.webauthn
            .finish_discoverable_authentication_v2(&credential, state, passkey)
            .map_err(|e| anyhow!("passkey discoverable login finish failed: {e:?}"))
    }

    /// Starts operator passkey registration without choosing a provider or attachment.
    pub async fn start_operator_passkey_registration(
        &self,
        flow_id: Uuid,
        user_id: Uuid,
        username: &str,
        existing_passkeys: &[Passkey],
    ) -> Result<PasskeyRegistrationChallenge> {
        let excluded_credentials = (!existing_passkeys.is_empty()).then(|| {
            existing_passkeys
                .iter()
                .map(|passkey| passkey.cred_id().clone())
                .collect()
        });
        let (creation_options, state) = self
            .webauthn
            .start_passkey_registration(user_id, username, username, excluded_credentials)
            .map_err(|error| anyhow!("operator passkey registration start failed: {error:?}"))?;
        self.state_store
            .put(
                &operator_passkey_registration_flow_key(flow_id),
                &serde_json::to_vec(&UserPasskeyRegistrationState {
                    user_id,
                    registration: state,
                })?,
                self.challenge_ttl,
            )
            .await
            .map_err(map_store_error)?;
        let options = serde_json::to_vec(&creation_options.public_key)?;
        Ok(PasskeyRegistrationChallenge {
            challenge: extract_challenge_from_json(&options)?,
            public_key_credential_creation_options: options,
        })
    }

    /// Completes an operator passkey registration flow bound to its operator.
    pub async fn finish_operator_passkey_registration(
        &self,
        flow_id: Uuid,
        expected_user_id: Uuid,
        credential: RegisterPublicKeyCredential,
    ) -> Result<Passkey> {
        let key = operator_passkey_registration_flow_key(flow_id);
        let state = self
            .state_store
            .take(&key)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| anyhow!("missing operator passkey registration state"))?;
        let state: UserPasskeyRegistrationState = serde_json::from_slice(&state)?;
        anyhow::ensure!(
            state.user_id == expected_user_id,
            "operator passkey registration account mismatch"
        );
        self.webauthn
            .finish_passkey_registration(&credential, &state.registration)
            .map_err(anyhow::Error::new)
    }

    /// Starts authentication against an explicit set of operator passkeys.
    pub async fn start_operator_passkey_authentication(
        &self,
        flow_id: Uuid,
        passkeys: &[Passkey],
    ) -> Result<PasskeyChallenge> {
        let (request_options, state) = self
            .webauthn
            .start_passkey_authentication(passkeys)
            .map_err(|error| anyhow!("operator passkey authentication start failed: {error:?}"))?;
        self.state_store
            .put(
                &operator_passkey_authentication_flow_key(flow_id),
                &serde_json::to_vec(&state)?,
                self.challenge_ttl,
            )
            .await
            .map_err(map_store_error)?;
        let mut options = request_options.public_key;
        // Only some providers make the library keep the transports. A decoy
        // passkey has none, so they would tell that the operator exists.
        for passkey in &mut options.allow_credentials {
            passkey.transports = None;
        }
        let options = serde_json::to_vec(&options)?;
        Ok(PasskeyChallenge {
            challenge: extract_challenge_from_json(&options)?,
            public_key_credential_request_options: options,
        })
    }

    /// Completes an operator passkey authentication flow.
    pub async fn finish_operator_passkey_authentication(
        &self,
        flow_id: Uuid,
        credential: PublicKeyCredential,
    ) -> Result<AuthenticationResult> {
        let key = operator_passkey_authentication_flow_key(flow_id);
        let state = self
            .state_store
            .take(&key)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| anyhow!("missing operator passkey authentication state"))?;
        let state: PasskeyAuthentication = serde_json::from_slice(&state)?;
        self.webauthn
            .finish_passkey_authentication(&credential, &state)
            .map_err(|error| anyhow!("operator passkey authentication failed: {error:?}"))
    }
}

/// Builds a Webauthn instance from configuration.
pub fn build_webauthn(rp_id: &str, rp_origin: &str, rp_name: &str) -> Result<Webauthn> {
    let url =
        Url::parse(rp_origin).map_err(|e| anyhow!("failed to parse webauthn rp origin :{e:?}"))?;
    WebauthnBuilder::new(rp_id, &url)?
        .rp_name(rp_name)
        .build()
        .map_err(|e| anyhow!("failed to build webauthn: {e:?}"))
}

/// Serializes a passkey into bytes.
pub fn encode_passkey(passkey: &Passkey) -> Result<Vec<u8>> {
    serde_json::to_vec(passkey).map_err(|e| anyhow!("serialize passkey: {e}"))
}

/// Deserializes a passkey from bytes.
pub fn decode_passkey(bytes: &[u8]) -> Result<Passkey> {
    serde_json::from_slice(bytes).map_err(|e| anyhow!("deserialize passkey: {e}"))
}

/// The public key of every decoy passkey. Nobody has its private key: x is the
/// SHA-256 of `kamori decoy operator passkey 1`, not a multiple anyone computed.
const DECOY_PUBLIC_KEY: (&str, &str) = (
    "KByHso0WgUZ0Li1S9iLs6YVDp0gz74W3JaRRC67zDQA",
    "5niJNHmx7nKnW0iROIdDyZIvtkTSnPCr3cNa70CyP-Q",
);

/// Lengths of the passkey ids that common authenticators make.
const DECOY_ID_BYTES: [usize; 5] = [16, 20, 32, 48, 64];

/// Passkeys to offer for a name that is no operator's, so that the start of a
/// sign-in does not tell which names are. They follow from the name and
/// `secret`: a second request gets the same ones, and only the server can tell
/// them from real ones.
pub fn decoy_passkeys(secret: &[u8; 32], username: &str) -> Result<Vec<Passkey>> {
    let derive = |index: u8| -> [u8; 64] {
        let mut mac =
            Hmac::<Sha512>::new_from_slice(secret).expect("HMAC takes a key of any length");
        mac.update(b"kamori.admin.decoy-passkey.v1\0");
        mac.update(&[index]);
        mac.update(username.as_bytes());
        mac.finalize().into_bytes().into()
    };
    let form = derive(0);
    (1..=1 + form[0] % 2)
        .map(|index| {
            let [length, uuid, synced] = [0, 1, 2].map(|at| form[usize::from(index) * 3 + at]);
            let mut id = derive(index).to_vec();
            id.truncate(DECOY_ID_BYTES[usize::from(length) % DECOY_ID_BYTES.len()]);
            // Some password managers use a random UUID, others 16 random bytes.
            if id.len() == 16 && uuid % 2 == 0 {
                id[6] = id[6] & 0x0f | 0x40;
                id[8] = id[8] & 0x3f | 0x80;
            }
            let synced = synced % 2 == 0;
            let (x, y) = DECOY_PUBLIC_KEY;
            serde_json::from_value(json!({ "cred": {
                "cred_id": URL_SAFE_NO_PAD.encode(id),
                "cred": {
                    "type_": "ES256",
                    "key": { "EC_EC2": { "curve": "SECP256R1", "x": x, "y": y } },
                },
                "counter": 0,
                "transports": null,
                "user_verified": true,
                "backup_eligible": synced,
                "backup_state": synced,
                "registration_policy": "required",
                "extensions": {},
                "attestation": { "data": "None", "metadata": "None" },
                "attestation_format": "none",
            }}))
            .map_err(|e| anyhow!("build decoy passkey: {e}"))
        })
        .collect()
}

/// Extracts challenge bytes from serialized options.
fn extract_challenge_from_json(bytes: &[u8]) -> Result<Vec<u8>> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| anyhow!("deserialize passkey options: {e}"))?;

    let challenge_value = value
        .get("challenge")
        .or_else(|| value.get("publicKey").and_then(|v| v.get("challenge")))
        .or_else(|| value.get("public_key").and_then(|v| v.get("challenge")))
        .ok_or_else(|| anyhow!("missing challenge in passkey options"))?;

    match challenge_value {
        Value::String(s) => {
            let decoded = URL_SAFE_NO_PAD
                .decode(s.as_bytes())
                .or_else(|_| URL_SAFE.decode(s.as_bytes()))
                .map_err(|e| anyhow!("decode passkey challenge: {e}"))?;
            Ok(decoded)
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let v = item
                    .as_u64()
                    .ok_or_else(|| anyhow!("invalid challenge byte"))?;
                if v > 255 {
                    return Err(anyhow!("invalid challenge byte"));
                }
                out.push(v as u8);
            }
            Ok(out)
        }
        Value::Object(map) => {
            if let Some(Value::Array(items)) = map.get("data") {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let v = item
                        .as_u64()
                        .ok_or_else(|| anyhow!("invalid challenge byte"))?;
                    if v > 255 {
                        return Err(anyhow!("invalid challenge byte"));
                    }
                    out.push(v as u8);
                }
                Ok(out)
            } else {
                Err(anyhow!("unsupported challenge format"))
            }
        }
        _ => Err(anyhow!("unsupported challenge format")),
    }
}

/// Makes the browser create a client-side discoverable credential.
///
/// The safe `webauthn-rs` passkey API does not expose a non-attested resident
/// registration variant. Changing these two standard creation-option fields is
/// intentionally limited to Kamori's user passkeys; operator credentials keep
/// the library defaults because their login flow supplies `allowCredentials`.
fn require_discoverable_credential(options: &mut Value) -> Result<()> {
    let selection = options
        .get_mut("authenticatorSelection")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| anyhow!("passkey creation options omit authenticatorSelection"))?;
    selection.insert("residentKey".into(), Value::String("required".into()));
    selection.insert("requireResidentKey".into(), Value::Bool(true));
    Ok(())
}

/// Key used for discoverable authentication state storage.
fn discoverable_authentication_key(flow_id: Uuid) -> String {
    format!("passkey:auth:flow:{flow_id}")
}

/// Key used for registration state storage.
fn registration_flow_key(flow_id: Uuid) -> String {
    format!("passkey:reg:flow:{flow_id}")
}

fn operator_passkey_registration_flow_key(flow_id: Uuid) -> String {
    format!("admin:passkey:reg:{flow_id}")
}

fn operator_passkey_authentication_flow_key(flow_id: Uuid) -> String {
    format!("admin:passkey:auth:{flow_id}")
}

/// Maps store errors into anyhow.
fn map_store_error(err: StateStoreError) -> anyhow::Error {
    anyhow!("state store error: {err}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WebAuthn allows an id of 1023 bytes and sets no limit to the rest.
    #[test]
    fn the_largest_responses_are_parsed() {
        const ID: usize = 1023;
        const KEY: usize = 2592; // ML-DSA-87
        const SIGNATURE: usize = 4627;
        const CERTIFICATE: usize = KEY + SIGNATURE + 1024;
        const AUTHENTICATOR_DATA: usize = 37 + 18 + ID + KEY + 512; // with extensions
        let base64 = |length: usize| URL_SAFE_NO_PAD.encode(vec![0xa5; length]);
        let extensions = json!({
            "credProps": { "rk": true },
            "prf": { "enabled": true, "results": { "first": base64(32), "second": base64(32) } },
            "largeBlob": { "supported": true },
        });
        let registration = json!({
            "id": base64(ID),
            "rawId": base64(ID),
            "type": "public-key",
            "response": {
                "attestationObject": base64(AUTHENTICATOR_DATA + SIGNATURE + 4 * CERTIFICATE),
                "clientDataJSON": base64(1024),
                "transports": ["ble", "hybrid", "internal", "nfc", "usb"],
            },
            "clientExtensionResults": extensions,
        });
        let registration = serde_json::to_vec(&registration).unwrap();
        assert!(registration.len() > 50_000, "{}", registration.len());
        assert!(parse_credential::<RegisterPublicKeyCredential>(&registration).is_some());

        let assertion = json!({
            "id": base64(ID),
            "rawId": base64(ID),
            "type": "public-key",
            "response": {
                "authenticatorData": base64(37 + 512),
                "clientDataJSON": base64(1024),
                "signature": base64(SIGNATURE),
                "userHandle": base64(64),
            },
            "clientExtensionResults": {},
        });
        let assertion = serde_json::to_vec(&assertion).unwrap();
        assert!(parse_credential::<PublicKeyCredential>(&assertion).is_some());
    }

    #[test]
    fn passkey_registration_requires_verification_without_choosing_authenticator() {
        let webauthn = build_webauthn(
            "admin.example.test",
            "https://admin.example.test",
            "Example operator console",
        )
        .expect("build WebAuthn verifier");
        let (options, _) = webauthn
            .start_passkey_registration(Uuid::new_v4(), "operator", "Operator", None)
            .expect("start passkey registration");
        let options = serde_json::to_value(options.public_key).expect("serialize options");

        assert_eq!(
            options.get("attestation"),
            Some(&Value::String("none".into()))
        );
        assert_eq!(
            options.pointer("/authenticatorSelection/userVerification"),
            Some(&Value::String("required".into()))
        );
        assert!(
            options
                .pointer("/authenticatorSelection/authenticatorAttachment")
                .is_none(),
            "the relying party must not choose a platform or cross-platform authenticator"
        );
    }

    #[test]
    fn user_passkey_registration_requires_a_discoverable_credential() {
        let webauthn = build_webauthn(
            "app.example.test",
            "https://app.example.test",
            "Example application",
        )
        .expect("build WebAuthn verifier");
        let (options, _) = webauthn
            .start_passkey_registration(Uuid::new_v4(), "alice", "Alice", None)
            .expect("start passkey registration");
        let mut options =
            serde_json::to_value(options.public_key).expect("serialize creation options");

        require_discoverable_credential(&mut options).expect("require discoverable credential");

        assert_eq!(
            options.pointer("/authenticatorSelection/residentKey"),
            Some(&Value::String("required".into()))
        );
        assert_eq!(
            options.pointer("/authenticatorSelection/requireResidentKey"),
            Some(&Value::Bool(true))
        );
    }

    #[test]
    fn decoy_passkeys_depend_on_the_name_and_the_secret_and_vary_in_form() {
        let ids = |secret: u8, name: &str| -> Vec<Vec<u8>> {
            decoy_passkeys(&[secret; 32], name)
                .expect("decoy passkeys")
                .iter()
                .map(|passkey| passkey.cred_id().clone())
                .collect()
        };
        assert_eq!(ids(7, "alice"), ids(7, "alice"));
        assert_ne!(ids(7, "alice"), ids(8, "alice"));

        let names: Vec<_> = (0..200)
            .map(|name| ids(7, &format!("operator-{name}")))
            .collect();
        let forms: std::collections::BTreeSet<_> = names
            .iter()
            .flat_map(|ids| ids.iter().map(|id| (ids.len(), id.len())))
            .collect();
        let every_form = [1, 2].map(|keys| DECOY_ID_BYTES.map(|bytes| (keys, bytes)));
        assert_eq!(forms, every_form.into_iter().flatten().collect());
        let ids: std::collections::BTreeSet<_> = names.iter().flatten().collect();
        assert_eq!(ids.len(), names.iter().map(Vec::len).sum::<usize>());
    }

    #[test]
    fn nobody_has_the_private_key_of_a_decoy_passkey() {
        use openssl::{bn::BigNum, ec::EcGroup, ec::EcKey, nid::Nid};
        use sha2::{Digest, Sha256};

        let [x, y] = [DECOY_PUBLIC_KEY.0, DECOY_PUBLIC_KEY.1]
            .map(|coordinate| URL_SAFE_NO_PAD.decode(coordinate).expect("coordinate"));
        assert_eq!(
            x,
            Sha256::digest(b"kamori decoy operator passkey 1").to_vec()
        );
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let [x, y] = [x, y].map(|coordinate| BigNum::from_slice(&coordinate).unwrap());
        EcKey::from_public_key_affine_coordinates(&group, &x, &y).expect("a point of the curve");
    }

    #[test]
    fn extract_challenge_from_json_accepts_base64url() {
        let challenge = URL_SAFE_NO_PAD.encode(b"test");
        let json = format!(r#"{{"challenge":"{}"}}"#, challenge);
        let bytes = extract_challenge_from_json(json.as_bytes()).expect("extract");
        assert_eq!(bytes, b"test");
    }

    #[test]
    fn extract_challenge_from_json_accepts_array() {
        let json = r#"{"challenge":[1,2,3]}"#;
        let bytes = extract_challenge_from_json(json.as_bytes()).expect("extract");
        assert_eq!(bytes, vec![1, 2, 3]);
    }
}
