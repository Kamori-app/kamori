#![allow(clippy::result_large_err)]

#[cfg(all(feature = "frb", not(frb_expand)))]
mod frb_generated;

pub use kamori_crypto::{
    CipherAlgorithm, CryptoEngine, CryptoError, EncryptedDeviceBootstrap, EncryptedGroupKey,
    EncryptedPayload, Keypair, SymmetricKey, account_keys, operation_envelope, read_bounds,
    recovery, rotation_bounds, secret_vault, space_metadata,
};
pub use kamori_pim as pim;
// The bindings keep their `crate::local_bridge_runner` and `crate::native_http` paths.
#[cfg(any(feature = "frb", feature = "web-runner"))]
pub use kamori_engine as local_bridge_runner;
#[cfg(feature = "frb")]
pub use kamori_engine::native_http;

#[cfg(feature = "wasm")]
mod wasm_bindings;

#[cfg(feature = "web-runner")]
mod web_api;

#[cfg(feature = "frb")]
#[flutter_rust_bridge::frb]
mod frb_api {
    include!("frb_api.rs");
}
