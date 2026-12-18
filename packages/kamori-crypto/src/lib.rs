#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

pub mod account_keys;
mod crypto;
pub mod labels;
pub mod operation_envelope;
pub mod password_policy;
pub mod purpose;
pub mod read_bounds;
pub mod recovery;
pub mod rotation_bounds;
pub mod secret_vault;
pub mod space_metadata;
pub mod v2;

pub use crypto::{
    CipherAlgorithm, CryptoEngine, CryptoError, EncryptedDeviceBootstrap, EncryptedGroupKey,
    EncryptedPayload, Keypair, SymmetricKey,
};

#[cfg(test)]
mod tests;
