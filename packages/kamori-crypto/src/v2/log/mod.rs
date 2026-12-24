//! The v2 log of stage 4 (document 2a): one signed chain per device segment,
//! the membership manifest and the checkpoint as entries of those chains.
//! Nothing outside the vector runner uses it until the formats freeze.

pub mod base;
pub mod bounds;
pub mod checkpoint;
pub mod client;
mod covered;
pub mod entry;
mod grant;
mod keys;
pub mod manifest;
pub mod p08;
pub mod pins;
pub mod rebase;
pub mod rights;
#[cfg(feature = "log-server")]
pub mod server;
pub mod state;
#[cfg(any(test, feature = "vectors"))]
pub mod testkit;
pub mod transition;
