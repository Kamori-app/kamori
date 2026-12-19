//! The v2 log of stage 4 (document 2a): one signed chain per device segment,
//! the membership manifest and the checkpoint as entries of those chains.
//! Nothing outside the vector runner uses it until the formats freeze.

pub mod bounds;
pub mod checkpoint;
pub mod entry;
pub mod manifest;
#[cfg(any(test, feature = "vectors"))]
pub mod testkit;
pub mod transition;
