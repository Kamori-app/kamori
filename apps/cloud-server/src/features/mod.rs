//! Feature-oriented module tree.

pub mod admin;
pub mod auth;
pub mod cas;
pub mod common;
pub mod devices;
pub mod health;
pub mod invites;
#[cfg(feature = "log-v2")]
pub(crate) mod log_v2;
pub mod operations;
pub mod ownership;
pub mod spaces;
pub mod users;
pub mod workspaces;
