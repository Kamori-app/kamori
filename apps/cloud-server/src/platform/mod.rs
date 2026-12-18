//! Platform and infrastructure modules shared across features.

pub mod config;
pub mod db;
pub mod idle_write;
pub mod inflight;
pub mod jwt;
pub mod lifecycle;
pub mod maintenance;
pub mod metrics;
pub mod object_storage;
pub mod rate_limit;
#[cfg(test)]
mod rate_limit_integration_tests;
pub mod readiness;
pub mod request_guard;
pub mod response_budget;
pub mod secret_box;
pub mod security;
pub mod state;
pub mod state_store;

#[cfg(test)]
pub mod test_support;
