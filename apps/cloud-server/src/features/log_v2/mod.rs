//! The v2 log on a stand. Only a server built with `log-v2` has it; a shipped
//! server has neither the routes nor the tables.

mod access;
mod append;
mod dto;
mod handlers;
#[cfg(test)]
mod http_tests;
#[cfg(test)]
mod integration_tests;
mod packages;
#[cfg(test)]
mod race_tests;
mod read;
pub(crate) mod router;
pub(crate) mod schema;
mod store;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod vectors_tests;
#[cfg(test)]
mod view_tests;

/// Refuses to start unless `KAMORI_LOG_V2_STAND` is exactly `1`, so that a
/// server built with `log-v2` by mistake serves nobody.
pub(crate) fn ensure_stand(value: Option<&str>) -> anyhow::Result<()> {
    anyhow::ensure!(
        value == Some("1"),
        "this server is built with the v2 log, which is for a stand only: \
         set KAMORI_LOG_V2_STAND=1 to start it"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stand_flag_is_required() {
        for value in [None, Some(""), Some("true"), Some("0")] {
            let error = ensure_stand(value).expect_err("the stand flag is not set");
            assert!(
                error.to_string().contains("KAMORI_LOG_V2_STAND"),
                "{value:?}: {error}"
            );
        }
        ensure_stand(Some("1")).expect("the stand flag is set");
    }
}
