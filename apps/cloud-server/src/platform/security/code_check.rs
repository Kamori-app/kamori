//! The check of a TOTP code, the same for operators and users: a limited number of
//! attempts, and no code twice.

use std::time::Duration;

use time::OffsetDateTime;

use super::auth::{TotpConfig, matching_totp_step};
use crate::platform::state_store::{StateStore, StateStoreError};

/// Longer than the 90 seconds during which the server takes a code.
const USED_CODE_MEMORY: Duration = Duration::from_secs(120);

/// Whose attempts are counted together, and how many there are.
pub(crate) struct CodeAttempts {
    pub(crate) key: String,
    pub(crate) limit: u64,
    /// From the first attempt.
    pub(crate) window: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CodeCheck {
    Accepted,
    Wrong,
    /// Right, but an earlier check took it.
    Used,
    /// The attempts are used up; the code was not looked at. More come after `wait`.
    Blocked {
        wait: Duration,
    },
}

/// Checks a code for someone whose other factor was already verified. With
/// `used_codes`, a key prefix, the code is remembered there and no later check with
/// the prefix takes it. The attempt is counted before the check, so parallel requests
/// get no more of them, and whatever address they come from. Only an accepted code
/// starts the count over.
pub(crate) async fn check_code(
    store: &dyn StateStore,
    attempts: &CodeAttempts,
    secret: &str,
    code: &str,
    used_codes: Option<&str>,
) -> Result<CodeCheck, StateStoreError> {
    let count = store.increment(&attempts.key, attempts.window).await?;
    if count > attempts.limit {
        let wait = store.time_left(&attempts.key).await?.unwrap_or_default();
        return Ok(CodeCheck::Blocked { wait });
    }
    let step = matching_totp_step(
        secret,
        code.trim(),
        OffsetDateTime::now_utc(),
        TotpConfig::default(),
    );
    let Ok(Some(step)) = step else {
        return Ok(CodeCheck::Wrong);
    };
    if let Some(prefix) = used_codes {
        let first_use = store
            .put_if_absent(&format!("{prefix}:{step}"), &[1], USED_CODE_MEMORY)
            .await?;
        if !first_use {
            return Ok(CodeCheck::Used);
        }
    }
    store.delete(&attempts.key).await?;
    Ok(CodeCheck::Accepted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{
        security::auth::{generate_totp_for_test, verify_totp},
        state_store::InMemoryStore,
    };

    const SECRET: &str = "JBSWY3DPEHPK3PXP";

    fn attempts() -> CodeAttempts {
        CodeAttempts {
            key: "attempts".into(),
            limit: 3,
            window: Duration::from_secs(600),
        }
    }

    fn wrong_code() -> String {
        let now = OffsetDateTime::now_utc();
        (0..)
            .map(|candidate| format!("{candidate:06}"))
            .find(|candidate| !verify_totp(SECRET, candidate, now, TotpConfig::default()).unwrap())
            .unwrap()
    }

    #[tokio::test]
    async fn the_attempts_after_the_limit_wait_for_the_window_and_look_at_no_code() {
        let store = InMemoryStore::new(Duration::from_secs(1));
        let (attempts, wrong) = (attempts(), wrong_code());
        for _ in 0..3 {
            let checked = check_code(&store, &attempts, SECRET, &wrong, Some("used")).await;
            assert_eq!(checked.unwrap(), CodeCheck::Wrong);
        }
        let right = generate_totp_for_test(SECRET, OffsetDateTime::now_utc());
        let blocked = check_code(&store, &attempts, SECRET, &right, Some("used"))
            .await
            .unwrap();
        let CodeCheck::Blocked { wait } = blocked else {
            panic!("{blocked:?}");
        };
        assert!((590..=600).contains(&wait.as_secs()), "{wait:?}");
    }

    #[tokio::test]
    async fn a_used_code_is_remembered_longer_than_the_server_takes_it() {
        let store = InMemoryStore::new(Duration::from_secs(1));
        let now = OffsetDateTime::now_utc();
        let code = generate_totp_for_test(SECRET, now);
        let step = matching_totp_step(SECRET, &code, now, TotpConfig::default())
            .unwrap()
            .unwrap();
        for expected in [CodeCheck::Accepted, CodeCheck::Used] {
            let checked = check_code(&store, &attempts(), SECRET, &code, Some("used")).await;
            assert_eq!(checked.unwrap(), expected);
        }
        let totp = TotpConfig::default();
        let taken_for = (2 * totp.allowed_skew_steps + 1) * totp.step_seconds;
        let memory = store.time_left(&format!("used:{step}")).await.unwrap();
        assert!(
            memory.unwrap().as_secs() > u64::try_from(taken_for).unwrap(),
            "{memory:?}"
        );
        // A check that does not use codes up takes it still.
        let checked = check_code(&store, &attempts(), SECRET, &code, None).await;
        assert_eq!(checked.unwrap(), CodeCheck::Accepted);
    }

    #[tokio::test]
    async fn only_an_accepted_code_starts_the_count_over() {
        let store = InMemoryStore::new(Duration::from_secs(1));
        let (attempts, wrong) = (attempts(), wrong_code());
        let code = generate_totp_for_test(SECRET, OffsetDateTime::now_utc());
        for expected in [
            (&wrong, CodeCheck::Wrong),
            (&wrong, CodeCheck::Wrong),
            (&code, CodeCheck::Accepted),
            (&code, CodeCheck::Used),
            (&code, CodeCheck::Used),
            (&wrong, CodeCheck::Wrong),
        ] {
            let checked = check_code(&store, &attempts, SECRET, expected.0, Some("used")).await;
            assert_eq!(checked.unwrap(), expected.1);
        }
        let blocked = check_code(&store, &attempts, SECRET, &wrong, Some("used")).await;
        assert!(matches!(blocked.unwrap(), CodeCheck::Blocked { .. }));
    }
}
