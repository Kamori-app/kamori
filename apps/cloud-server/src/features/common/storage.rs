//! Operation-log storage usage as clients see it: the space's numbers with
//! its two limits, and the state of the owner account.
//!
//! A soft limit is advice that clients honour (they stop adding to a log and
//! stop inviting); only the hard limit is enforced by the server, and only for
//! appends. Members see the owner account's state but not its numbers.

use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use super::{ApiError, internal_error};
use crate::platform::state::AppState;

/// The soft limit of a hard limit: nine tenths, rounded down.
pub fn soft_limit(hard: u64) -> u64 {
    u64::try_from(u128::from(hard) * 9 / 10).expect("nine tenths of a u64 fits a u64")
}

/// Where the owner account's log stands against its limits.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccountStorageState {
    /// Below the soft limit.
    Ok,
    /// At or above the soft limit, below the hard one.
    Soft,
    /// At or above the hard limit: appends are refused.
    Hard,
}

impl AccountStorageState {
    pub fn of(used: u64, hard: u64) -> Self {
        if used >= hard {
            Self::Hard
        } else if used >= soft_limit(hard) {
            Self::Soft
        } else {
            Self::Ok
        }
    }
}

/// Usage of one space's log and the state of its owner's account. The
/// account's numbers are present only when the viewer is the owner; for anyone
/// else they are left out of the answer, not sent as nil.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct StorageUsage {
    pub space_used_bytes: u64,
    pub space_soft_limit_bytes: u64,
    pub space_hard_limit_bytes: u64,
    pub account_state: AccountStorageState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_soft_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_hard_limit_bytes: Option<u64>,
}

impl StorageUsage {
    pub fn new(
        space_used: u64,
        space_hard: u64,
        account_used: u64,
        account_hard: u64,
        viewer_is_owner: bool,
    ) -> Self {
        Self {
            space_used_bytes: space_used,
            space_soft_limit_bytes: soft_limit(space_hard),
            space_hard_limit_bytes: space_hard,
            account_state: AccountStorageState::of(account_used, account_hard),
            account_used_bytes: viewer_is_owner.then_some(account_used),
            account_soft_limit_bytes: viewer_is_owner.then(|| soft_limit(account_hard)),
            account_hard_limit_bytes: viewer_is_owner.then_some(account_hard),
        }
    }
}

/// The hard limits in force: the runtime override if one is set, else the
/// configured value.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StorageLimits {
    pub(crate) space_hard: u64,
    pub(crate) account_hard: u64,
}

impl StorageLimits {
    pub(crate) async fn effective(state: &AppState) -> Result<Self, ApiError> {
        let values = crate::features::admin::services::effective_u64_values(
            state,
            &[
                (
                    "space_operation_storage_bytes",
                    state.config.space_operation_storage_bytes,
                ),
                (
                    "account_operation_storage_bytes",
                    state.config.account_operation_storage_bytes,
                ),
            ],
        )
        .await?;
        let value = |name: &str| {
            values
                .get(name)
                .copied()
                .ok_or_else(|| internal_error("operation limit is missing"))
        };
        Ok(Self {
            space_hard: value("space_operation_storage_bytes")?,
            account_hard: value("account_operation_storage_bytes")?,
        })
    }

    /// The usage of a space whose counters are `space_bytes` and, for its
    /// owner's account, `account_bytes`.
    pub(crate) fn usage(
        &self,
        space_bytes: i64,
        account_bytes: i64,
        viewer_is_owner: bool,
    ) -> anyhow::Result<StorageUsage> {
        Ok(StorageUsage::new(
            u64::try_from(space_bytes)?,
            self.space_hard,
            u64::try_from(account_bytes)?,
            self.account_hard,
            viewer_is_owner,
        ))
    }
}

/// The counters of a space and of its owner's account, and who the owner is.
pub(crate) struct Counters {
    pub(crate) owner_user_id: Uuid,
    pub(crate) space_bytes: i64,
    pub(crate) account_bytes: i64,
}

/// Reads the counters without a lock, in the caller's transaction or
/// snapshot if it passes one.
pub(crate) async fn read_counters(
    executor: impl sqlx::PgExecutor<'_>,
    space_id: Uuid,
) -> anyhow::Result<Option<Counters>> {
    let row = sqlx::query(
        r#"
        SELECT s.owner_user_id, s.operation_bytes AS space_bytes,
               u.operation_bytes AS account_bytes
        FROM security_spaces s
        JOIN users u ON u.id = s.owner_user_id
        WHERE s.id = $1
        "#,
    )
    .bind(space_id)
    .fetch_optional(executor)
    .await?;
    row.map(|row| {
        Ok(Counters {
            owner_user_id: row.try_get("owner_user_id")?,
            space_bytes: row.try_get("space_bytes")?,
            account_bytes: row.try_get("account_bytes")?,
        })
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soft_limit_is_ninety_percent_rounded_down() {
        assert_eq!(soft_limit(1000), 900);
        assert_eq!(soft_limit(999), 899);
        assert_eq!(soft_limit(0), 0);
        assert_eq!(soft_limit(u64::MAX), 16_602_069_666_338_596_453);
    }

    #[test]
    fn account_state_follows_both_limits() {
        assert_eq!(AccountStorageState::of(899, 1000), AccountStorageState::Ok);
        assert_eq!(
            AccountStorageState::of(900, 1000),
            AccountStorageState::Soft
        );
        assert_eq!(
            AccountStorageState::of(999, 1000),
            AccountStorageState::Soft
        );
        assert_eq!(
            AccountStorageState::of(1000, 1000),
            AccountStorageState::Hard
        );
        assert_eq!(
            AccountStorageState::of(1001, 1000),
            AccountStorageState::Hard
        );
    }

    #[test]
    fn storage_usage_round_trips_in_msgpack() {
        for usage in [
            StorageUsage::new(10, 100, 20, 1000, true),
            StorageUsage::new(10, 100, 950, 1000, false),
        ] {
            let bytes = rmp_serde::to_vec_named(&usage).unwrap();
            assert_eq!(
                rmp_serde::from_slice::<StorageUsage>(&bytes).unwrap(),
                usage
            );
        }
        let member = StorageUsage::new(10, 100, 950, 1000, false);
        assert_eq!(member.account_state, AccountStorageState::Soft);
        assert_eq!(
            (
                member.account_used_bytes,
                member.account_soft_limit_bytes,
                member.account_hard_limit_bytes
            ),
            (None, None, None)
        );
        let owner = StorageUsage::new(10, 100, 950, 1000, true);
        assert_eq!(owner.space_soft_limit_bytes, 90);
        assert_eq!(owner.account_used_bytes, Some(950));
        assert_eq!(owner.account_soft_limit_bytes, Some(900));
        assert_eq!(owner.account_hard_limit_bytes, Some(1000));
        // The state travels as its name.
        let value: serde_json::Value = serde_json::to_value(owner).unwrap();
        assert_eq!(value["account_state"], "soft");
    }

    #[test]
    fn member_usage_leaves_the_account_numbers_out_on_the_wire() {
        const ACCOUNT_FIELDS: [&str; 3] = [
            "account_used_bytes",
            "account_soft_limit_bytes",
            "account_hard_limit_bytes",
        ];
        let encode = |usage: &StorageUsage| crate::features::common::encode_msgpack(usage).unwrap();
        let wire = |usage: &StorageUsage| -> serde_json::Map<String, serde_json::Value> {
            rmp_serde::from_slice(&encode(usage)).unwrap()
        };
        let member = StorageUsage::new(10, 100, 950, 1000, false);
        let fields = wire(&member);
        for name in ACCOUNT_FIELDS {
            // Absent, not nil: a member is not told the account's numbers.
            assert!(!fields.contains_key(name), "{name} is on the wire");
        }
        assert_eq!(fields["account_state"], "soft");
        assert_eq!(
            rmp_serde::from_slice::<StorageUsage>(&encode(&member)).unwrap(),
            member
        );

        let owner = StorageUsage::new(10, 100, 950, 1000, true);
        let fields = wire(&owner);
        for name in ACCOUNT_FIELDS {
            assert!(fields[name].is_u64(), "{name} is missing");
        }
        assert_eq!(
            rmp_serde::from_slice::<StorageUsage>(&encode(&owner)).unwrap(),
            owner
        );
    }
}
