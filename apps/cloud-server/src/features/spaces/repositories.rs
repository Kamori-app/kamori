//! Database access for security spaces and per-device key packages.

use std::collections::{HashMap, HashSet};

use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use super::dto::{
    CreateSpaceRequest, DeviceKeyPackage, MemberRecoveryKeyPackage, RecoverySpaceKeyPackage,
    SpaceDeviceSummary, SpaceMemberSummary, SpaceRole, SpaceSummary,
};
use crate::features::common::storage::{StorageLimits, read_counters, soft_limit};
#[cfg(test)]
use crate::features::{
    common::SpaceRefusal,
    operations::repositories::{begin_read_snapshot, read_access},
};
use crate::platform::response_budget::ListSize;
use kamori_crypto::operation_envelope::OperationEnvelopeV1;

use crate::features::operations::repositories::OPERATION_STORAGE_OVERHEAD_BYTES;

pub(crate) enum CreateSpaceResult {
    Created(SpaceSummary),
    WorkspaceAccessDenied,
    InvalidDevicePackage,
    IdConflict,
    /// The account already owns its limit of spaces, those in the trash
    /// included; nothing was written.
    SpaceLimitReached,
}

pub(crate) async fn create_space(
    pool: &PgPool,
    user_id: Uuid,
    workspace_id: Uuid,
    request: &CreateSpaceRequest,
    limits: &StorageLimits,
    max_spaces: u64,
) -> anyhow::Result<CreateSpaceResult> {
    let mut tx = pool.begin().await?;
    // The owner's row first: concurrent creates of one account take turns, so
    // the count below cannot pass the limit.
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    let authorized_workspace: Option<Uuid> = sqlx::query_scalar(
        r#"
        SELECT workspace.id
        FROM workspaces workspace
        JOIN workspace_members member
          ON member.workspace_id = workspace.id
         AND member.user_id = $2
         AND member.status = 'active'
        WHERE workspace.id = $1 AND workspace.deleted_at IS NULL
        FOR SHARE OF workspace, member
        "#,
    )
    .bind(workspace_id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    if authorized_workspace.is_none() {
        tx.rollback().await?;
        return Ok(CreateSpaceResult::WorkspaceAccessDenied);
    }

    let requested_device_ids = request
        .device_key_packages
        .iter()
        .map(|package| package.device_id)
        .collect::<Vec<_>>();
    let valid_device_ids: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT id
        FROM devices
        WHERE user_id = $1 AND status = 'active' AND id = ANY($2)
        FOR SHARE
        "#,
    )
    .bind(user_id)
    .bind(&requested_device_ids)
    .fetch_all(&mut *tx)
    .await?;
    if valid_device_ids.len() != requested_device_ids.len() {
        tx.rollback().await?;
        return Ok(CreateSpaceResult::InvalidDevicePackage);
    }

    let row = sqlx::query(
        r#"
        INSERT INTO security_spaces (
            id, workspace_id, owner_user_id, created_by, encrypted_metadata
        )
        VALUES ($1, $2, $3, $3, $4)
        ON CONFLICT (id) DO NOTHING
        RETURNING (extract(epoch FROM created_at) * 1000)::bigint AS created_at_ms
        "#,
    )
    .bind(request.space_id)
    .bind(workspace_id)
    .bind(user_id)
    .bind(&request.encrypted_metadata)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.rollback().await?;
        return Ok(CreateSpaceResult::IdConflict);
    };
    let created_at_unix_ms: i64 = row.try_get("created_at_ms")?;
    // Counted after the insert, so an exact retry of a created space still
    // answers its conflict. Spaces in the trash count until they are purged.
    let owned: i64 =
        sqlx::query_scalar("SELECT count(*) FROM security_spaces WHERE owner_user_id = $1")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
    if u64::try_from(owned)? > max_spaces {
        tx.rollback().await?;
        return Ok(CreateSpaceResult::SpaceLimitReached);
    }

    sqlx::query(
        r#"
        INSERT INTO security_space_members (id, space_id, user_id, role, key_epoch)
        VALUES ($1, $2, $3, 'owner', 1)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(request.space_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO security_space_epochs (
            space_id, key_epoch, rotation_id, status, created_by, committed_at
        ) VALUES ($1, 1, $2, 'committed', $3, now())
        "#,
    )
    .bind(request.space_id)
    .bind(Uuid::new_v4())
    .bind(user_id)
    .execute(&mut *tx)
    .await?;

    for package in &request.device_key_packages {
        sqlx::query(
            r#"
            INSERT INTO security_space_device_keys (
                space_id, user_id, device_id, key_epoch, encrypted_key_package
            )
            VALUES ($1, $2, $3, 1, $4)
            "#,
        )
        .bind(request.space_id)
        .bind(user_id)
        .bind(package.device_id)
        .bind(&package.encrypted_key_package)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        r#"
        INSERT INTO security_space_recovery_keys (
            space_id, user_id, key_epoch, encrypted_key_package
        ) VALUES ($1, $2, 1, $3)
        "#,
    )
    .bind(request.space_id)
    .bind(user_id)
    .bind(&request.encrypted_recovery_key_package)
    .execute(&mut *tx)
    .await?;

    let counters = read_counters(&mut *tx, request.space_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("a created space has no usage counters"))?;
    let storage = limits.usage(counters.space_bytes, counters.account_bytes, true)?;
    tx.commit().await?;
    Ok(CreateSpaceResult::Created(SpaceSummary {
        space_id: request.space_id,
        workspace_id,
        role: SpaceRole::Owner,
        key_epoch: 1,
        history_start_seq: 0,
        current_state_start_seq: 0,
        encrypted_metadata: request.encrypted_metadata.clone(),
        device_key_packages: request.device_key_packages.clone(),
        created_at_unix_ms,
        storage,
    }))
}

/// Begins storing a key package of `user_id`. The account lock orders it with
/// account deletion, recovery and device revocation, which delete packages: a
/// package on its way is deleted with the others or refused. The space is not
/// locked, so storing a package again does not wait for a rotation or an append.
async fn begin_key_package(
    pool: &PgPool,
    user_id: Uuid,
) -> anyhow::Result<Transaction<'static, Postgres>> {
    let mut tx = pool.begin().await?;
    crate::features::auth::repositories::lock_account_security_mutation(&mut tx, user_id)
        .await
        .map_err(|(_, error)| anyhow::anyhow!(error.0.message))?;
    Ok(tx)
}

/// Stores the caller's recovery package of the current epoch. Returns false
/// if the caller is not an active member or the epoch is another one.
pub(crate) async fn put_recovery_key_package(
    pool: &PgPool,
    user_id: Uuid,
    space_id: Uuid,
    key_epoch: u32,
    encrypted_key_package: &[u8],
) -> anyhow::Result<bool> {
    let mut tx = begin_key_package(pool, user_id).await?;
    let result = sqlx::query(
        r#"
        INSERT INTO security_space_recovery_keys (
            space_id, user_id, key_epoch, encrypted_key_package
        )
        SELECT s.id, $2, s.current_key_epoch, $4
        FROM security_spaces s
        JOIN security_space_members member
          ON member.space_id = s.id
         AND member.user_id = $2
         AND member.status = 'active'
        WHERE s.id = $1 AND s.status = 'active' AND s.current_key_epoch = $3
        ON CONFLICT (space_id, user_id, key_epoch) DO UPDATE SET
            encrypted_key_package = EXCLUDED.encrypted_key_package,
            created_at = now()
        "#,
    )
    .bind(space_id)
    .bind(user_id)
    .bind(i32::try_from(key_epoch)?)
    .bind(encrypted_key_package)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected() == 1)
}

/// The caller's recovery packages: one per space of which they are an active
/// member, at its current epoch, for active spaces and spaces trashed within
/// 30 days. `$1` is the caller.
macro_rules! recovery_packages_from {
    () => {
        r#"
        FROM security_space_recovery_keys package
        JOIN security_spaces space
          ON space.id = package.space_id
         AND space.current_key_epoch = package.key_epoch
        JOIN security_space_members member
          ON member.space_id = package.space_id
         AND member.user_id = package.user_id
         AND member.status = 'active'
        WHERE package.user_id = $1
          AND (space.status = 'active' OR space.deleted_at > now() - interval '30 days')
        "#
    };
}

const RECOVERY_PACKAGE_ROWS: &str = concat!(
    "SELECT package.space_id, package.key_epoch, package.encrypted_key_package",
    recovery_packages_from!(),
    "ORDER BY package.space_id"
);

const RECOVERY_PACKAGE_SIZE: &str = concat!(
    "SELECT count(*)::bigint AS rows, ",
    "coalesce(sum(octet_length(package.encrypted_key_package)), 0)::bigint AS payload_bytes",
    recovery_packages_from!()
);

/// The caller's recovery packages, outside the response budget: for the
/// account-recovery answer.
pub(crate) async fn list_recovery_key_packages(
    pool: &PgPool,
    user_id: Uuid,
) -> anyhow::Result<Vec<RecoverySpaceKeyPackage>> {
    let mut connection = pool.acquire().await?;
    recovery_packages(&mut connection, user_id).await
}

/// The size of the caller's recovery packages.
pub(crate) async fn recovery_package_size(
    connection: &mut sqlx::PgConnection,
    user_id: Uuid,
) -> anyhow::Result<ListSize> {
    let row = sqlx::query(RECOVERY_PACKAGE_SIZE)
        .bind(user_id)
        .fetch_one(connection)
        .await?;
    ListSize::from_row(&row)
}

/// The caller's recovery packages.
pub(crate) async fn recovery_packages(
    connection: &mut sqlx::PgConnection,
    user_id: Uuid,
) -> anyhow::Result<Vec<RecoverySpaceKeyPackage>> {
    let rows = sqlx::query(RECOVERY_PACKAGE_ROWS)
        .bind(user_id)
        .fetch_all(connection)
        .await?;
    rows.iter()
        .map(|row| {
            let epoch: i32 = row.try_get("key_epoch")?;
            Ok(RecoverySpaceKeyPackage {
                space_id: row.try_get("space_id")?,
                key_epoch: u32::try_from(epoch)?,
                encrypted_key_package: row.try_get("encrypted_key_package")?,
            })
        })
        .collect()
}

/// Which spaces a list shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpaceList {
    /// The active spaces the user is an active member of, oldest first.
    Active,
    /// The user's own spaces in the trash for under 30 days, newest first.
    Trash,
}

const ACTIVE_SPACE_ROWS: &str = r#"
    SELECT s.id AS space_id, s.workspace_id, sm.role, s.current_key_epoch,
           sm.history_start_seq,
           s.current_state_start_seq,
           s.encrypted_metadata,
           (extract(epoch FROM s.created_at) * 1000)::bigint AS created_at_ms,
           s.owner_user_id, s.operation_bytes AS space_bytes,
           u.operation_bytes AS account_bytes
    FROM security_space_members sm
    JOIN security_spaces s ON s.id = sm.space_id
    JOIN users u ON u.id = s.owner_user_id
    WHERE sm.user_id = $1
      AND sm.status = 'active'
      AND s.status = 'active'
    ORDER BY s.created_at ASC
"#;

const TRASHED_SPACE_ROWS: &str = r#"
    SELECT s.id AS space_id, s.workspace_id, sm.role, s.current_key_epoch,
           sm.history_start_seq,
           s.current_state_start_seq,
           s.encrypted_metadata,
           (extract(epoch FROM s.created_at) * 1000)::bigint AS created_at_ms,
           s.owner_user_id, s.operation_bytes AS space_bytes,
           u.operation_bytes AS account_bytes
    FROM security_space_members sm
    JOIN security_spaces s ON s.id = sm.space_id
    JOIN users u ON u.id = s.owner_user_id
    WHERE sm.user_id = $1
      AND sm.status = 'active'
      AND s.owner_user_id = $1
      AND s.status = 'deleted'
      AND s.deleted_at > now() - interval '30 days'
    ORDER BY s.deleted_at DESC
"#;

// The sizes of the same spaces as the rows above, and of the user's key
// packages in them at each space's current epoch, without their bytes.
const ACTIVE_SPACE_SIZES: &str = r#"
    WITH listed AS (
        SELECT s.id, octet_length(s.encrypted_metadata) AS metadata_bytes
        FROM security_space_members sm
        JOIN security_spaces s ON s.id = sm.space_id
        WHERE sm.user_id = $1
          AND sm.status = 'active'
          AND s.status = 'active'
    ), packages AS (
        SELECT octet_length(k.encrypted_key_package) AS package_bytes
        FROM security_space_device_keys k
        JOIN security_spaces s ON s.id = k.space_id AND s.current_key_epoch = k.key_epoch
        WHERE k.user_id = $1 AND k.space_id IN (SELECT id FROM listed)
    )
    SELECT (SELECT count(*) FROM listed)::bigint AS spaces,
           (SELECT count(*) FROM packages)::bigint AS packages,
           ((SELECT coalesce(sum(metadata_bytes), 0) FROM listed) +
            (SELECT coalesce(sum(package_bytes), 0) FROM packages))::bigint AS payload_bytes
"#;

const TRASHED_SPACE_SIZES: &str = r#"
    WITH listed AS (
        SELECT s.id, octet_length(s.encrypted_metadata) AS metadata_bytes
        FROM security_space_members sm
        JOIN security_spaces s ON s.id = sm.space_id
        WHERE sm.user_id = $1
          AND sm.status = 'active'
          AND s.owner_user_id = $1
          AND s.status = 'deleted'
          AND s.deleted_at > now() - interval '30 days'
    ), packages AS (
        SELECT octet_length(k.encrypted_key_package) AS package_bytes
        FROM security_space_device_keys k
        JOIN security_spaces s ON s.id = k.space_id AND s.current_key_epoch = k.key_epoch
        WHERE k.user_id = $1 AND k.space_id IN (SELECT id FROM listed)
    )
    SELECT (SELECT count(*) FROM listed)::bigint AS spaces,
           (SELECT count(*) FROM packages)::bigint AS packages,
           ((SELECT coalesce(sum(metadata_bytes), 0) FROM listed) +
            (SELECT coalesce(sum(package_bytes), 0) FROM packages))::bigint AS payload_bytes
"#;

/// A list of spaces read in one read-only snapshot: first its size, then,
/// once the response budget is reserved, its rows.
pub(crate) struct SpaceListRead {
    transaction: sqlx::Transaction<'static, sqlx::Postgres>,
    user_id: Uuid,
    list: SpaceList,
}

/// How many spaces and key packages a list holds, and their metadata and
/// package bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SpaceListSize {
    pub(crate) spaces: u64,
    pub(crate) packages: u64,
    pub(crate) payload_bytes: u64,
}

pub(crate) async fn open_space_list(
    pool: &PgPool,
    user_id: Uuid,
    list: SpaceList,
) -> anyhow::Result<SpaceListRead> {
    Ok(SpaceListRead {
        transaction: crate::features::operations::repositories::begin_read_snapshot(pool).await?,
        user_id,
        list,
    })
}

impl SpaceListRead {
    pub(crate) async fn size(&mut self) -> anyhow::Result<SpaceListSize> {
        let query = match self.list {
            SpaceList::Active => ACTIVE_SPACE_SIZES,
            SpaceList::Trash => TRASHED_SPACE_SIZES,
        };
        let row = sqlx::query(query)
            .bind(self.user_id)
            .fetch_one(&mut *self.transaction)
            .await?;
        Ok(SpaceListSize {
            spaces: u64::try_from(row.try_get::<i64, _>("spaces")?)?,
            packages: u64::try_from(row.try_get::<i64, _>("packages")?)?,
            payload_bytes: u64::try_from(row.try_get::<i64, _>("payload_bytes")?)?,
        })
    }

    pub(crate) async fn fetch(
        mut self,
        limits: &StorageLimits,
    ) -> anyhow::Result<Vec<SpaceSummary>> {
        let query = match self.list {
            SpaceList::Active => ACTIVE_SPACE_ROWS,
            SpaceList::Trash => TRASHED_SPACE_ROWS,
        };
        let user_id = self.user_id;
        let rows = sqlx::query(query)
            .bind(user_id)
            .fetch_all(&mut *self.transaction)
            .await?;
        let space_ids = rows
            .iter()
            .map(|row| row.try_get("space_id"))
            .collect::<Result<Vec<Uuid>, sqlx::Error>>()?;
        let mut packages_by_space =
            list_device_key_packages_for_spaces(&mut self.transaction, user_id, &space_ids).await?;
        let mut spaces = Vec::with_capacity(rows.len());
        for row in rows {
            let role: String = row.try_get("role")?;
            let key_epoch: i32 = row.try_get("current_key_epoch")?;
            let space_id: Uuid = row.try_get("space_id")?;
            spaces.push(SpaceSummary {
                space_id,
                workspace_id: row.try_get("workspace_id")?,
                role: SpaceRole::from_db(&role)?,
                key_epoch: u32::try_from(key_epoch)?,
                history_start_seq: u64::try_from(row.try_get::<i64, _>("history_start_seq")?)?,
                current_state_start_seq: u64::try_from(
                    row.try_get::<i64, _>("current_state_start_seq")?,
                )?,
                encrypted_metadata: row.try_get("encrypted_metadata")?,
                device_key_packages: packages_by_space.remove(&space_id).unwrap_or_default(),
                created_at_unix_ms: row.try_get("created_at_ms")?,
                storage: limits.usage(
                    row.try_get("space_bytes")?,
                    row.try_get("account_bytes")?,
                    row.try_get::<Uuid, _>("owner_user_id")? == user_id,
                )?,
            });
        }
        self.transaction.commit().await?;
        Ok(spaces)
    }
}

/// The active spaces of `user_id`, without a response budget, for tests.
#[cfg(test)]
pub(crate) async fn list_spaces(
    pool: &PgPool,
    user_id: Uuid,
    limits: &StorageLimits,
) -> anyhow::Result<Vec<SpaceSummary>> {
    open_space_list(pool, user_id, SpaceList::Active)
        .await?
        .fetch(limits)
        .await
}

pub(crate) async fn move_to_trash(
    pool: &PgPool,
    user_id: Uuid,
    space_id: Uuid,
) -> anyhow::Result<bool> {
    let result = sqlx::query(
        r#"
        UPDATE security_spaces space
        SET status = 'deleted', deleted_at = now()
        WHERE space.id = $1
          AND space.status = 'active'
          AND space.owner_user_id = $2
        "#,
    )
    .bind(space_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub(crate) async fn restore_from_trash(
    pool: &PgPool,
    user_id: Uuid,
    space_id: Uuid,
) -> anyhow::Result<bool> {
    let result = sqlx::query(
        r#"
        UPDATE security_spaces space
        SET status = 'active', deleted_at = NULL
        WHERE space.id = $1
          AND space.status = 'deleted'
          AND space.deleted_at > now() - interval '30 days'
          AND space.owner_user_id = $2
        "#,
    )
    .bind(space_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

async fn list_device_key_packages_for_spaces(
    connection: &mut sqlx::PgConnection,
    user_id: Uuid,
    space_ids: &[Uuid],
) -> anyhow::Result<HashMap<Uuid, Vec<DeviceKeyPackage>>> {
    if space_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query(
        r#"
        SELECT k.space_id, k.device_id, k.key_epoch, k.encrypted_key_package
        FROM security_space_device_keys k
        JOIN security_spaces s ON s.id = k.space_id AND s.current_key_epoch = k.key_epoch
        WHERE k.user_id = $1 AND k.space_id = ANY($2)
        ORDER BY k.space_id, k.created_at ASC
        "#,
    )
    .bind(user_id)
    .bind(space_ids)
    .fetch_all(connection)
    .await?;
    let mut packages = HashMap::<Uuid, Vec<DeviceKeyPackage>>::new();
    for row in rows {
        let epoch: i32 = row.try_get("key_epoch")?;
        packages
            .entry(row.try_get("space_id")?)
            .or_default()
            .push(DeviceKeyPackage {
                device_id: row.try_get("device_id")?,
                key_epoch: u32::try_from(epoch)?,
                encrypted_key_package: row.try_get("encrypted_key_package")?,
            });
    }
    Ok(packages)
}

pub(crate) async fn put_device_key_package(
    pool: &PgPool,
    user_id: Uuid,
    space_id: Uuid,
    package: &DeviceKeyPackage,
) -> anyhow::Result<bool> {
    let mut tx = begin_key_package(pool, user_id).await?;
    let result = sqlx::query(
        r#"
        INSERT INTO security_space_device_keys (
            space_id, user_id, device_id, key_epoch, encrypted_key_package
        )
        SELECT s.id, $2, d.id, s.current_key_epoch, $5
        FROM security_spaces s
        JOIN security_space_members sm
          ON sm.space_id = s.id AND sm.user_id = $2 AND sm.status = 'active'
        JOIN devices d
          ON d.id = $3 AND d.user_id = $2 AND d.status = 'active'
        WHERE s.id = $1 AND s.status = 'active' AND s.current_key_epoch = $4
        ON CONFLICT (space_id, device_id, key_epoch) DO UPDATE SET
            encrypted_key_package = EXCLUDED.encrypted_key_package
        "#,
    )
    .bind(space_id)
    .bind(user_id)
    .bind(package.device_id)
    .bind(i32::try_from(package.key_epoch)?)
    .bind(&package.encrypted_key_package)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected() == 1)
}

/// The active members of a space, `$1`. A suspended member stays listed,
/// because the owner's rotation must cover them (C42); only the owner, `$2`
/// in the rows query, is told which members are suspended, and the owner is
/// read from the space row, never from the request.
macro_rules! members_from {
    () => {
        r#"
        FROM security_space_members member
        JOIN security_spaces space ON space.id = member.space_id
        JOIN users ON users.id = member.user_id AND users.deleted_at IS NULL
        WHERE member.space_id = $1 AND member.status = 'active'
        "#
    };
}

const MEMBER_ROWS: &str = concat!(
    "SELECT member.user_id, users.username, users.public_key_bundle, ",
    "member.role, member.key_epoch, ",
    "(users.suspended_at IS NOT NULL AND space.owner_user_id = $2) AS suspended",
    members_from!(),
    "ORDER BY member.created_at ASC"
);

const MEMBER_SIZE: &str = concat!(
    "SELECT count(*)::bigint AS rows, coalesce(sum(",
    "octet_length(users.username) + octet_length(users.public_key_bundle)",
    "), 0)::bigint AS payload_bytes",
    members_from!()
);

/// The members of a space in one snapshot, outside the response budget.
#[cfg(test)]
pub(crate) async fn list_members(
    pool: &PgPool,
    actor_id: Uuid,
    space_id: Uuid,
) -> anyhow::Result<Option<Vec<SpaceMemberSummary>>> {
    let mut tx = begin_read_snapshot(pool).await?;
    // Every refusal keeps this endpoint's single answer.
    if read_access(&mut tx, actor_id, space_id).await?.is_err() {
        tx.rollback().await?;
        return Ok(None);
    }
    let members = members(&mut tx, actor_id, space_id).await?;
    tx.commit().await?;
    Ok(Some(members))
}

/// The size of a space's member list; the caller checked read access in the
/// same snapshot.
pub(crate) async fn member_list_size(
    connection: &mut sqlx::PgConnection,
    space_id: Uuid,
) -> anyhow::Result<ListSize> {
    let row = sqlx::query(MEMBER_SIZE)
        .bind(space_id)
        .fetch_one(connection)
        .await?;
    ListSize::from_row(&row)
}

/// A space's members, as `actor_id` may see them; the caller checked read
/// access in the same snapshot.
pub(crate) async fn members(
    connection: &mut sqlx::PgConnection,
    actor_id: Uuid,
    space_id: Uuid,
) -> anyhow::Result<Vec<SpaceMemberSummary>> {
    let rows = sqlx::query(MEMBER_ROWS)
        .bind(space_id)
        .bind(actor_id)
        .fetch_all(connection)
        .await?;
    rows.iter()
        .map(|row| {
            let role: String = row.try_get("role")?;
            let epoch: i32 = row.try_get("key_epoch")?;
            Ok(SpaceMemberSummary {
                user_id: row.try_get("user_id")?,
                username: row.try_get("username")?,
                role: SpaceRole::from_db(&role)?,
                key_epoch: u32::try_from(epoch)?,
                public_key_bundle: row.try_get("public_key_bundle")?,
                suspended: row.try_get("suspended")?,
            })
        })
        .collect()
}

/// The devices a member must know in a space: `$1` is the space, `$2` the
/// member's `history_start_seq`. Both halves start from the space, so their
/// cost follows the space and not the number of devices or operations:
/// - the authors of operations after `$2`, revoked or not: the recursion steps
///   from one author to the next through `idx_operation_log_space_device_seq`
///   (a loose index scan), and each author is kept when the same index holds
///   an operation of theirs after `$2`;
/// - the active devices of active members, through `idx_devices_user_active`.
macro_rules! space_devices_query {
    () => {
        r#"
        WITH RECURSIVE authors(device_id) AS (
            (
                SELECT operation.author_device_id
                FROM operation_log operation
                WHERE operation.space_id = $1
                ORDER BY operation.author_device_id
                LIMIT 1
            )
            UNION ALL
            SELECT (
                SELECT operation.author_device_id
                FROM operation_log operation
                WHERE operation.space_id = $1
                  AND operation.author_device_id > authors.device_id
                ORDER BY operation.author_device_id
                LIMIT 1
            )
            FROM authors
            WHERE authors.device_id IS NOT NULL
        )
        SELECT d.id, d.user_id, d.status = 'active' AS active,
               d.signing_public_key, d.hpke_public_key
        FROM authors
        JOIN devices d ON d.id = authors.device_id
        WHERE (
            SELECT true
            FROM operation_log operation
            WHERE operation.space_id = $1
              AND operation.author_device_id = authors.device_id
              AND operation.space_seq > $2
            LIMIT 1
        )
        UNION
        SELECT d.id, d.user_id, true AS active,
               d.signing_public_key, d.hpke_public_key
        FROM security_space_members member
        JOIN devices d ON d.user_id = member.user_id AND d.status = 'active'
        WHERE member.space_id = $1
          AND member.status = 'active'
        ORDER BY id
        "#
    };
}

pub(crate) const SPACE_DEVICES_QUERY: &str = space_devices_query!();

const SPACE_DEVICE_SIZE: &str = concat!(
    "SELECT count(*)::bigint AS rows, coalesce(sum(",
    "octet_length(listed.signing_public_key) + octet_length(listed.hpke_public_key)",
    "), 0)::bigint AS payload_bytes FROM (",
    space_devices_query!(),
    ") listed"
);

/// The devices of a space in one snapshot, outside the response budget.
#[cfg(test)]
pub(crate) async fn list_space_devices(
    pool: &PgPool,
    actor_id: Uuid,
    space_id: Uuid,
) -> anyhow::Result<Result<Vec<SpaceDeviceSummary>, SpaceRefusal>> {
    let mut tx = begin_read_snapshot(pool).await?;
    let history_start_seq = match read_access(&mut tx, actor_id, space_id).await? {
        Ok(history_start_seq) => history_start_seq,
        Err(refusal) => {
            tx.rollback().await?;
            return Ok(Err(refusal));
        }
    };
    let devices = space_devices(&mut tx, space_id, history_start_seq).await?;
    tx.commit().await?;
    Ok(Ok(devices))
}

/// The size of a space's device list for a member whose history starts at
/// `history_start_seq`; the caller checked read access in the same snapshot.
pub(crate) async fn space_device_list_size(
    connection: &mut sqlx::PgConnection,
    space_id: Uuid,
    history_start_seq: i64,
) -> anyhow::Result<ListSize> {
    let row = sqlx::query(SPACE_DEVICE_SIZE)
        .bind(space_id)
        .bind(history_start_seq)
        .fetch_one(connection)
        .await?;
    ListSize::from_row(&row)
}

/// The devices a member whose history starts at `history_start_seq` must
/// know in a space; the caller checked read access in the same snapshot.
pub(crate) async fn space_devices(
    connection: &mut sqlx::PgConnection,
    space_id: Uuid,
    history_start_seq: i64,
) -> anyhow::Result<Vec<SpaceDeviceSummary>> {
    let rows = sqlx::query(SPACE_DEVICES_QUERY)
        .bind(space_id)
        .bind(history_start_seq)
        .fetch_all(connection)
        .await?;
    rows.iter()
        .map(|row| {
            Ok(SpaceDeviceSummary {
                device_id: row.try_get("id")?,
                user_id: row.try_get("user_id")?,
                active: row.try_get("active")?,
                signing_public_key: row.try_get("signing_public_key")?,
                hpke_public_key: row.try_get("hpke_public_key")?,
            })
        })
        .collect()
}

pub(crate) enum RevokeMemberResult {
    Revoked,
    AlreadyRevoked,
    AccessDenied,
    EpochConflict,
    RotationConflict,
    TargetNotFound,
    CannotRevokeOwner,
    PackageCoverageMismatch,
    /// An invite rotation whose snapshots would take the log over the soft
    /// limit of the space or of its owner's account; nothing was written.
    QuotaExceeded,
    /// A removal whose snapshots would take the log over a hard limit and
    /// are larger than `removal_growth_bound`, or would take it over twice a
    /// hard limit; nothing was written. A removal without snapshots is never
    /// refused this way.
    RemovalTooLarge,
}

/// The most snapshot bytes a removal may add above a hard limit: twice the
/// space's log and 64 KiB.
pub(crate) fn removal_growth_bound(space_used: u64) -> u64 {
    space_used.saturating_mul(2).saturating_add(64 * 1024)
}

/// The most a removal may take a log to: twice its hard limit, so repeated
/// removals over the hard limit cannot compound without end.
pub(crate) fn removal_ceiling(hard: u64) -> u64 {
    hard.saturating_mul(2)
}

pub(crate) struct MemberRotation<'a> {
    pub(crate) actor_id: Uuid,
    pub(crate) space_id: Uuid,
    pub(crate) target_user_id: Option<Uuid>,
    pub(crate) expected_key_epoch: u32,
    pub(crate) new_key_epoch: u32,
    pub(crate) base_space_seq: u64,
    pub(crate) rotation_id: Uuid,
    pub(crate) new_encrypted_metadata: &'a [u8],
    pub(crate) packages: &'a [DeviceKeyPackage],
    pub(crate) recovery_packages: &'a [MemberRecoveryKeyPackage],
    pub(crate) snapshots: &'a [OperationEnvelopeV1],
    pub(crate) quarantined_streams: &'a [Uuid],
    pub(crate) request_hash: &'a [u8; 32],
    /// The signing key each snapshot author was verified with, before the
    /// transaction; the authors must still hold exactly these keys under it.
    pub(crate) signers: &'a HashMap<Uuid, Vec<u8>>,
    /// The limits in force; an invite rotation (no target) may not take the
    /// log over their soft limits, a removal over a hard limit is bounded by
    /// `removal_growth_bound`.
    pub(crate) limits: &'a StorageLimits,
}

/// The signing keys of the caller's active devices among `device_ids`, if the
/// caller is an active member of the active space; one query, no locks.
pub(crate) async fn load_rotation_signers(
    pool: &PgPool,
    actor_id: Uuid,
    space_id: Uuid,
    device_ids: &[Uuid],
) -> anyhow::Result<HashMap<Uuid, Vec<u8>>> {
    let rows: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(
        r#"
        SELECT d.id, d.signing_public_key
        FROM devices d
        JOIN security_spaces s ON s.id = $2 AND s.status = 'active'
        JOIN security_space_members member
          ON member.space_id = s.id
         AND member.user_id = d.user_id
         AND member.status = 'active'
        WHERE d.user_id = $1
          AND d.id = ANY($3)
          AND d.status = 'active'
        "#,
    )
    .bind(actor_id)
    .bind(space_id)
    .bind(device_ids)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

pub(crate) enum RotationRetryResult {
    NotFound,
    Committed,
    Conflict,
    AccessDenied,
}

pub(crate) async fn check_rotation_retry(
    pool: &PgPool,
    actor_id: Uuid,
    space_id: Uuid,
    target_user_id: Option<Uuid>,
    new_key_epoch: u32,
    rotation_id: Uuid,
    request_hash: &[u8; 32],
) -> anyhow::Result<RotationRetryResult> {
    let is_owner: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM security_spaces space
            JOIN security_space_members member
              ON member.space_id = space.id
             AND member.user_id = $2
             AND member.status = 'active'
            WHERE space.id = $1
              AND space.status = 'active'
              AND space.owner_user_id = $2
        )
        "#,
    )
    .bind(space_id)
    .bind(actor_id)
    .fetch_one(pool)
    .await?;
    if !is_owner {
        return Ok(RotationRetryResult::AccessDenied);
    }
    let existing = sqlx::query(
        r#"
        SELECT space_id, key_epoch, status, created_by, target_user_id, request_hash
        FROM security_space_epochs
        WHERE rotation_id = $1
        "#,
    )
    .bind(rotation_id)
    .fetch_optional(pool)
    .await?;
    let Some(existing) = existing else {
        return Ok(RotationRetryResult::NotFound);
    };
    let epoch: i32 = existing.try_get("key_epoch")?;
    let matches = existing.try_get::<Uuid, _>("space_id")? == space_id
        && u32::try_from(epoch)? == new_key_epoch
        && existing.try_get::<Option<Uuid>, _>("created_by")? == Some(actor_id)
        && existing.try_get::<Option<Uuid>, _>("target_user_id")? == target_user_id
        && existing
            .try_get::<Option<Vec<u8>>, _>("request_hash")?
            .as_deref()
            == Some(request_hash.as_slice());
    if matches && existing.try_get::<String, _>("status")? == "committed" {
        Ok(RotationRetryResult::Committed)
    } else {
        Ok(RotationRetryResult::Conflict)
    }
}

pub(crate) async fn revoke_member_and_rotate(
    pool: &PgPool,
    rotation: MemberRotation<'_>,
) -> anyhow::Result<RevokeMemberResult> {
    let MemberRotation {
        actor_id,
        space_id,
        target_user_id,
        expected_key_epoch,
        new_key_epoch,
        base_space_seq,
        rotation_id,
        new_encrypted_metadata,
        packages,
        recovery_packages,
        snapshots,
        quarantined_streams,
        request_hash,
        signers,
        limits,
    } = rotation;
    let mut tx = pool.begin().await?;
    // A rotation behind another one, or behind a long write, gives up instead
    // of queueing: the caller answers `server_busy` and the client repeats it.
    sqlx::raw_sql("SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '30s'")
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query(
        r#"
        SELECT s.current_key_epoch, s.next_sequence, s.owner_user_id,
               target.role AS target_role
        FROM security_spaces s
        JOIN security_space_members actor
          ON actor.space_id = s.id AND actor.user_id = $2 AND actor.status = 'active'
        LEFT JOIN security_space_members target
          ON target.space_id = s.id AND target.user_id = $3 AND target.status = 'active'
        WHERE s.id = $1 AND s.status = 'active'
        FOR UPDATE OF s
        "#,
    )
    .bind(space_id)
    .bind(actor_id)
    .bind(target_user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.rollback().await?;
        return Ok(RevokeMemberResult::AccessDenied);
    };
    let owner_user_id: Uuid = row.try_get("owner_user_id")?;
    if owner_user_id != actor_id {
        tx.rollback().await?;
        return Ok(RevokeMemberResult::AccessDenied);
    }
    // Snapshot insertion updates this account's operation counter. Match
    // recovery and ordinary append: space, owning account, then author device.
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(owner_user_id)
        .execute(&mut *tx)
        .await?;
    let existing_rotation = sqlx::query(
        r#"
        SELECT space_id, key_epoch, status, created_by, target_user_id, request_hash
        FROM security_space_epochs
        WHERE rotation_id = $1
        "#,
    )
    .bind(rotation_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(existing) = existing_rotation {
        let epoch: i32 = existing.try_get("key_epoch")?;
        let matches = existing.try_get::<Uuid, _>("space_id")? == space_id
            && u32::try_from(epoch)? == new_key_epoch
            && existing.try_get::<Option<Uuid>, _>("created_by")? == Some(actor_id)
            && existing.try_get::<Option<Uuid>, _>("target_user_id")? == target_user_id
            && existing
                .try_get::<Option<Vec<u8>>, _>("request_hash")?
                .as_deref()
                == Some(request_hash.as_slice());
        let committed = existing.try_get::<String, _>("status")? == "committed";
        tx.rollback().await?;
        return Ok(if matches && committed {
            RevokeMemberResult::AlreadyRevoked
        } else {
            RevokeMemberResult::RotationConflict
        });
    }
    if target_user_id.is_some() {
        let target_role: Option<String> = row.try_get("target_role")?;
        let Some(target_role) = target_role else {
            tx.rollback().await?;
            return Ok(RevokeMemberResult::TargetNotFound);
        };
        if target_role == "owner" {
            tx.rollback().await?;
            return Ok(RevokeMemberResult::CannotRevokeOwner);
        }
    }
    let current_epoch: i32 = row.try_get("current_key_epoch")?;
    let current_sequence: i64 = row.try_get("next_sequence")?;
    if u32::try_from(current_epoch)? != expected_key_epoch
        || new_key_epoch != expected_key_epoch.saturating_add(1)
        || u64::try_from(current_sequence)? != base_space_seq
    {
        tx.rollback().await?;
        return Ok(RevokeMemberResult::EpochConflict);
    }

    let remaining_devices: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT DISTINCT d.id
        FROM devices d
        JOIN security_space_members sm
          ON sm.user_id = d.user_id
         AND sm.status = 'active'
        WHERE sm.space_id = $1
          AND ($2::uuid IS NULL OR sm.user_id <> $2)
          AND d.status = 'active'
        "#,
    )
    .bind(space_id)
    .bind(target_user_id)
    .fetch_all(&mut *tx)
    .await?;
    let expected: HashSet<Uuid> = remaining_devices.into_iter().collect();
    let supplied: HashMap<Uuid, &[u8]> = packages
        .iter()
        .map(|package| (package.device_id, package.encrypted_key_package.as_slice()))
        .collect();
    if supplied.len() != packages.len()
        || supplied.keys().copied().collect::<HashSet<_>>() != expected
    {
        tx.rollback().await?;
        return Ok(RevokeMemberResult::PackageCoverageMismatch);
    }

    let remaining_users: HashSet<Uuid> = sqlx::query_scalar(
        r#"
        SELECT user_id FROM security_space_members
        WHERE space_id = $1
          AND ($2::uuid IS NULL OR user_id <> $2)
          AND status = 'active'
        "#,
    )
    .bind(space_id)
    .bind(target_user_id)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let supplied_recovery: HashMap<Uuid, &[u8]> = recovery_packages
        .iter()
        .map(|package| (package.user_id, package.encrypted_key_package.as_slice()))
        .collect();
    if supplied_recovery.len() != recovery_packages.len()
        || supplied_recovery.keys().copied().collect::<HashSet<_>>() != remaining_users
    {
        tx.rollback().await?;
        return Ok(RevokeMemberResult::PackageCoverageMismatch);
    }

    // The service verified the signatures before this transaction. Lock the
    // authors after the space, as an append does, and require the keys that
    // were verified: a device revoked or rekeyed since then refuses the
    // rotation.
    let mut authors = snapshots
        .iter()
        .map(|snapshot| snapshot.author_device_id)
        .collect::<Vec<_>>();
    authors.sort_unstable();
    authors.dedup();
    let locked_signers: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(
        r#"
        SELECT id, signing_public_key
        FROM devices
        WHERE id = ANY($1) AND user_id = $2 AND status = 'active'
        ORDER BY id
        FOR SHARE
        "#,
    )
    .bind(&authors)
    .bind(actor_id)
    .fetch_all(&mut *tx)
    .await?;
    let signers_unchanged = locked_signers.len() == authors.len()
        && locked_signers
            .iter()
            .all(|(device_id, key)| signers.get(device_id) == Some(key));
    if !signers_unchanged {
        tx.rollback().await?;
        return Ok(RevokeMemberResult::PackageCoverageMismatch);
    }

    let expected_streams: HashSet<Uuid> =
        sqlx::query_scalar("SELECT DISTINCT stream_id FROM operation_log WHERE space_id = $1")
            .bind(space_id)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();
    let mut supplied_streams: HashSet<Uuid> = snapshots.iter().map(|item| item.stream_id).collect();
    if supplied_streams.len() != snapshots.len()
        || quarantined_streams
            .iter()
            .any(|stream_id| !supplied_streams.insert(*stream_id))
        || supplied_streams != expected_streams
    {
        tx.rollback().await?;
        return Ok(RevokeMemberResult::PackageCoverageMismatch);
    }

    // Under the space and owner locks, so no append moves the counters while
    // they are compared. An invite rotation may not pass a soft limit. A
    // removal must stay possible on a full log, so it may pass even the hard
    // limits, but then only with snapshots of at most twice the space's log
    // and 64 KiB: an honest removal re-encrypts the current state, which is
    // not larger than the log it came from (S3-SEC-4, C41). Since each such
    // removal may grow the log again, no removal may take the space or the
    // account past twice its hard limit (owner decision, 8 December 2026).
    let snapshot_bytes = snapshots.iter().try_fold(0_u64, |total, snapshot| {
        let charged = snapshot
            .nonce
            .len()
            .saturating_add(snapshot.ciphertext.len())
            .saturating_add(snapshot.signature.len())
            .saturating_add(OPERATION_STORAGE_OVERHEAD_BYTES);
        u64::try_from(charged)
            .ok()
            .and_then(|charged| total.checked_add(charged))
    });
    let counters = read_counters(&mut *tx, space_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("a locked space has no usage counters"))?;
    let (Some(snapshot_bytes), Ok(space_used), Ok(account_used)) = (
        snapshot_bytes,
        u64::try_from(counters.space_bytes),
        u64::try_from(counters.account_bytes),
    ) else {
        tx.rollback().await?;
        return Ok(RevokeMemberResult::QuotaExceeded);
    };
    if target_user_id.is_none() {
        let over = |used: u64, hard: u64| used.saturating_add(snapshot_bytes) > soft_limit(hard);
        if over(space_used, limits.space_hard) || over(account_used, limits.account_hard) {
            tx.rollback().await?;
            return Ok(RevokeMemberResult::QuotaExceeded);
        }
    } else {
        let over = |used: u64, hard: u64| used.saturating_add(snapshot_bytes) > hard;
        let past_ceiling = over(space_used, removal_ceiling(limits.space_hard))
            || over(account_used, removal_ceiling(limits.account_hard));
        // An eviction that adds no snapshot bytes is never refused for
        // storage, even above the ceiling after a lowered limit: removing a
        // member must always work. A refused removal is repeated by the
        // client without snapshots, every stream quarantined (owner decision,
        // 8 December 2026).
        if snapshot_bytes > 0
            && (past_ceiling
                || ((over(space_used, limits.space_hard)
                    || over(account_used, limits.account_hard))
                    && snapshot_bytes > removal_growth_bound(space_used)))
        {
            tx.rollback().await?;
            return Ok(RevokeMemberResult::RemovalTooLarge);
        }
    }

    let epoch = i32::try_from(new_key_epoch)?;
    sqlx::query(
        r#"
        INSERT INTO security_space_epochs (
            space_id, key_epoch, rotation_id, status, created_by,
            target_user_id, request_hash
        ) VALUES ($1, $2, $3, 'preparing', $4, $5, $6)
        "#,
    )
    .bind(space_id)
    .bind(epoch)
    .bind(rotation_id)
    .bind(actor_id)
    .bind(target_user_id)
    .bind(request_hash.as_slice())
    .execute(&mut *tx)
    .await?;

    if let Some(target_user_id) = target_user_id {
        sqlx::query(
            "UPDATE security_space_members SET status = 'revoked', revoked_at = now() WHERE space_id = $1 AND user_id = $2 AND status = 'active'",
        )
        .bind(space_id)
        .bind(target_user_id)
        .execute(&mut *tx)
        .await?;
    }

    let (device_ids, device_packages): (Vec<Uuid>, Vec<&[u8]>) = supplied.into_iter().unzip();
    let inserted = sqlx::query(
        r#"
        INSERT INTO security_space_device_keys (
            space_id, user_id, device_id, key_epoch, encrypted_key_package
        )
        SELECT $1, d.user_id, d.id, $2, package.encrypted_key_package
        FROM unnest($3::uuid[], $4::bytea[]) AS package(device_id, encrypted_key_package)
        JOIN devices d ON d.id = package.device_id AND d.status = 'active'
        JOIN security_space_members sm
          ON sm.space_id = $1 AND sm.user_id = d.user_id AND sm.status = 'active'
        "#,
    )
    .bind(space_id)
    .bind(epoch)
    .bind(&device_ids)
    .bind(&device_packages)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() != u64::try_from(device_ids.len())? {
        anyhow::bail!("remaining device became inactive during key rotation");
    }
    let (recovery_users, recovery_key_packages): (Vec<Uuid>, Vec<&[u8]>) =
        supplied_recovery.into_iter().unzip();
    sqlx::query(
        r#"
        INSERT INTO security_space_recovery_keys (
            space_id, user_id, key_epoch, encrypted_key_package
        )
        SELECT $1, package.user_id, $2, package.encrypted_key_package
        FROM unnest($3::uuid[], $4::bytea[]) AS package(user_id, encrypted_key_package)
        "#,
    )
    .bind(space_id)
    .bind(epoch)
    .bind(&recovery_users)
    .bind(&recovery_key_packages)
    .execute(&mut *tx)
    .await?;

    insert_rotation_snapshots(&mut tx, space_id, epoch, snapshots).await?;

    sqlx::query(
        r#"
        UPDATE security_space_invites
        SET revoked_at = now()
        WHERE space_id = $1 AND revoked_at IS NULL AND used_count < max_uses
        "#,
    )
    .bind(space_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE security_space_members SET key_epoch = $2 WHERE space_id = $1 AND status = 'active'",
    )
    .bind(space_id)
    .bind(epoch)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r#"
        UPDATE security_spaces
        SET current_key_epoch = $2,
            encrypted_metadata = $3,
            current_state_start_seq = $4
        WHERE id = $1
        "#,
    )
    .bind(space_id)
    .bind(epoch)
    .bind(new_encrypted_metadata)
    .bind(i64::try_from(base_space_seq)?)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r#"
        UPDATE security_space_epochs
        SET status = 'superseded', superseded_at = now()
        WHERE space_id = $1 AND key_epoch = $2
        "#,
    )
    .bind(space_id)
    .bind(current_epoch)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r#"
        UPDATE security_space_epochs
        SET status = 'committed', committed_at = now()
        WHERE space_id = $1 AND key_epoch = $2 AND rotation_id = $3
        "#,
    )
    .bind(space_id)
    .bind(epoch)
    .bind(rotation_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(RevokeMemberResult::Revoked)
}

/// Stores the snapshots with one sequence move and one insert. Ordered by
/// stream, they take the sequences after the space's current one, so the
/// same request always stores them the same way.
async fn insert_rotation_snapshots(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    epoch: i32,
    snapshots: &[OperationEnvelopeV1],
) -> anyhow::Result<()> {
    if snapshots.is_empty() {
        return Ok(());
    }
    let mut ordered = snapshots.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|snapshot| snapshot.stream_id);
    let count = i64::try_from(ordered.len())?;
    let end: i64 = sqlx::query_scalar(
        "UPDATE security_spaces SET next_sequence = next_sequence + $2 WHERE id = $1 RETURNING next_sequence",
    )
    .bind(space_id)
    .bind(count)
    .fetch_one(&mut **tx)
    .await?;
    let stream_ids = ordered
        .iter()
        .map(|item| item.stream_id)
        .collect::<Vec<_>>();
    let client_op_ids = ordered
        .iter()
        .map(|item| item.client_op_id)
        .collect::<Vec<_>>();
    let authors = ordered
        .iter()
        .map(|item| item.author_device_id)
        .collect::<Vec<_>>();
    let cipher_suites = ordered
        .iter()
        .map(|item| item.cipher_suite.as_db_value())
        .collect::<Vec<_>>();
    let nonces = ordered
        .iter()
        .map(|item| item.nonce.as_slice())
        .collect::<Vec<_>>();
    let ciphertexts = ordered
        .iter()
        .map(|item| item.ciphertext.as_slice())
        .collect::<Vec<_>>();
    let signatures = ordered
        .iter()
        .map(|item| item.signature.as_slice())
        .collect::<Vec<_>>();
    let inserted = sqlx::query(
        r#"
        INSERT INTO operation_log (
            space_id, space_seq, stream_id, client_op_id, author_device_id,
            key_epoch, envelope_kind, cipher_suite, nonce, ciphertext, signature
        )
        SELECT $1, $2 + snapshot.ordinality, snapshot.stream_id, snapshot.client_op_id,
               snapshot.author_device_id, $3, 'snapshot', snapshot.cipher_suite,
               snapshot.nonce, snapshot.ciphertext, snapshot.signature
        FROM unnest(
            $4::uuid[], $5::uuid[], $6::uuid[], $7::text[], $8::bytea[], $9::bytea[], $10::bytea[]
        ) WITH ORDINALITY AS snapshot(
            stream_id, client_op_id, author_device_id, cipher_suite, nonce, ciphertext,
            signature, ordinality
        )
        "#,
    )
    .bind(space_id)
    .bind(end - count)
    .bind(epoch)
    .bind(&stream_ids)
    .bind(&client_op_ids)
    .bind(&authors)
    .bind(&cipher_suites)
    .bind(&nonces)
    .bind(&ciphertexts)
    .bind(&signatures)
    .execute(&mut **tx)
    .await?;
    if inserted.rows_affected() != u64::try_from(count)? {
        anyhow::bail!("rotation stored a different number of snapshots than it received");
    }
    Ok(())
}

/// What a storage recount looked at and changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RecountSummary {
    /// Spaces recounted.
    pub(crate) spaces: u64,
    /// Space counters that differed from their log and were set to it.
    pub(crate) corrected_spaces: u64,
    /// Account counter updates that changed a value.
    pub(crate) corrected_accounts: u64,
}

/// Sets operation-storage counters to what the log really holds: a space's
/// counter to the sum of its log, its owner's to the sum of the owner's
/// spaces. Each space is recounted in its own transaction, locked in the
/// order writes lock (the space `FOR UPDATE`, then its owner), so appends and
/// rotations around it keep their charges exact. Without `space_id`, every
/// space is recounted, then every account left with a charge but no space.
pub(crate) async fn recount_storage_usage(
    pool: &PgPool,
    space_id: Option<Uuid>,
) -> anyhow::Result<RecountSummary> {
    let space_ids: Vec<Uuid> = match space_id {
        Some(space_id) => vec![space_id],
        None => {
            sqlx::query_scalar("SELECT id FROM security_spaces ORDER BY id")
                .fetch_all(pool)
                .await?
        }
    };
    let mut summary = RecountSummary::default();
    for space_id in space_ids {
        let mut tx = pool.begin().await?;
        let owner: Option<Uuid> = sqlx::query_scalar(
            "SELECT owner_user_id FROM security_spaces WHERE id = $1 FOR UPDATE",
        )
        .bind(space_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(owner) = owner else {
            // Purged since it was listed.
            tx.rollback().await?;
            continue;
        };
        sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        let corrected = sqlx::query(
            r#"
            UPDATE security_spaces space
            SET operation_bytes = recount.bytes
            FROM (
                SELECT COALESCE(sum(
                    octet_length(nonce) + octet_length(ciphertext) + octet_length(signature) + 192
                ), 0)::bigint AS bytes
                FROM operation_log
                WHERE space_id = $1
            ) recount
            WHERE space.id = $1 AND space.operation_bytes <> recount.bytes
            "#,
        )
        .bind(space_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let corrected_account = recount_account(&mut tx, owner).await?;
        tx.commit().await?;
        summary.spaces += 1;
        summary.corrected_spaces += corrected;
        summary.corrected_accounts += corrected_account;
    }
    if space_id.is_none() {
        let accounts: Vec<Uuid> = sqlx::query_scalar(
            r#"
            SELECT id FROM users account
            WHERE operation_bytes <> 0
              AND NOT EXISTS (
                  SELECT 1 FROM security_spaces WHERE owner_user_id = account.id
              )
            ORDER BY id
            "#,
        )
        .fetch_all(pool)
        .await?;
        for account in accounts {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
                .bind(account)
                .execute(&mut *tx)
                .await?;
            summary.corrected_accounts += recount_account(&mut tx, account).await?;
            tx.commit().await?;
        }
    }
    Ok(summary)
}

/// Sets an account's counter to the sum of its spaces' counters; the caller
/// holds the account row.
async fn recount_account(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    account: Uuid,
) -> anyhow::Result<u64> {
    Ok(sqlx::query(
        r#"
        UPDATE users account
        SET operation_bytes = recount.bytes
        FROM (
            SELECT COALESCE(sum(operation_bytes), 0)::bigint AS bytes
            FROM security_spaces
            WHERE owner_user_id = $1
        ) recount
        WHERE account.id = $1 AND account.operation_bytes <> recount.bytes
        "#,
    )
    .bind(account)
    .execute(&mut **tx)
    .await?
    .rows_affected())
}
