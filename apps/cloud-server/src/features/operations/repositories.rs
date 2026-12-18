//! Atomic, idempotent operation-log persistence.

use kamori_crypto::operation_envelope::{EnvelopeCipherSuite, EnvelopeKind, OperationEnvelopeV1};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::features::common::{
    SpaceRefusal,
    storage::{Counters, read_counters},
};

use super::dto::StoredOperation;

// Conservative accounting for UUIDs, timestamps, row headers, and the two
// idempotency/catch-up indexes in addition to the variable encrypted bytes.
pub(crate) const OPERATION_STORAGE_OVERHEAD_BYTES: usize = 192;

pub(crate) enum AppendResult {
    Accepted(u64),
    Duplicate(u64),
    ConflictingDuplicate,
    Refused(SpaceRefusal),
    StorageQuotaExceeded,
}

pub(crate) struct OperationPage {
    pub(crate) operations: Vec<StoredOperation>,
    pub(crate) effective_since: u64,
    /// The log's counters in the page's own snapshot.
    pub(crate) counters: Counters,
}

/// Everything about one caller, space and author device that decides a write.
struct AppendState {
    member_status: String,
    role: String,
    space_status: String,
    current_key_epoch: i32,
    device_status: Option<String>,
    signing_public_key: Option<Vec<u8>>,
}

impl AppendState {
    /// The refusals that do not depend on the operation itself, in the order
    /// clients are told about them. `NoAccess` for a foreign device keeps an
    /// outsider's answer identical whether or not the space exists.
    fn check_membership(&self) -> Result<(), SpaceRefusal> {
        if self.member_status != "active" {
            return Err(SpaceRefusal::MembershipEnded);
        }
        if self.space_status != "active" {
            return Err(SpaceRefusal::SpaceTrashed);
        }
        match self.device_status.as_deref() {
            None => Err(SpaceRefusal::NoAccess),
            Some("active") => Ok(()),
            Some(_) => Err(SpaceRefusal::DeviceRevoked),
        }
    }
}

async fn load_append_state(
    executor: impl sqlx::PgExecutor<'_>,
    user_id: Uuid,
    envelope: &OperationEnvelopeV1,
) -> anyhow::Result<Option<AppendState>> {
    let row = sqlx::query(
        r#"
        SELECT sm.status AS member_status, sm.role, s.status AS space_status,
               s.current_key_epoch, d.status AS device_status, d.signing_public_key
        FROM security_spaces s
        JOIN security_space_members sm ON sm.space_id = s.id AND sm.user_id = $2
        LEFT JOIN devices d ON d.id = $3 AND d.user_id = $2
        WHERE s.id = $1
        "#,
    )
    .bind(envelope.space_id)
    .bind(user_id)
    .bind(envelope.author_device_id)
    .fetch_optional(executor)
    .await?;
    row.map(|row| {
        Ok(AppendState {
            member_status: row.try_get("member_status")?,
            role: row.try_get("role")?,
            space_status: row.try_get("space_status")?,
            current_key_epoch: row.try_get("current_key_epoch")?,
            device_status: row.try_get("device_status")?,
            signing_public_key: row.try_get("signing_public_key")?,
        })
    })
    .transpose()
}

/// What the unlocked pre-check knows about a write once membership, space and
/// device have passed.
pub(crate) struct AppendPrecheck {
    pub(crate) signing_public_key: Vec<u8>,
    pub(crate) can_write: bool,
    pub(crate) current_key_epoch: u32,
}

/// Unlocked pre-check that yields the key to verify the signature with, and
/// the role and epoch as committed. Role and epoch decide under the locks only
/// for an operation the log may already hold, because an exact retry of an
/// accepted operation must survive both changing.
pub(crate) async fn load_append_signing_key(
    pool: &PgPool,
    user_id: Uuid,
    envelope: &OperationEnvelopeV1,
) -> anyhow::Result<Result<AppendPrecheck, SpaceRefusal>> {
    let Some(state) = load_append_state(pool, user_id, envelope).await? else {
        return Ok(Err(SpaceRefusal::NoAccess));
    };
    if let Err(refusal) = state.check_membership() {
        return Ok(Err(refusal));
    }
    let Some(signing_public_key) = state.signing_public_key else {
        return Ok(Err(SpaceRefusal::NoAccess));
    };
    Ok(Ok(AppendPrecheck {
        signing_public_key,
        can_write: matches!(state.role.as_str(), "owner" | "editor"),
        current_key_epoch: u32::try_from(state.current_key_epoch)?,
    }))
}

/// Whether the log already holds an operation with this id, read without a
/// lock. An insert still in flight is not seen.
pub(crate) async fn operation_exists(
    pool: &PgPool,
    envelope: &OperationEnvelopeV1,
) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM operation_log WHERE space_id = $1 AND client_op_id = $2)",
    )
    .bind(envelope.space_id)
    .bind(envelope.client_op_id)
    .fetch_one(pool)
    .await?)
}

pub(crate) async fn append_operation(
    pool: &PgPool,
    user_id: Uuid,
    envelope: &OperationEnvelopeV1,
    space_storage_limit: u64,
    account_storage_limit: u64,
) -> anyhow::Result<AppendResult> {
    let mut transaction = pool.begin().await?;

    // Serialize retries of the same client operation before allocating a
    // transport sequence. The unique constraint remains the final authority;
    // this lock prevents duplicate races from consuming sequence numbers.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 733))")
        .bind(format!("{}:{}", envelope.space_id, envelope.client_op_id))
        .execute(&mut *transaction)
        .await?;

    // Acquire the strongest space lock before any account or device row. This
    // serializes distinct appends without competing SHARE-to-UPDATE upgrades.
    // The row is taken by id alone: the refusal reason is decided below, once
    // every lock is held.
    let space_exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM security_spaces WHERE id = $1 FOR UPDATE")
            .bind(envelope.space_id)
            .fetch_optional(&mut *transaction)
            .await?;
    if space_exists.is_none() {
        return Ok(AppendResult::Refused(SpaceRefusal::NoAccess));
    }

    // Account security mutations acquire the user before the device. Preserve
    // that order here, while retaining the quota paths' space-before-account
    // order. NO KEY UPDATE also permits concurrent FK references to the owner.
    sqlx::query(
        "SELECT u.id FROM users u JOIN security_spaces s ON s.owner_user_id = u.id WHERE s.id = $1 FOR NO KEY UPDATE OF u",
    )
    .bind(envelope.space_id)
    .execute(&mut *transaction)
    .await?;

    // Keep the member and device locks through the final write or retry result.
    sqlx::query(
        "SELECT id FROM security_space_members WHERE space_id = $1 AND user_id = $2 FOR SHARE",
    )
    .bind(envelope.space_id)
    .bind(user_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("SELECT id FROM devices WHERE id = $1 AND user_id = $2 FOR SHARE")
        .bind(envelope.author_device_id)
        .bind(user_id)
        .execute(&mut *transaction)
        .await?;

    // Locks first, conditions second: membership, space, device, exact retry,
    // role, epoch, quota.
    let state = load_append_state(&mut *transaction, user_id, envelope).await?;
    let refusal = match &state {
        None => Some(SpaceRefusal::NoAccess),
        Some(state) => state.check_membership().err(),
    };
    if let Some(refusal) = refusal {
        transaction.rollback().await?;
        return Ok(AppendResult::Refused(refusal));
    }
    let state = state.expect("membership check passed");

    if let Some(existing) = select_by_client_id(&mut transaction, envelope).await? {
        let result = if existing.envelope == *envelope {
            AppendResult::Duplicate(existing.space_seq)
        } else {
            AppendResult::ConflictingDuplicate
        };
        transaction.commit().await?;
        return Ok(result);
    }

    if !matches!(state.role.as_str(), "owner" | "editor") {
        transaction.rollback().await?;
        return Ok(AppendResult::Refused(SpaceRefusal::ReadOnly));
    }
    if state.current_key_epoch != i32::try_from(envelope.key_epoch)? {
        transaction.rollback().await?;
        return Ok(AppendResult::Refused(SpaceRefusal::StaleEpoch));
    }

    let charged_bytes = i64::try_from(
        envelope
            .nonce
            .len()
            .saturating_add(envelope.ciphertext.len())
            .saturating_add(envelope.signature.len())
            .saturating_add(OPERATION_STORAGE_OVERHEAD_BYTES),
    )?;
    let quota_available = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT s.operation_bytes + $2 <= $3
           AND u.operation_bytes + $2 <= $4
        FROM security_spaces s
        JOIN users u ON u.id = s.owner_user_id
        WHERE s.id = $1
        FOR NO KEY UPDATE OF u
        "#,
    )
    .bind(envelope.space_id)
    .bind(charged_bytes)
    .bind(i64::try_from(space_storage_limit)?)
    .bind(i64::try_from(account_storage_limit)?)
    .fetch_optional(&mut *transaction)
    .await?
    .unwrap_or(false);
    if !quota_available {
        transaction.rollback().await?;
        return Ok(AppendResult::StorageQuotaExceeded);
    }

    // Membership, role, device and epoch were checked under the locks above.
    let next_sequence: i64 = sqlx::query_scalar(
        "UPDATE security_spaces SET next_sequence = next_sequence + 1 WHERE id = $1 RETURNING next_sequence",
    )
    .bind(envelope.space_id)
    .fetch_one(&mut *transaction)
    .await?;

    let inserted: Option<i64> = sqlx::query_scalar(
        r#"
        INSERT INTO operation_log (
            space_id, space_seq, stream_id, client_op_id, author_device_id,
            key_epoch, envelope_kind, cipher_suite, nonce, ciphertext, signature
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        ON CONFLICT (space_id, client_op_id) DO NOTHING
        RETURNING space_seq
        "#,
    )
    .bind(envelope.space_id)
    .bind(next_sequence)
    .bind(envelope.stream_id)
    .bind(envelope.client_op_id)
    .bind(envelope.author_device_id)
    .bind(i32::try_from(envelope.key_epoch)?)
    .bind(envelope.envelope_kind.as_db_value())
    .bind(envelope.cipher_suite.as_db_value())
    .bind(&envelope.nonce)
    .bind(&envelope.ciphertext)
    .bind(&envelope.signature)
    .fetch_optional(&mut *transaction)
    .await?;

    let result = if let Some(sequence) = inserted {
        AppendResult::Accepted(u64::try_from(sequence)?)
    } else {
        let existing = select_by_client_id(&mut transaction, envelope)
            .await?
            .ok_or_else(|| anyhow::anyhow!("operation idempotency lookup failed"))?;
        if existing.envelope == *envelope {
            AppendResult::Duplicate(existing.space_seq)
        } else {
            AppendResult::ConflictingDuplicate
        }
    };
    transaction.commit().await?;
    Ok(result)
}

/// One page read in one read-only snapshot: first the sizes of its rows,
/// then, once the response budget is reserved, their payloads.
pub(crate) struct PageRead {
    transaction: sqlx::Transaction<'static, sqlx::Postgres>,
    space_id: Uuid,
    effective_since: u64,
}

/// The rows a page will hold, chosen by their sizes before any payload is
/// read.
pub(crate) struct PagePlan {
    pub(crate) rows: u64,
    /// The nonces, ciphertexts and signatures of those rows.
    pub(crate) payload_bytes: u64,
    last_seq: Option<i64>,
}

/// Decides read access in a new snapshot; `Err` inside is a refusal.
pub(crate) async fn open_page_read(
    pool: &PgPool,
    user_id: Uuid,
    space_id: Uuid,
    since: u64,
) -> anyhow::Result<Result<PageRead, SpaceRefusal>> {
    let mut transaction = begin_read_snapshot(pool).await?;
    let history_start_seq = match read_access(&mut transaction, user_id, space_id).await? {
        Ok(history_start_seq) => history_start_seq,
        Err(refusal) => {
            transaction.rollback().await?;
            return Ok(Err(refusal));
        }
    };
    Ok(Ok(PageRead {
        transaction,
        space_id,
        effective_since: since.max(u64::try_from(history_start_seq)?),
    }))
}

impl PageRead {
    /// Chooses the page without reading payloads: at most `limit` rows
    /// after the cursor whose sizes, 192 bytes each added, stay within
    /// `max_page_bytes`; the first row always, whatever its size.
    pub(crate) async fn plan(
        &mut self,
        limit: u16,
        max_page_bytes: u64,
    ) -> anyhow::Result<PagePlan> {
        let row = sqlx::query(
            r#"
            WITH candidates AS (
                SELECT space_seq,
                       octet_length(nonce) + octet_length(ciphertext) +
                       octet_length(signature) AS payload_bytes,
                       row_number() OVER (ORDER BY space_seq ASC) AS page_row,
                       sum(
                           octet_length(nonce) + octet_length(ciphertext) +
                           octet_length(signature) + 192
                       ) OVER (ORDER BY space_seq ASC) AS cumulative_bytes
                FROM operation_log
                WHERE space_id = $1 AND space_seq > $2
                ORDER BY space_seq ASC
                LIMIT $3
            )
            SELECT count(*)::bigint AS rows,
                   coalesce(sum(payload_bytes), 0)::bigint AS payload_bytes,
                   max(space_seq) AS last_seq
            FROM candidates
            WHERE cumulative_bytes <= $4 OR page_row = 1
            "#,
        )
        .bind(self.space_id)
        .bind(i64::try_from(self.effective_since)?)
        .bind(i64::from(limit))
        .bind(i64::try_from(max_page_bytes)?)
        .fetch_one(&mut *self.transaction)
        .await?;
        Ok(PagePlan {
            rows: u64::try_from(row.try_get::<i64, _>("rows")?)?,
            payload_bytes: u64::try_from(row.try_get::<i64, _>("payload_bytes")?)?,
            last_seq: row.try_get("last_seq")?,
        })
    }

    /// Reads the planned rows, in the plan's snapshot, one at a time: each
    /// database row is freed once its operation is built.
    pub(crate) async fn fetch(mut self, plan: &PagePlan) -> anyhow::Result<OperationPage> {
        use futures_util::TryStreamExt;

        let mut operations = Vec::with_capacity(usize::try_from(plan.rows)?);
        if let Some(last_seq) = plan.last_seq {
            let mut rows = sqlx::query(
                r#"
                SELECT space_seq, stream_id, client_op_id, author_device_id, key_epoch,
                       envelope_kind, cipher_suite, nonce, ciphertext, signature,
                       (extract(epoch FROM received_at) * 1000)::bigint AS received_at_ms
                FROM operation_log
                WHERE space_id = $1 AND space_seq > $2 AND space_seq <= $3
                ORDER BY space_seq ASC
                "#,
            )
            .bind(self.space_id)
            .bind(i64::try_from(self.effective_since)?)
            .bind(last_seq)
            .fetch(&mut *self.transaction);
            while let Some(row) = rows.try_next().await? {
                operations.push(operation_from_row(self.space_id, &row)?);
            }
        }
        anyhow::ensure!(
            operations.len() as u64 == plan.rows,
            "a page's rows changed within its snapshot"
        );
        let counters = read_counters(&mut *self.transaction, self.space_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("a readable space has no usage counters"))?;
        self.transaction.commit().await?;
        Ok(OperationPage {
            operations,
            effective_since: self.effective_since,
            counters,
        })
    }
}

/// A page without a response budget, for tests.
#[cfg(test)]
pub(crate) async fn list_operations(
    pool: &PgPool,
    user_id: Uuid,
    space_id: Uuid,
    since: u64,
    limit: u16,
    max_page_bytes: u64,
) -> anyhow::Result<Result<OperationPage, SpaceRefusal>> {
    let mut read = match open_page_read(pool, user_id, space_id, since).await? {
        Ok(read) => read,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let plan = read.plan(limit, max_page_bytes).await?;
    Ok(Ok(read.fetch(&plan).await?))
}

/// Opens a read-only transaction whose every statement sees one snapshot. It
/// takes no row lock, so a rotation or redemption holding the space does not
/// delay it; it answers from what was committed when its first query ran.
pub(crate) async fn begin_read_snapshot(
    pool: &PgPool,
) -> anyhow::Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    Ok(pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .await?)
}

/// Decides a read in the snapshot of `begin_read_snapshot` and returns the
/// first sequence the member may see. The refusals come in the order of the
/// writes: never listed, membership ended, space trashed.
pub(crate) async fn read_access(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    space_id: Uuid,
) -> anyhow::Result<Result<i64, SpaceRefusal>> {
    let row = sqlx::query(
        r#"
        SELECT sm.history_start_seq, sm.status AS member_status, s.status AS space_status
        FROM security_space_members sm
        JOIN security_spaces s ON s.id = sm.space_id
        WHERE sm.space_id = $1
          AND sm.user_id = $2
        "#,
    )
    .bind(space_id)
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(row) = row else {
        return Ok(Err(SpaceRefusal::NoAccess));
    };
    let member_status: String = row.try_get("member_status")?;
    let space_status: String = row.try_get("space_status")?;
    if member_status != "active" {
        return Ok(Err(SpaceRefusal::MembershipEnded));
    }
    if space_status != "active" {
        return Ok(Err(SpaceRefusal::SpaceTrashed));
    }
    Ok(Ok(row.try_get("history_start_seq")?))
}

async fn select_by_client_id(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    envelope: &OperationEnvelopeV1,
) -> anyhow::Result<Option<StoredOperation>> {
    let row = sqlx::query(
        r#"
        SELECT space_seq, stream_id, client_op_id, author_device_id, key_epoch,
               envelope_kind, cipher_suite, nonce, ciphertext, signature,
               (extract(epoch FROM received_at) * 1000)::bigint AS received_at_ms
        FROM operation_log
        WHERE space_id = $1 AND client_op_id = $2
        "#,
    )
    .bind(envelope.space_id)
    .bind(envelope.client_op_id)
    .fetch_optional(&mut **transaction)
    .await?;
    row.as_ref()
        .map(|row| operation_from_row(envelope.space_id, row))
        .transpose()
}

fn operation_from_row(
    space_id: Uuid,
    row: &sqlx::postgres::PgRow,
) -> anyhow::Result<StoredOperation> {
    let key_epoch: i32 = row.try_get("key_epoch")?;
    let envelope_kind: String = row.try_get("envelope_kind")?;
    let cipher_suite: String = row.try_get("cipher_suite")?;
    let space_seq: i64 = row.try_get("space_seq")?;
    Ok(StoredOperation {
        space_seq: u64::try_from(space_seq)?,
        received_at_unix_ms: row.try_get("received_at_ms")?,
        envelope: OperationEnvelopeV1 {
            space_id,
            stream_id: row.try_get("stream_id")?,
            client_op_id: row.try_get("client_op_id")?,
            author_device_id: row.try_get("author_device_id")?,
            key_epoch: u32::try_from(key_epoch)?,
            envelope_kind: EnvelopeKind::from_db_value(&envelope_kind)?,
            cipher_suite: EnvelopeCipherSuite::from_db_value(&cipher_suite)?,
            nonce: row.try_get("nonce")?,
            ciphertext: row.try_get("ciphertext")?,
            signature: row.try_get("signature")?,
        },
    })
}
