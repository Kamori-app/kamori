use super::{LocalCache, scope_account};
use anyhow::{Context, Result};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use uuid::Uuid;

impl LocalCache {
    /// A newly authenticated session deliberately replaces only credential
    /// state. One transaction keeps an old OS anchor from seeing an empty gap.
    pub(crate) fn start_refresh_session(
        &self,
        endpoint: &str,
        account: &str,
        access: &str,
        refresh: &str,
    ) -> Result<()> {
        anyhow::ensure!(
            self.has_key(),
            "encrypted cache is required for token rotation"
        );
        self.write(|tx| {
            tx.execute("DELETE FROM refresh_rotation_attempt", [])?;
            // The new session is the answer to this stop. Other reasons are still true.
            tx.execute("UPDATE space_sync_status SET stopped_reason = NULL WHERE stopped_reason = 'session_ended'", [])?;
            tx.execute("INSERT INTO runtime_credentials (id, access_token, refresh_token, previous_refresh_hash) VALUES (1, ?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET access_token = excluded.access_token, refresh_token = excluded.refresh_token, previous_refresh_hash = excluded.previous_refresh_hash", params![access, refresh, Sha256::digest(refresh.as_bytes()).as_slice()])?;
            tx.execute("INSERT INTO refresh_credential_scope (id, endpoint, account) VALUES (1, ?1, ?2) ON CONFLICT(id) DO UPDATE SET endpoint = excluded.endpoint, account = excluded.account", params![endpoint, account])?;
            Ok(())
        })
    }

    /// A session of the web app, whose page keeps the tokens: only the account is
    /// written, so that its spaces can be remembered. As with
    /// [`Self::start_refresh_session`], the new session answers an ended one.
    pub(crate) fn start_web_session(&self, endpoint: &str, account: &str) -> Result<()> {
        anyhow::ensure!(self.has_key(), "encrypted cache is required for a session");
        anyhow::ensure!(!account.trim().is_empty(), "the account is required");
        self.write(|tx| {
            tx.execute("UPDATE space_sync_status SET stopped_reason = NULL WHERE stopped_reason = 'session_ended'", [])?;
            tx.execute("INSERT INTO refresh_credential_scope (id, endpoint, account) VALUES (1, ?1, ?2) ON CONFLICT(id) DO UPDATE SET endpoint = excluded.endpoint, account = excluded.account", params![endpoint, account])?;
            Ok(())
        })
    }

    /// Bind credential state to an endpoint before selecting or sending tokens.
    /// Legacy rows may only be claimed using an exact trusted generation anchor.
    pub(crate) fn bind_refresh_scope(
        &self,
        endpoint: &str,
        trusted_token: &str,
        account: Option<&str>,
    ) -> Result<()> {
        self.write(|tx| {
            let scope: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT endpoint, account FROM refresh_credential_scope WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            // Account attribution is established by desktop fresh signin/startup.
            // Unattributed FRB caches retain their existing lifecycle; the desktop
            // guard must not reinterpret mobile login or backend switches.
            if account.is_none() && scope.as_ref().is_none_or(|(_, stored)| stored.is_none()) {
                return Ok(());
            }
            if let Some((stored_endpoint, stored_account)) = &scope {
                anyhow::ensure!(
                    stored_endpoint == endpoint,
                    "refresh cache endpoint does not match configured endpoint"
                );
                if let (Some(stored), Some(supplied)) = (stored_account, account) {
                    anyhow::ensure!(
                        stored == supplied,
                        "refresh cache account does not match stored account"
                    );
                }
            }
            // Every desktop selection needs an exact generation anchor. Unknown
            // older tokens must never be retried with a new id (account-wide reuse).
            {
                let current: Option<(String, Vec<u8>)> = tx.query_row("SELECT refresh_token, previous_refresh_hash FROM runtime_credentials WHERE id = 1", [], |row| Ok((row.get(0)?, row.get(1)?))).optional()?;
                let pending: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT refresh_token_hash FROM refresh_rotation_attempt WHERE id = 1",
                        [],
                        |row| row.get(0),
                    )
                    .optional()?;
                let hash = Sha256::digest(trusted_token.as_bytes());
                let current_anchored = current.as_ref().is_none_or(|(token, previous)| {
                    token == trusted_token || previous.as_slice() == hash.as_slice()
                });
                let pending_anchored = pending.as_ref().is_none_or(|value| {
                    value.as_slice() == hash.as_slice()
                        || current.as_ref().is_some_and(|(token, _)| {
                            value.as_slice() == Sha256::digest(token.as_bytes()).as_slice()
                        })
                });
                anyhow::ensure!(
                    current_anchored && pending_anchored,
                    "legacy refresh cache has no trusted credential anchor"
                );
                tx.execute("INSERT INTO refresh_credential_scope (id, endpoint, account) VALUES (1, ?1, ?2) ON CONFLICT(id) DO UPDATE SET account = COALESCE(excluded.account, refresh_credential_scope.account)", params![endpoint, account])?;
            }
            Ok(())
        })
    }

    /// Recovers a refresh rotation only when the caller supplied either the
    /// stored token or its immediate predecessor. This prevents credentials
    /// from a previous account on the same backend/cache path being reused.
    pub(crate) fn recover_rotated_credentials(
        &self,
        supplied_refresh_token: Option<&str>,
    ) -> Result<Option<(String, String)>> {
        let Some(supplied) = supplied_refresh_token else {
            return Ok(None);
        };
        let row = self.read(|conn| {
            Ok(conn.query_row(
                "SELECT access_token, refresh_token, previous_refresh_hash FROM runtime_credentials WHERE id = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()?)
        })?;
        let Some((access_token, refresh_token, previous_hash)) = row else {
            return Ok(None);
        };
        let supplied_hash = Sha256::digest(supplied.as_bytes());
        if refresh_token == supplied || supplied_hash.as_slice() == previous_hash.as_slice() {
            Ok(Some((access_token, refresh_token)))
        } else {
            Ok(None)
        }
    }

    pub(crate) fn has_runtime_credentials(&self) -> Result<bool> {
        self.read(|conn| {
            Ok(conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM runtime_credentials WHERE id = 1)",
                [],
                |row| row.get(0),
            )?)
        })
    }

    /// Durably commits a rotated credential pair before the protected request
    /// is retried. The cache is SQLCipher-protected whenever auth persistence is
    /// enabled by desktop/mobile clients.
    pub(crate) fn store_rotated_credentials(
        &self,
        previous_refresh_token: &str,
        access_token: &str,
        refresh_token: &str,
    ) -> Result<()> {
        anyhow::ensure!(
            self.has_key(),
            "encrypted cache is required for token rotation"
        );
        self.write(|transaction| {
            transaction.execute(
                r#"
            INSERT INTO runtime_credentials (
                id, access_token, refresh_token, previous_refresh_hash
            ) VALUES (1, ?1, ?2, ?3)
            ON CONFLICT(id) DO UPDATE SET
                access_token = excluded.access_token,
                refresh_token = excluded.refresh_token,
                previous_refresh_hash = excluded.previous_refresh_hash
            "#,
                params![
                    access_token,
                    refresh_token,
                    Sha256::digest(previous_refresh_token.as_bytes()).as_slice(),
                ],
            )?;
            transaction.execute(
                "DELETE FROM refresh_rotation_attempt WHERE id = 1 AND refresh_token_hash = ?1",
                params![Sha256::digest(previous_refresh_token.as_bytes()).as_slice()],
            )?;
            Ok(())
        })
    }

    /// Returns one crash-stable random identity for rotating this exact token.
    /// The row is committed before any network request is sent and is retained
    /// until the matching replacement credentials are durably committed.
    pub(crate) fn begin_refresh_rotation(&self, refresh_token: &str) -> Result<Uuid> {
        self.begin_refresh_rotation_with_fallback(refresh_token, Uuid::new_v4())
    }

    pub(crate) fn begin_refresh_rotation_with_fallback(
        &self,
        refresh_token: &str,
        fallback: Uuid,
    ) -> Result<Uuid> {
        anyhow::ensure!(
            self.has_key(),
            "encrypted cache is required for token rotation"
        );
        let token_hash = Sha256::digest(refresh_token.as_bytes()).to_vec();
        self.write(|transaction| {
            let existing: Option<(Vec<u8>, String)> = transaction
                .query_row(
                    "SELECT refresh_token_hash, rotation_request_id FROM refresh_rotation_attempt WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((stored_hash, request_id)) = existing
                && stored_hash == token_hash
            {
                let request_id = Uuid::parse_str(&request_id)
                    .context("parse persisted refresh rotation request id")?;
                return Ok(request_id);
            }

            let request_id = fallback;
            transaction.execute(
                r#"
                INSERT INTO refresh_rotation_attempt (id, refresh_token_hash, rotation_request_id)
                VALUES (1, ?1, ?2)
                ON CONFLICT(id) DO UPDATE SET
                    refresh_token_hash = excluded.refresh_token_hash,
                    rotation_request_id = excluded.rotation_request_id
                "#,
                params![token_hash, request_id.to_string()],
            )?;
            Ok(request_id)
        })
    }

    pub(crate) fn clear_runtime_credentials(&self) -> Result<()> {
        self.write(|transaction| {
            // The keys of the account that is leaving go first: the scope that names
            // the account is deleted below.
            let account = scope_account(transaction)?;
            transaction.execute(
                "DELETE FROM remembered_spaces WHERE account = ?1",
                params![account],
            )?;
            transaction.execute("DELETE FROM runtime_credentials WHERE id = 1", [])?;
            transaction.execute("DELETE FROM refresh_credential_scope WHERE id = 1", [])?;
            transaction.execute("DELETE FROM refresh_rotation_attempt WHERE id = 1", [])?;
            Ok(())
        })
    }
}
