-- Indexes for the batched cleanup of growing tables (maintenance.rs).
-- Each one serves the window column of one cleanup statement.
CREATE INDEX idx_refresh_tokens_replaced_by
    ON refresh_tokens (replaced_by_token_id)
    WHERE replaced_by_token_id IS NOT NULL;

CREATE INDEX idx_admin_sessions_expires_at
    ON admin_sessions (expires_at);
CREATE INDEX idx_admin_sessions_revoked_at
    ON admin_sessions (revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE INDEX idx_security_space_invites_expires_at
    ON security_space_invites (expires_at);

CREATE INDEX idx_security_events_created_at
    ON security_events (created_at);

CREATE INDEX idx_blob_egress_reservations_completed_at
    ON blob_egress_reservations (completed_at)
    WHERE completed_at IS NOT NULL;

CREATE INDEX idx_blob_egress_usage_buckets_window
    ON blob_egress_usage_buckets (window_kind, window_start);

CREATE INDEX idx_signup_completions_created_at
    ON signup_completions (created_at);
