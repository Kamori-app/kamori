-- The IP address and user agent of a session are read only while the session is
-- live, for the session list. The server erases them when it renews or ends a
-- session; this clears the rows written before it did.
UPDATE refresh_tokens
SET user_agent = NULL, ip_address = NULL
WHERE (revoked_at IS NOT NULL OR expires_at <= now())
  AND (user_agent IS NOT NULL OR ip_address IS NOT NULL);

-- Serves the cleanup that erases them from expired sessions (maintenance.rs).
CREATE INDEX idx_refresh_tokens_address_expiry
    ON refresh_tokens (expires_at)
    WHERE user_agent IS NOT NULL OR ip_address IS NOT NULL;
