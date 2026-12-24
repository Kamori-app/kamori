-- The IP address and user agent of a session are read only while the session is
-- live, for the session list. Renewing or ending a session erases them; the
-- cleanup (maintenance.rs) erases, in batches, what is left: expired sessions,
-- and sessions ended by a server that did not erase them yet. The index is by
-- the time the session ended or expires: LEAST ignores NULL.
CREATE INDEX idx_refresh_tokens_address_ended
    ON refresh_tokens (LEAST(revoked_at, expires_at))
    WHERE user_agent IS NOT NULL OR ip_address IS NOT NULL;
