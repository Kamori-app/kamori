-- The operators' log records where an operator signed in and reauthenticated
-- from: the IP address, for which it already has a column, and the user agent.
ALTER TABLE admin_audit_log
    ADD COLUMN user_agent TEXT;
