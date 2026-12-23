-- Deleting an account deletes its devices, except those whose operations stay
-- in other people's spaces; the cleanup (maintenance.rs) deletes these once the
-- last of their operations is gone. This index and the next one serve it. One
-- index per migration: a transaction that locks two tables can deadlock with
-- the server that is still running.
CREATE INDEX idx_users_deleted
    ON users (id)
    WHERE deleted_at IS NOT NULL;
