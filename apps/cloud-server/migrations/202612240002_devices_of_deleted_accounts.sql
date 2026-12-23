-- Deleting an account deletes its devices, except those whose operations stay
-- in other people's spaces; the cleanup (maintenance.rs) deletes these once the
-- last of their operations is gone. The first two indexes serve that cleanup.
CREATE INDEX idx_users_deleted
    ON users (id)
    WHERE deleted_at IS NOT NULL;
CREATE INDEX idx_devices_user_revoked
    ON devices (user_id)
    WHERE status = 'revoked';

-- Deleting a device clears refresh_tokens.device_id (ON DELETE SET NULL).
CREATE INDEX idx_refresh_tokens_device
    ON refresh_tokens (device_id)
    WHERE device_id IS NOT NULL;
