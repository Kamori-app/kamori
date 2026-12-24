CREATE INDEX idx_devices_user_revoked
    ON devices (user_id)
    WHERE status = 'revoked';
