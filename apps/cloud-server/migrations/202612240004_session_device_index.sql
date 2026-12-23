-- Deleting a device clears refresh_tokens.device_id (ON DELETE SET NULL).
CREATE INDEX idx_refresh_tokens_device
    ON refresh_tokens (device_id)
    WHERE device_id IS NOT NULL;
