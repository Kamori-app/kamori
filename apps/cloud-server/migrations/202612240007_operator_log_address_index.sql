-- The operators' log keeps its entries, but the cleanup (maintenance.rs) erases
-- their IP address and user agent after 90 days. The index holds only the
-- entries that still have one, so the cleanup does not read the whole log.
CREATE INDEX idx_admin_audit_address_created
    ON admin_audit_log (created_at)
    WHERE ip_address IS NOT NULL OR user_agent IS NOT NULL;
