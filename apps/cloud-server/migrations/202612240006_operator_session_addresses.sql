-- Nobody reads the address of an operator's session: the operators' log has it
-- now. The server no longer fills these columns, and this erases what they
-- hold. The table has only the sign-ins of the last 30 days.
--
-- The columns stay for one more release: until it is updated, the previous
-- server names them when an operator signs in. The next release drops them:
--   ALTER TABLE admin_sessions DROP COLUMN user_agent, DROP COLUMN ip_address;
UPDATE admin_sessions
SET user_agent = NULL, ip_address = NULL
WHERE user_agent IS NOT NULL OR ip_address IS NOT NULL;
