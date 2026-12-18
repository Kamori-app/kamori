-- Charge operation storage once per statement instead of once per row: a key
-- rotation inserts thousands of snapshots in one statement, and a row trigger
-- updated the space and its owner twice per snapshot.
--
-- Replacing the triggers needs only the log, so the migration waits for the
-- log alone while holding nothing: an append in flight (space, account, then
-- log) finishes first, and the next one waits at the log until the new
-- triggers are in place. No lock is upgraded halfway.
LOCK TABLE operation_log IN ACCESS EXCLUSIVE MODE;

DROP TRIGGER IF EXISTS operation_storage_usage_insert ON operation_log;
DROP TRIGGER IF EXISTS operation_storage_usage_delete ON operation_log;
DROP FUNCTION IF EXISTS adjust_operation_storage_usage();

-- Each space is charged the sum of its inserted rows, and each owner the sum
-- of its spaces' charges. An empty statement (an `ON CONFLICT DO NOTHING`
-- that inserted nothing) updates no row.
CREATE OR REPLACE FUNCTION charge_inserted_operations() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    WITH charged AS (
        SELECT space_id,
               sum(octet_length(nonce) + octet_length(ciphertext) + octet_length(signature) + 192)::bigint AS bytes
        FROM inserted
        GROUP BY space_id
    ), spaces AS (
        UPDATE security_spaces space
        SET operation_bytes = space.operation_bytes + charged.bytes
        FROM charged
        WHERE space.id = charged.space_id
        RETURNING space.owner_user_id, charged.bytes
    )
    UPDATE users account
    SET operation_bytes = account.operation_bytes + owners.bytes
    FROM (
        SELECT owner_user_id, sum(bytes)::bigint AS bytes
        FROM spaces
        GROUP BY owner_user_id
    ) owners
    WHERE account.id = owners.owner_user_id;
    RETURN NULL;
END;
$$;

-- The owner is found through the space. When a space is purged, its log is
-- removed by the cascade after the space row is gone: the join finds no
-- space, and the account is released once, by the space's own BEFORE DELETE
-- trigger.
CREATE OR REPLACE FUNCTION release_removed_operations() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    WITH released AS (
        SELECT space_id,
               sum(octet_length(nonce) + octet_length(ciphertext) + octet_length(signature) + 192)::bigint AS bytes
        FROM removed
        GROUP BY space_id
    ), spaces AS (
        UPDATE security_spaces space
        SET operation_bytes = GREATEST(0, space.operation_bytes - released.bytes)
        FROM released
        WHERE space.id = released.space_id
        RETURNING space.owner_user_id, released.bytes
    )
    UPDATE users account
    SET operation_bytes = GREATEST(0, account.operation_bytes - owners.bytes)
    FROM (
        SELECT owner_user_id, sum(bytes)::bigint AS bytes
        FROM spaces
        GROUP BY owner_user_id
    ) owners
    WHERE account.id = owners.owner_user_id;
    RETURN NULL;
END;
$$;

CREATE TRIGGER operation_storage_usage_insert
AFTER INSERT ON operation_log
REFERENCING NEW TABLE AS inserted
FOR EACH STATEMENT EXECUTE FUNCTION charge_inserted_operations();
CREATE TRIGGER operation_storage_usage_delete
AFTER DELETE ON operation_log
REFERENCING OLD TABLE AS removed
FOR EACH STATEMENT EXECUTE FUNCTION release_removed_operations();
