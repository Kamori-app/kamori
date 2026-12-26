-- The tables of the v2 log stand. Not a release migration: only a server built
-- with `log-v2` creates them, at its start.
-- A change here does not reach a stand that has the tables: drop the schema first.
CREATE SCHEMA IF NOT EXISTS log_v2;
CREATE TABLE IF NOT EXISTS log_v2.spaces (
    space_id UUID PRIMARY KEY,
    log_generation INTEGER NOT NULL CHECK (log_generation = 1),
    anchor BYTEA NOT NULL CHECK (octet_length(anchor) = 32),
    head_seq BIGINT NOT NULL CHECK (head_seq >= 0),
    head_log_hash BYTEA NOT NULL CHECK (octet_length(head_log_hash) = 32)
);
CREATE TABLE IF NOT EXISTS log_v2.entries (
    space_id UUID NOT NULL REFERENCES log_v2.spaces ON DELETE CASCADE,
    space_seq BIGINT NOT NULL CHECK (space_seq > 0),
    log_hash BYTEA NOT NULL CHECK (octet_length(log_hash) = 32),
    entry_hash BYTEA NOT NULL CHECK (octet_length(entry_hash) = 32),
    device_id UUID NOT NULL,
    chain_segment BIGINT NOT NULL CHECK (chain_segment > 0),
    position BIGINT NOT NULL CHECK (position > 0),
    content_kind SMALLINT NOT NULL,
    op_id UUID NOT NULL,
    op_taken BOOLEAN NOT NULL,
    body BYTEA NOT NULL,
    signature BYTEA NOT NULL,
    ciphertext BYTEA,
    -- Kinds below 0x80 are ordinary, the rest control.
    CHECK ((content_kind < 128) = (ciphertext IS NOT NULL)),
    PRIMARY KEY (space_id, space_seq),
    UNIQUE (space_id, entry_hash),
    UNIQUE (space_id, device_id, chain_segment, position)
);
CREATE UNIQUE INDEX IF NOT EXISTS entries_op_taken
    ON log_v2.entries (space_id, device_id, op_id) WHERE op_taken;
CREATE TABLE IF NOT EXISTS log_v2.evidence (
    space_id UUID NOT NULL REFERENCES log_v2.spaces ON DELETE CASCADE,
    space_seq BIGINT NOT NULL,          -- the manifest that names it
    entry_hash BYTEA NOT NULL CHECK (octet_length(entry_hash) = 32),
    body BYTEA NOT NULL,
    signature BYTEA NOT NULL,
    PRIMARY KEY (space_id, space_seq, entry_hash)
);
CREATE TABLE IF NOT EXISTS log_v2.packages (
    space_id UUID NOT NULL REFERENCES log_v2.spaces ON DELETE CASCADE,
    epoch_manifest BYTEA NOT NULL CHECK (octet_length(epoch_manifest) = 32),
    to_kind SMALLINT NOT NULL CHECK (to_kind IN (1, 2)),   -- device, recovery
    to_hash BYTEA NOT NULL CHECK (octet_length(to_hash) = 32),
    slot SMALLINT NOT NULL CHECK (slot IN (1, 2)),         -- first, last
    package BYTEA NOT NULL,
    issuer UUID NOT NULL,
    PRIMARY KEY (space_id, epoch_manifest, to_kind, to_hash, slot)
);
CREATE TABLE IF NOT EXISTS log_v2.package_requests (
    space_id UUID NOT NULL REFERENCES log_v2.spaces ON DELETE CASCADE,
    epoch_manifest BYTEA NOT NULL CHECK (octet_length(epoch_manifest) = 32),
    to_hash BYTEA NOT NULL CHECK (octet_length(to_hash) = 32),
    requested_at TIMESTAMPTZ NOT NULL,
    open BOOLEAN NOT NULL,
    PRIMARY KEY (space_id, epoch_manifest, to_hash)
);
CREATE TABLE IF NOT EXISTS log_v2.certificates (hash BYTEA PRIMARY KEY CHECK (octet_length(hash) = 32), body BYTEA NOT NULL, signature BYTEA NOT NULL);
CREATE TABLE IF NOT EXISTS log_v2.identities (hash BYTEA PRIMARY KEY CHECK (octet_length(hash) = 32), body BYTEA NOT NULL, signature BYTEA NOT NULL);
CREATE TABLE IF NOT EXISTS log_v2.readers (
    space_id UUID NOT NULL REFERENCES log_v2.spaces ON DELETE CASCADE,
    device_id UUID NOT NULL,
    last_seq BIGINT,                    -- the manifest that took it out
    PRIMARY KEY (space_id, device_id)
);
CREATE TABLE IF NOT EXISTS log_v2.named (
    space_id UUID NOT NULL REFERENCES log_v2.spaces ON DELETE CASCADE,
    kind SMALLINT NOT NULL CHECK (kind IN (1, 2)),        -- certificate, identity
    hash BYTEA NOT NULL CHECK (octet_length(hash) = 32),
    space_seq BIGINT NOT NULL,          -- the first entry that names it
    -- With the kind: nobody checks the identity of a member without devices, so
    -- a manifest may give the hash of a certificate there.
    PRIMARY KEY (space_id, kind, hash)
);
