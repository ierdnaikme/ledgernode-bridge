-- The installation, its unlock slots, its one pairing and the keys only the vault holds.
-- The database wins over the gate whenever the two differ; the gate is rebuilt from these tables.

CREATE TABLE installation (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    connector_id BLOB NOT NULL CHECK(length(connector_id) = 16),
    storage_key_epoch INTEGER NOT NULL CHECK(storage_key_epoch BETWEEN 0 AND 9007199254740991),
    created_at INTEGER NOT NULL CHECK(created_at >= 0)
) STRICT;

-- One row per slot that can open the root. A passphrase slot carries its Argon2id salt and cost; a
-- device slot carries the recipient it belongs to. Code keeps exactly one passphrase slot; the indexes
-- below refuse a second passphrase, a second recovery code and a second slot for one recipient.
CREATE TABLE slots (
    slot_id BLOB PRIMARY KEY CHECK(length(slot_id) = 16),
    kind TEXT NOT NULL CHECK(kind IN ('device', 'passphrase', 'recovery')),
    recipient_id BLOB CHECK(recipient_id IS NULL OR length(recipient_id) = 16),
    public_key BLOB NOT NULL CHECK(length(public_key) = 65),
    wrapper_enc BLOB NOT NULL CHECK(length(wrapper_enc) = 65),
    wrapper_ct BLOB NOT NULL CHECK(length(wrapper_ct) = 48),
    argon2_memory_kib INTEGER,
    argon2_passes INTEGER,
    argon2_parallelism INTEGER,
    argon2_salt BLOB,
    created_at INTEGER NOT NULL CHECK(created_at >= 0),
    CHECK((kind = 'device') = (recipient_id IS NOT NULL)),
    CHECK((kind = 'passphrase') = (argon2_salt IS NOT NULL)),
    CHECK(kind <> 'passphrase' OR (
        length(argon2_salt) = 16
        AND argon2_memory_kib IS NOT NULL
        AND argon2_passes IS NOT NULL
        AND argon2_parallelism IS NOT NULL)),
    CHECK(kind = 'passphrase' OR (
        argon2_memory_kib IS NULL AND argon2_passes IS NULL AND argon2_parallelism IS NULL))
) STRICT;

CREATE UNIQUE INDEX slots_one_passphrase_idx ON slots(kind) WHERE kind = 'passphrase';
CREATE UNIQUE INDEX slots_one_recovery_idx ON slots(kind) WHERE kind = 'recovery';
CREATE UNIQUE INDEX slots_one_per_recipient_idx ON slots(recipient_id) WHERE recipient_id IS NOT NULL;

-- The one phone that is paired, if any. Its slot is the device slot of the same recipient.
CREATE TABLE pairing (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    recipient_id BLOB NOT NULL UNIQUE CHECK(length(recipient_id) = 16),
    slot_id BLOB NOT NULL REFERENCES slots(slot_id) CHECK(length(slot_id) = 16),
    installation_id BLOB NOT NULL CHECK(length(installation_id) = 16),
    token_sha256 BLOB NOT NULL CHECK(length(token_sha256) = 32),
    signing_key BLOB NOT NULL CHECK(length(signing_key) = 65),
    recipient_key BLOB NOT NULL CHECK(length(recipient_key) = 65),
    recipient_key_id BLOB NOT NULL CHECK(length(recipient_key_id) = 32),
    paired_at INTEGER NOT NULL CHECK(paired_at >= 0)
) STRICT;

-- Pairings that ended. A recipient listed here is never served again.
CREATE TABLE revoked_pairings (
    recipient_id BLOB PRIMARY KEY CHECK(length(recipient_id) = 16),
    revoked_at INTEGER NOT NULL CHECK(revoked_at >= 0)
) STRICT;

CREATE TABLE settings (
    key TEXT PRIMARY KEY CHECK(length(key) BETWEEN 1 AND 64),
    value TEXT NOT NULL CHECK(length(value) <= 4096),
    updated_at INTEGER NOT NULL CHECK(updated_at >= 0)
) STRICT;

-- The defaults the copied bank code reads, as ln-connector seeds them. The base URL stays empty until
-- the admin sets it.
INSERT INTO settings(key, value, updated_at) VALUES ('connector_base_url', '', 0);
INSERT INTO settings(key, value, updated_at) VALUES ('fetch_interval_seconds', '86400', 0);
INSERT INTO settings(key, value, updated_at) VALUES ('fetch_initial_history_days', '90', 0);

-- Facts about the vault itself. rotation_owed is set when a slot was removed or replaced and the new
-- root could not be made yet; every open tries again while it is set.
CREATE TABLE vault_state (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    rotation_owed INTEGER NOT NULL DEFAULT 0 CHECK(rotation_owed IN (0, 1))
) STRICT;

INSERT INTO vault_state(singleton, rotation_owed) VALUES (1, 0);

-- Private keys that never leave the vault: the bank-data key signs batches and the manifest.
CREATE TABLE private_keys (
    name TEXT PRIMARY KEY CHECK(name IN ('bank_data')),
    private_key BLOB NOT NULL CHECK(length(private_key) BETWEEN 1 AND 8192),
    public_key BLOB NOT NULL CHECK(length(public_key) BETWEEN 1 AND 8192),
    created_at INTEGER NOT NULL CHECK(created_at >= 0)
) STRICT;

-- The Enable Banking application keys, one row per key version, as ln-connector keeps them: a new key is
-- installed beside the old one, and the old one is removed once the new one works.
CREATE TABLE enable_banking_keys (
    fingerprint BLOB PRIMARY KEY CHECK(length(fingerprint) = 32),
    private_key_pkcs8 BLOB NOT NULL CHECK(length(private_key_pkcs8) BETWEEN 1 AND 65536),
    created_at INTEGER NOT NULL CHECK(created_at >= 0)
) STRICT;
