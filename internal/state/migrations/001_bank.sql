-- Bank, fetch and credential tables, exactly as ln-connector's schema leaves them after its migration
-- 017. A test compares every statement below, byte for byte, with a dump of that schema
-- (testdata/ln-connector-schema.tsv), so the copied bank code keeps the tables it was written for.
-- Columns that ln-connector added later stay where its ALTER TABLE statements put them.
--
-- Tables of ln-connector that Bridge leaves out, and why:
--   ack_idempotency, exports, recipients: several phones and the download window; Bridge has one
--     pairing and its own outbox (003_outbox.sql)
--   admin, admin_login_failures, admin_login_security, admin_sessions: the admin account; Bridge
--     signs in with the passphrase and keeps sessions in memory
--   bootstrap_tokens, pairing_sessions: staging of a pairing; Bridge pairs from a terminal
--   connector_identity, connector_signing_keys, device_tokens, unlock_slots, storage_metadata:
--     sealed-storage activation; Bridge keeps its own (002_vault.sql)
--   enable_banking_keys, settings: re-homed in 002_vault.sql
--   schema_migrations: the runner makes its own ledger

CREATE TABLE bank_connections (
    id BLOB PRIMARY KEY CHECK(length(id) = 16),
    eb_session_id TEXT NOT NULL CHECK(length(eb_session_id) BETWEEN 1 AND 256),
    aspsp_name TEXT NOT NULL CHECK(length(aspsp_name) BETWEEN 1 AND 128),
    aspsp_country TEXT NOT NULL CHECK(length(aspsp_country) = 2),
    valid_until INTEGER CHECK(valid_until IS NULL OR valid_until >= 0),
    created_at INTEGER NOT NULL CHECK(created_at >= 0),
    updated_at INTEGER NOT NULL CHECK(updated_at >= created_at)
, next_fetch_at INTEGER, last_fetch_at INTEGER, last_fetch_class TEXT, last_fetch_unusable INTEGER NOT NULL DEFAULT 0, last_fetch_ambiguous INTEGER NOT NULL DEFAULT 0
    CHECK(last_fetch_ambiguous >= 0), disconnected_at INTEGER
    CHECK(disconnected_at IS NULL OR disconnected_at >= created_at), revocation_confirmed INTEGER NOT NULL DEFAULT 0
    CHECK(revocation_confirmed IN (0, 1)), last_fetch_out_of_window INTEGER NOT NULL DEFAULT 0
    CHECK(last_fetch_out_of_window >= 0), provider TEXT NOT NULL DEFAULT 'enable_banking'
    CHECK(provider IN ('enable_banking', 'gocardless')), institution_id TEXT
    CHECK(institution_id IS NULL OR length(institution_id) BETWEEN 1 AND 128), max_historical_days INTEGER
    CHECK(max_historical_days IS NULL OR max_historical_days BETWEEN 1 AND 730), last_fetch_superseded INTEGER NOT NULL DEFAULT 0
    CHECK(last_fetch_superseded >= 0), last_fetch_replaced INTEGER NOT NULL DEFAULT 0
    CHECK(last_fetch_replaced >= 0), last_fetch_vanished INTEGER NOT NULL DEFAULT 0
    CHECK(last_fetch_vanished >= 0), last_fetch_vanish_guard INTEGER NOT NULL DEFAULT 0
    CHECK(last_fetch_vanish_guard >= 0)) STRICT;

CREATE INDEX bank_connections_active_schedule_idx
ON bank_connections(disconnected_at, next_fetch_at);

CREATE TABLE auth_sessions (
    state_sha256 BLOB PRIMARY KEY CHECK(length(state_sha256) = 32),
    aspsp_name TEXT NOT NULL CHECK(length(aspsp_name) BETWEEN 1 AND 128),
    aspsp_country TEXT NOT NULL CHECK(length(aspsp_country) = 2),
    connection_id BLOB REFERENCES bank_connections(id) ON DELETE CASCADE,
    requested_valid_until INTEGER NOT NULL CHECK(requested_valid_until >= 0),
    status TEXT NOT NULL CHECK(status IN ('pending', 'completed', 'failed')),
    created_at INTEGER NOT NULL CHECK(created_at >= 0),
    expires_at INTEGER NOT NULL CHECK(expires_at > created_at),
    completed_at INTEGER CHECK(completed_at IS NULL OR completed_at >= created_at), failure_stage TEXT
    CHECK(failure_stage IS NULL OR failure_stage IN ('request', 'callback', 'expired')), provider TEXT NOT NULL DEFAULT 'enable_banking'
    CHECK(provider IN ('enable_banking', 'gocardless')), institution_id TEXT
    CHECK(institution_id IS NULL OR length(institution_id) BETWEEN 1 AND 128), max_historical_days INTEGER
    CHECK(max_historical_days IS NULL OR max_historical_days BETWEEN 1 AND 730), requisition_id TEXT
    CHECK(requisition_id IS NULL OR length(requisition_id) BETWEEN 1 AND 256),
    CHECK(
        (status = 'pending' AND completed_at IS NULL)
        OR (status <> 'pending' AND completed_at IS NOT NULL)
    )
) STRICT;

CREATE INDEX auth_sessions_expires_at_idx ON auth_sessions(expires_at);

CREATE TABLE bank_accounts (
    source_account_key BLOB PRIMARY KEY CHECK(length(source_account_key) = 16),
    connection_id BLOB NOT NULL REFERENCES bank_connections(id) ON DELETE CASCADE,
    eb_account_uid TEXT NOT NULL CHECK(length(eb_account_uid) BETWEEN 1 AND 256),
    identification_hash TEXT CHECK(
        identification_hash IS NULL OR length(identification_hash) BETWEEN 1 AND 256
    ),
    name TEXT NOT NULL CHECK(length(name) <= 500),
    currency TEXT NOT NULL CHECK(length(currency) = 3),
    iban_masked TEXT NOT NULL CHECK(length(iban_masked) <= 64),
    needs_review INTEGER NOT NULL DEFAULT 0 CHECK(needs_review IN (0, 1)),
    created_at INTEGER NOT NULL CHECK(created_at >= 0),
    updated_at INTEGER NOT NULL CHECK(updated_at >= created_at)
, fetch_watermark TEXT, absent_since INTEGER
    CHECK(absent_since IS NULL OR absent_since >= 0), retired_at INTEGER
    CHECK(retired_at IS NULL OR (absent_since IS NOT NULL AND retired_at >= absent_since))) STRICT;

CREATE INDEX bank_accounts_connection_idx ON bank_accounts(connection_id);

CREATE UNIQUE INDEX bank_accounts_connection_uid_idx
ON bank_accounts(connection_id, eb_account_uid);

CREATE TABLE bank_account_identifications (
    source_account_key BLOB NOT NULL
        REFERENCES bank_accounts(source_account_key) ON DELETE CASCADE,
    identification_hash TEXT NOT NULL CHECK(length(identification_hash) BETWEEN 1 AND 256),
    first_seen_at INTEGER NOT NULL CHECK(first_seen_at >= 0),
    PRIMARY KEY (source_account_key, identification_hash)
) STRICT;

CREATE INDEX bank_account_identifications_hash_idx
ON bank_account_identifications(identification_hash);

CREATE TABLE account_balances (
    source_account_key BLOB PRIMARY KEY
        REFERENCES bank_accounts(source_account_key) ON DELETE CASCADE
        CHECK(length(source_account_key) = 16),
    amount_text TEXT NOT NULL
        CHECK(length(amount_text) BETWEEN 1 AND 32
            AND amount_text GLOB '[0-9]*'
            AND amount_text NOT GLOB '*[^0-9.]*'
            AND amount_text NOT GLOB '*.*.*'
            AND amount_text NOT GLOB '*.'),
    credit_debit TEXT NOT NULL CHECK(credit_debit IN ('credit', 'debit')),
    currency TEXT NOT NULL
        CHECK(length(currency) = 3 AND currency NOT GLOB '*[^A-Z]*'),
    reference_date TEXT NOT NULL
        CHECK(length(reference_date) = 10 AND date(reference_date) IS reference_date),
    balance_type TEXT NOT NULL CHECK(balance_type = 'booked'),
    fetched_at INTEGER NOT NULL CHECK(fetched_at >= 0),
    change_revision INTEGER NOT NULL CHECK(change_revision >= 1)
) STRICT;

CREATE TABLE transactions (
    source_account_key BLOB NOT NULL
        REFERENCES bank_accounts(source_account_key) ON DELETE CASCADE,
    identity_kind TEXT NOT NULL CHECK(identity_kind IN ('reference', 'content')),
    identity TEXT NOT NULL CHECK(length(identity) BETWEEN 1 AND 512),
    entry_reference TEXT CHECK(
        entry_reference IS NULL OR length(entry_reference) BETWEEN 1 AND 500
    ),
    booking_date TEXT NOT NULL CHECK(length(booking_date) = 10),
    value_date TEXT CHECK(value_date IS NULL OR length(value_date) = 10),
    amount_text TEXT NOT NULL CHECK(length(amount_text) BETWEEN 1 AND 32),
    currency TEXT NOT NULL CHECK(length(currency) = 3),
    credit_debit TEXT NOT NULL CHECK(credit_debit IN ('credit', 'debit')),
    status TEXT NOT NULL CHECK(status = 'booked'),
    remittance_json TEXT NOT NULL,
    counterparty_name TEXT CHECK(counterparty_name IS NULL OR length(counterparty_name) <= 500),
    source_content_digest TEXT NOT NULL CHECK(length(source_content_digest) = 64),
    first_seen_at INTEGER NOT NULL CHECK(first_seen_at >= 0),
    last_changed_at INTEGER NOT NULL CHECK(last_changed_at >= first_seen_at),
    fetched_at INTEGER NOT NULL CHECK(fetched_at >= first_seen_at), change_revision INTEGER NOT NULL DEFAULT 0
    CHECK(change_revision >= 0), transaction_date TEXT
    CHECK(transaction_date IS NULL
        OR (length(transaction_date) = 10 AND date(transaction_date) IS transaction_date)), vanished_at INTEGER
    CHECK(vanished_at IS NULL OR vanished_at >= 0), supersedes_digest TEXT
    CHECK(supersedes_digest IS NULL
        OR (length(supersedes_digest) = 64
            AND supersedes_digest NOT GLOB '*[^0-9a-f]*'
            AND supersedes_digest <> source_content_digest)),
    PRIMARY KEY (source_account_key, identity_kind, identity)
) STRICT;

CREATE INDEX transactions_account_booking_idx ON transactions(source_account_key, booking_date);

CREATE UNIQUE INDEX transactions_change_revision_idx
    ON transactions(change_revision) WHERE change_revision > 0;

CREATE INDEX transactions_changed_idx ON transactions(last_changed_at);

CREATE INDEX transactions_vanished_idx ON transactions(source_account_key, vanished_at)
    WHERE vanished_at IS NOT NULL;

CREATE TABLE transaction_reference_collisions (
    source_account_key BLOB NOT NULL
        REFERENCES bank_accounts(source_account_key) ON DELETE CASCADE,
    entry_reference TEXT NOT NULL CHECK(length(entry_reference) BETWEEN 1 AND 500),
    detected_at INTEGER NOT NULL CHECK(detected_at >= 0),
    PRIMARY KEY (source_account_key, entry_reference)
) STRICT;

CREATE TABLE transaction_revision_state (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    last_revision INTEGER NOT NULL CHECK(last_revision >= 0)
) STRICT;

CREATE TABLE "fetch_attempts" (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    connection_id BLOB NOT NULL REFERENCES bank_connections(id) ON DELETE CASCADE,
    trigger_kind TEXT NOT NULL CHECK(trigger_kind IN ('scheduled', 'manual', 'phone_authorized')),
    started_at INTEGER NOT NULL CHECK(started_at >= 0),
    provider_contacted_at INTEGER CHECK(
        provider_contacted_at IS NULL OR provider_contacted_at >= started_at
    ),
    finished_at INTEGER CHECK(finished_at IS NULL OR finished_at >= started_at),
    outcome TEXT NOT NULL CHECK(outcome IN ('running', 'ok', 'failed')),
    failure_class TEXT,
    accounts INTEGER NOT NULL DEFAULT 0 CHECK(accounts >= 0),
    inserted INTEGER NOT NULL DEFAULT 0 CHECK(inserted >= 0),
    changed INTEGER NOT NULL DEFAULT 0 CHECK(changed >= 0),
    unusable INTEGER NOT NULL DEFAULT 0 CHECK(unusable >= 0),
    pending_skipped INTEGER NOT NULL DEFAULT 0 CHECK(pending_skipped >= 0),
    ambiguous_references INTEGER NOT NULL DEFAULT 0 CHECK(ambiguous_references >= 0)
, out_of_window INTEGER NOT NULL DEFAULT 0
    CHECK(out_of_window >= 0), superseded_versions INTEGER NOT NULL DEFAULT 0
    CHECK(superseded_versions >= 0), replaced_versions INTEGER NOT NULL DEFAULT 0
    CHECK(replaced_versions >= 0), vanished_rows INTEGER NOT NULL DEFAULT 0
    CHECK(vanished_rows >= 0), vanish_guard_trips INTEGER NOT NULL DEFAULT 0
    CHECK(vanish_guard_trips >= 0)) STRICT;

CREATE INDEX fetch_attempts_connection_idx ON fetch_attempts(connection_id, started_at);

CREATE INDEX fetch_attempts_contacted_idx ON fetch_attempts(connection_id, provider_contacted_at);

CREATE TABLE eb_credentials (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    application_id TEXT NOT NULL CHECK(length(application_id) BETWEEN 1 AND 128),
    key_fingerprint BLOB NOT NULL CHECK(length(key_fingerprint) = 32),
    uploaded_at INTEGER NOT NULL CHECK(uploaded_at >= 0)
) STRICT;

CREATE TABLE gocardless_credentials (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    secret_id TEXT NOT NULL CHECK(length(secret_id) BETWEEN 1 AND 128),
    secret_key TEXT NOT NULL CHECK(length(secret_key) BETWEEN 1 AND 1024),
    key_fingerprint BLOB NOT NULL CHECK(length(key_fingerprint) = 32),
    installed_at INTEGER NOT NULL CHECK(installed_at >= 0)
) STRICT;


-- ln-connector filled this row from its transactions when it added the table; a new database starts at 0.
INSERT INTO transaction_revision_state(singleton, last_revision) VALUES (1, 0);
