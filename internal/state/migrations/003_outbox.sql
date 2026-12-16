-- Deliveries of batches to the paired phone. The database decides everything; the files in the outbox
-- and the manifest are copies of these rows.

-- A delivery is batches 1 to batch_count cut from one database state. Its rows are those whose change
-- revision is above from_revision and at most to_revision. It is void 30 days after last_ack_at, or
-- after created_at when no acknowledgement was applied.
CREATE TABLE deliveries (
    delivery_id BLOB PRIMARY KEY CHECK(length(delivery_id) = 16),
    recipient_id BLOB NOT NULL CHECK(length(recipient_id) = 16),
    state TEXT NOT NULL CHECK(state IN ('building', 'open', 'settled', 'void')),
    created_at INTEGER NOT NULL CHECK(created_at >= 0),
    last_ack_at INTEGER CHECK(last_ack_at IS NULL OR last_ack_at >= created_at),
    ended_at INTEGER CHECK(ended_at IS NULL OR ended_at >= created_at),
    batch_count INTEGER NOT NULL DEFAULT 0 CHECK(batch_count BETWEEN 0 AND 256),
    from_revision INTEGER NOT NULL CHECK(from_revision >= 0),
    to_revision INTEGER NOT NULL CHECK(to_revision >= from_revision),
    CHECK((state IN ('settled', 'void')) = (ended_at IS NOT NULL)),
    CHECK(state = 'building' OR batch_count >= 1)
) STRICT;

CREATE UNIQUE INDEX deliveries_one_live_idx ON deliveries(recipient_id)
WHERE state IN ('building', 'open');

CREATE INDEX deliveries_recipient_created_idx ON deliveries(recipient_id, created_at);

-- One row per batch file. first_revision and last_revision bound the new rows it carries; overlap and
-- context rows are older and not counted in the range.
CREATE TABLE batches (
    export_id BLOB PRIMARY KEY CHECK(length(export_id) = 16),
    delivery_id BLOB NOT NULL REFERENCES deliveries(delivery_id) ON DELETE CASCADE,
    number INTEGER NOT NULL CHECK(number BETWEEN 1 AND 256),
    size INTEGER NOT NULL CHECK(size > 0),
    sha256 BLOB NOT NULL CHECK(length(sha256) = 32),
    row_count INTEGER NOT NULL CHECK(row_count BETWEEN 0 AND 10000),
    first_revision INTEGER NOT NULL CHECK(first_revision >= 0),
    last_revision INTEGER NOT NULL CHECK(last_revision >= first_revision),
    acked_at INTEGER CHECK(acked_at IS NULL OR acked_at >= 0),
    UNIQUE(delivery_id, number)
) STRICT;

-- Per pairing: the manifest's version, which rises with every manifest that differs, and the phone's
-- watermark, the end of the last batch it acknowledged.
CREATE TABLE pairing_outbox (
    recipient_id BLOB PRIMARY KEY CHECK(length(recipient_id) = 16),
    manifest_version INTEGER NOT NULL DEFAULT 0 CHECK(manifest_version BETWEEN 0 AND 9007199254740991),
    watermark INTEGER NOT NULL DEFAULT 0 CHECK(watermark >= 0)
) STRICT;

-- What a reject left out, and the two versions that end it: Bridge's own and the app's at the reject.
-- A change of either ends the state and sends the named rows again.
CREATE TABLE left_out_accounts (
    source_account_key BLOB PRIMARY KEY CHECK(length(source_account_key) = 16),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 64),
    bridge_version TEXT NOT NULL CHECK(length(bridge_version) BETWEEN 1 AND 64),
    app_version TEXT NOT NULL CHECK(length(app_version) BETWEEN 1 AND 64),
    after_revision INTEGER NOT NULL CHECK(after_revision >= 0),
    left_out_at INTEGER NOT NULL CHECK(left_out_at >= 0)
) STRICT;

-- A row is named by its source_content_digest. A row whose context passes the cap is left out with
-- reason 'context_cap' and no app version.
CREATE TABLE left_out_rows (
    source_content_digest BLOB PRIMARY KEY CHECK(length(source_content_digest) = 32),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 64),
    bridge_version TEXT NOT NULL CHECK(length(bridge_version) BETWEEN 1 AND 64),
    app_version TEXT CHECK(app_version IS NULL OR length(app_version) BETWEEN 1 AND 64),
    left_out_at INTEGER NOT NULL CHECK(left_out_at >= 0)
) STRICT;

-- Set when a reject named nothing usable: Bridge builds nothing and contacts no bank until its own
-- version or the app's changes.
CREATE TABLE builds_paused (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 64),
    bridge_version TEXT NOT NULL CHECK(length(bridge_version) BETWEEN 1 AND 64),
    app_version TEXT NOT NULL CHECK(length(app_version) BETWEEN 1 AND 64),
    paused_at INTEGER NOT NULL CHECK(paused_at >= 0)
) STRICT;
