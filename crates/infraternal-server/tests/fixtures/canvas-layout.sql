-- SPDX-License-Identifier: AGPL-3.0-only
-- The canvas layout tables and receipt-count triggers, copied verbatim from the schema file so
-- canvas tests can run them next to stub `users` and `terminal_sessions` tables. The test
-- `canvas_store::tests::canvas_fixture_matches_the_schema_file` fails if the two drift apart.
CREATE TABLE canvas_heads (
    account TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK(revision >= 0),
    document TEXT NOT NULL,
    initialized INTEGER NOT NULL CHECK(initialized IN (0,1))
, receipt_count INTEGER NOT NULL DEFAULT 0 CHECK(receipt_count >= 0));
CREATE TABLE canvas_operations (
    account TEXT NOT NULL REFERENCES canvas_heads(account) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    event TEXT NOT NULL,
    PRIMARY KEY(account, revision)
);
CREATE TABLE canvas_snapshots (
    account TEXT PRIMARY KEY REFERENCES canvas_heads(account) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    document TEXT NOT NULL
);
CREATE TABLE canvas_receipts (
    account TEXT NOT NULL REFERENCES canvas_heads(account) ON DELETE CASCADE,
    op_id TEXT NOT NULL,
    request TEXT NOT NULL,
    revision INTEGER NOT NULL,
    PRIMARY KEY(account, op_id)
);
CREATE TABLE canvas_closed (
    account TEXT NOT NULL REFERENCES canvas_heads(account) ON DELETE CASCADE,
    window_id TEXT NOT NULL,
    PRIMARY KEY(account, window_id)
);
CREATE TRIGGER canvas_receipt_insert AFTER INSERT ON canvas_receipts BEGIN
    UPDATE canvas_heads SET receipt_count = receipt_count + 1 WHERE account = NEW.account;
END;
CREATE TRIGGER canvas_receipt_delete AFTER DELETE ON canvas_receipts BEGIN
    UPDATE canvas_heads SET receipt_count = receipt_count - 1 WHERE account = OLD.account;
END;
CREATE TRIGGER canvas_receipt_account AFTER UPDATE OF account ON canvas_receipts WHEN OLD.account != NEW.account BEGIN
    UPDATE canvas_heads SET receipt_count = receipt_count - 1 WHERE account = OLD.account;
    UPDATE canvas_heads SET receipt_count = receipt_count + 1 WHERE account = NEW.account;
END;
