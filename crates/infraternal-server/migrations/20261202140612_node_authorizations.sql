-- Durable bookkeeping for direct terminals (D416, D426, D242, #580): which
-- permission each live terminal connection was issued for, which account each
-- shell runs as, and which ends the nodes still have to be told.

-- One row per (sign-in, terminal, node) a permission was issued for, kept while
-- the sign-in lives and the terminal runs. `sign_in` is the node-facing id (a
-- hash of the stored session hash, never the token); `session_hash` is the
-- stored hash itself, to ask whether the session still exists. `account` is
-- the account the shell runs as (NULL: the node's default), `grant_json` the
-- login grant the permission was issued for, kept as the evidence of what the
-- connection relied on, and `created_at` when the row was made (a row whose
-- terminal never appeared is dropped after a grace period).
CREATE TABLE node_authorizations (
    sign_in BLOB NOT NULL,
    session BLOB NOT NULL,
    host BLOB NOT NULL,
    person TEXT NOT NULL,
    session_hash TEXT NOT NULL,
    account TEXT,
    grant_json TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (sign_in, session, host)
) WITHOUT ROWID;
CREATE INDEX node_authorizations_hash ON node_authorizations(session_hash);
CREATE INDEX node_authorizations_person_host ON node_authorizations(person, host);

-- The account each shell runs as, kept while the terminal exists, so a later
-- attach (direct or through the server) is checked against the shell's own
-- account and not only against "some login access on the host".
CREATE TABLE node_shells (
    session BLOB PRIMARY KEY NOT NULL,
    host BLOB NOT NULL,
    person TEXT NOT NULL,
    account TEXT,
    created_at BIGINT NOT NULL
) WITHOUT ROWID;

-- Ends a node has not acknowledged. `session` is 16 zero bytes for a whole
-- sign-in. `due_at` is the Unix second of the next attempt; a row is deleted
-- when the node acknowledged it (it is then durable on the node) or `give_up_at`
-- has passed.
CREATE TABLE node_ends (
    sign_in BLOB NOT NULL,
    session BLOB NOT NULL,
    host BLOB NOT NULL,
    due_at BIGINT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    give_up_at BIGINT NOT NULL,
    PRIMARY KEY (sign_in, session, host)
) WITHOUT ROWID;
CREATE INDEX node_ends_due ON node_ends(due_at);
