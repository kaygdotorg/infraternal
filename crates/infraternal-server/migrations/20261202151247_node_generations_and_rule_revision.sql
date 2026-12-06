-- Ordered authorization generations and a durable rule revision for direct
-- terminals (#580, J1668 round 4; docs/design/node-authorization-state-machine.md).

-- The committed login-rule revision. Every change of rules or people bumps
-- `revision` in the same transaction; the end engine sets `applied` to the
-- revision it has fully applied, and resets it to 0 at start so a restart always
-- reconciles. A pass is owed while `applied < revision`.
CREATE TABLE node_rule_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL,
    applied INTEGER NOT NULL
);
INSERT INTO node_rule_state (singleton, revision, applied) VALUES (1, 1, 0);

-- The highest generation issued for each terminal. A generation is a number that
-- rises by one with every permission recorded for the terminal and is signed
-- into the permission, so a cut can say "through generation N".
CREATE TABLE node_generations (
    session BLOB PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL
) WITHOUT ROWID;

-- Each recorded permission keeps its generation and the rule revision it was
-- issued under (the grant was read at that revision and checked unchanged at
-- commit).
ALTER TABLE node_authorizations ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE node_authorizations ADD COLUMN rule_rev INTEGER NOT NULL DEFAULT 0;

-- A pending end cuts through a generation (i64::MAX stands for the whole sign-in
-- and is sent as "all"); a larger cut raises it, and an acknowledgement removes
-- it only if it still equals what was sent.
ALTER TABLE node_ends ADD COLUMN through INTEGER NOT NULL DEFAULT 9223372036854775807;
