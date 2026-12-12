-- The deployment ID the roster genesis uses (#801 U5). Chosen once, by the first
-- roster-genesis-start, and reused by every retry and after restarts, so the server host signs
-- the same statement on every retry (retries stay idempotent). One row, about 130 bytes.
-- Dropped when genesis finishes: a later re-genesis (owner R1 (a), after a recovery reset) draws
-- a new ID, and remote hosts re-join by link (join link §9).
CREATE TABLE roster_genesis_deployment (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    deployment BLOB NOT NULL CHECK (length(deployment) = 32),
    -- The offered keeper's delegation ID and 64-byte composite seed, kept for the same reason.
    -- Moved into the keeper folder by the finish, which drops this row.
    keeper_delegation BLOB NOT NULL CHECK (length(keeper_delegation) = 16),
    keeper_seed BLOB NOT NULL CHECK (length(keeper_seed) = 64),
    chosen_at BIGINT NOT NULL CHECK (chosen_at >= 0)
);
