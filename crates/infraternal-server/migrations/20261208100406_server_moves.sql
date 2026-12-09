-- "Move to a new address" (D478, #784): the move record, which address each passkey
-- and browser session belongs to, and which machines confirmed the new address.

-- One row per move. While `state = 'open'` the server answers on both origins; at most
-- one move is open at a time. The newest row decides the server's address at startup.
CREATE TABLE server_moves (
    id TEXT PRIMARY KEY NOT NULL,
    previous_origin TEXT NOT NULL,
    new_origin TEXT NOT NULL CHECK (new_origin <> previous_origin),
    state TEXT NOT NULL CHECK (state IN ('open', 'ended', 'cancelled')),
    started_at BIGINT NOT NULL CHECK (started_at >= 0),
    started_by TEXT NOT NULL,
    ended_at BIGINT,
    ended_by TEXT,
    CHECK ((state = 'open') = (ended_at IS NULL))
);
CREATE UNIQUE INDEX server_moves_one_open ON server_moves(state) WHERE state = 'open';
CREATE INDEX server_moves_started ON server_moves(started_at);

-- NULL: the passkey belongs to the current address. A move stamps the old RP ID here.
ALTER TABLE passkeys ADD COLUMN rp_id TEXT;
-- NULL: the session cookie lives on the current address. A move stamps the old origin.
ALTER TABLE sessions ADD COLUMN address TEXT;
CREATE INDEX sessions_address ON sessions(address) WHERE address IS NOT NULL;

-- Machines that acknowledged the new address of one move.
CREATE TABLE server_move_hosts (
    move_id TEXT NOT NULL REFERENCES server_moves(id) ON DELETE CASCADE,
    host_id BLOB NOT NULL CHECK (length(host_id) = 16),
    confirmed_at BIGINT NOT NULL CHECK (confirmed_at >= 0),
    PRIMARY KEY (move_id, host_id)
);
