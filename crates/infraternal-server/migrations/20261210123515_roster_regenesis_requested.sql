-- A deliberate roster re-genesis an operator asked for (#801 U5, owner R1 (a)), written only by
-- `infraternal server roster regenesis` with the server stopped. The next genesis start draws a
-- new deployment and keeper and tells the server host's own infraternal agent to drop its
-- anchor and roster (`roster.genesis_reset`) once, recorded in `reset_done`, so a retry
-- never resets again. The finish drops the row, and so does a start that finds a keeper. One
-- row, a few bytes.
CREATE TABLE roster_regenesis_requested (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    requested_at BIGINT NOT NULL CHECK (requested_at >= 0),
    reset_done INTEGER NOT NULL DEFAULT 0 CHECK (reset_done IN (0, 1))
);
