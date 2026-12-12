-- The account an unfinished owner setup made (#801, D26 as amended by kayg on 2026-12-12).
-- The setup token is spent only when the owner's account and the roster genesis finish together.
-- Until then the account waits here as a plain account (owner=0, admin=0), bound to the hash of
-- the setup token it registered with. At most one row. Its account is removed, with this row, when
-- that token is gone or has expired (a new token, a server start, a second setup registration);
-- the genesis finish makes it the owner and drops this row in the same transaction that spends the
-- token.
CREATE TABLE setup_pending (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    user_id TEXT NOT NULL UNIQUE REFERENCES users(id),
    token_hash TEXT NOT NULL
);
