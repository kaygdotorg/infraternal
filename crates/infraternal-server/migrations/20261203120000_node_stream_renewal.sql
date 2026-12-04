-- Renewal of the end of open direct connections (#580, D427/D432, J1668 round 5).
-- A permission carries a signed `stream_until`: the node closes a connection
-- admitted on it by then. While the person stays signed in and the rules still
-- allow the account, the coordinator tells the node a later end (never more than
-- seven days from the renewal), so an active session does not die at seven days.

-- The end last signed or sent for the row's generation (Unix seconds).
ALTER TABLE node_authorizations ADD COLUMN stream_until INTEGER NOT NULL DEFAULT 0;
-- When the next renewal is due; 0 for rows from before this column (they are
-- renewed at the next pass).
ALTER TABLE node_authorizations ADD COLUMN renew_at INTEGER NOT NULL DEFAULT 0;
-- The account the permission itself named (an open); NULL for an attach.
ALTER TABLE node_authorizations ADD COLUMN named_account TEXT;
