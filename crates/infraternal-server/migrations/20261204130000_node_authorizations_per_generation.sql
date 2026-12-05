-- One authorization row for every permission still able to hold an open
-- connection, not one per (sign-in, terminal, node) (#580, J1785 P2).
--
-- A second permission for the same terminal (a second tab of the same sign-in,
-- say) used to replace the first row, so the first connection was never renewed
-- and ended at its original deadline although its person was still allowed. The
-- generation joins the key: each permission keeps its own row, is renewed with its
-- own exact generation (the signed renewal format is unchanged), and is dropped
-- once its connection can no longer be open. A cut still covers every generation up to the one it
-- names, so an older row's renewal is refused by the node once a cut is stored.
CREATE TABLE node_authorizations_per_generation (
    sign_in BLOB NOT NULL,
    session BLOB NOT NULL,
    host BLOB NOT NULL,
    person TEXT NOT NULL,
    session_hash TEXT NOT NULL,
    account TEXT,
    grant_json TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 0,
    rule_rev INTEGER NOT NULL DEFAULT 0,
    stream_until INTEGER NOT NULL DEFAULT 0,
    renew_at INTEGER NOT NULL DEFAULT 0,
    -- Upper bound of a renewal that may have been delivered without its reply.
    renewal_until INTEGER NOT NULL DEFAULT 0,
    named_account TEXT,
    PRIMARY KEY (sign_in, session, host, generation)
) WITHOUT ROWID;
INSERT INTO node_authorizations_per_generation
    (sign_in,session,host,person,session_hash,account,grant_json,created_at,generation,rule_rev,stream_until,renew_at,named_account)
    SELECT sign_in,session,host,person,session_hash,account,grant_json,created_at,generation,rule_rev,stream_until,renew_at,named_account
    FROM node_authorizations;
DROP TABLE node_authorizations;
ALTER TABLE node_authorizations_per_generation RENAME TO node_authorizations;
CREATE INDEX node_authorizations_hash ON node_authorizations(session_hash);
CREATE INDEX node_authorizations_person_host ON node_authorizations(person, host);
-- Reconnect can invalidate an in-flight cut without letting its late failure
-- overwrite the schedule for the new connection.
ALTER TABLE node_ends ADD COLUMN claim BLOB;
