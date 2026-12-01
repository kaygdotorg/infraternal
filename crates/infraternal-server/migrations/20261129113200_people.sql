-- The owner remains a distinct, immutable identity. Admin is a separate role.
ALTER TABLE users ADD COLUMN admin INTEGER NOT NULL DEFAULT 0 CHECK(admin IN (0,1));
ALTER TABLE users ADD COLUMN joined_at INTEGER NOT NULL DEFAULT 0;

-- One live reservation per username. The capability itself stays in the link.
CREATE TABLE people_invites (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    token_hash TEXT NOT NULL UNIQUE,
    inviter TEXT NOT NULL REFERENCES users(id),
    admin INTEGER NOT NULL CHECK(admin IN (0,1)),
    expires INTEGER NOT NULL
) STRICT;

-- Keep ids for audit and host retirement. A removed account keeps no sign-in
-- authority and its old username can be invited again on a fresh account.
ALTER TABLE users ADD COLUMN removed_at INTEGER;

-- Revoke only this person's logins on machines that are staying. Owned
-- machines use the existing full host retirement outbox.
CREATE TABLE people_login_cleanup (
    person TEXT NOT NULL REFERENCES users(id),
    host BLOB NOT NULL CHECK(length(host) IN (0,16)),
    retry_at INTEGER NOT NULL DEFAULT 0,
    report TEXT,
    seen_at INTEGER,
    PRIMARY KEY (person,host)
) STRICT;
CREATE INDEX people_cleanup_due ON people_login_cleanup(retry_at) WHERE report IS NULL;
