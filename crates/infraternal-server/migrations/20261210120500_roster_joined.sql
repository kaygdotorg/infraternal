-- Hosts that joined the signed roster, for the "<host> joined" Inbox note to every admin
-- (#801 U5; the join phishing mitigation of the link-secret join). One row per admission:
-- genesis fills it now; the link-secret join and setup-key admissions write here later, so the
-- Inbox reads one place. The host name is read through remote_hosts when the note is shown,
-- never copied here. A new genesis clears the table: earlier rows name another roster.
-- Rows are small on purpose (server state stays small for HA): about 45 bytes each.
CREATE TABLE roster_joined (
    installation_id BLOB NOT NULL CHECK (length(installation_id) = 16),
    generation BIGINT NOT NULL CHECK (generation >= 0),
    -- 1 genesis, 2 link-secret join, 3 setup key.
    source INTEGER NOT NULL CHECK (source IN (1, 2, 3)),
    joined_at BIGINT NOT NULL CHECK (joined_at >= 0),
    PRIMARY KEY (installation_id, generation)
) WITHOUT ROWID;
CREATE INDEX roster_joined_at ON roster_joined(joined_at);

-- Which admin has dismissed which note. A missing row means unread for that admin.
CREATE TABLE roster_joined_seen (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    installation_id BLOB NOT NULL,
    generation BIGINT NOT NULL,
    seen_at BIGINT NOT NULL CHECK (seen_at >= 0),
    PRIMARY KEY (user_id, installation_id, generation),
    FOREIGN KEY (installation_id, generation)
        REFERENCES roster_joined(installation_id, generation) ON DELETE CASCADE
) WITHOUT ROWID;
