-- D370: the roster keeper owns admission and counts. These are display records only.
CREATE TABLE api_join_policies (
    key_id TEXT PRIMARY KEY REFERENCES api_keys(token_hash) ON DELETE CASCADE,
    policy_id BLOB NOT NULL UNIQUE CHECK(length(policy_id)=16),
    settings TEXT NOT NULL,
    created_at INTEGER NOT NULL
) WITHOUT ROWID;

-- Tag IDs survive rename. Deletion frees the name and permanently removes the ID.
CREATE TABLE mesh_roster_tags (
    tag_id BLOB PRIMARY KEY CHECK(length(tag_id)=16),
    name TEXT NOT NULL UNIQUE REFERENCES mesh_tags(name) ON UPDATE CASCADE ON DELETE CASCADE
) WITHOUT ROWID;

-- Keep the approved label for a precise refusal even after the tag is deleted.
CREATE TABLE api_join_policy_tags (
    key_id TEXT NOT NULL REFERENCES api_join_policies(key_id) ON DELETE CASCADE,
    tag_id BLOB NOT NULL CHECK(length(tag_id)=16),
    approved_name TEXT NOT NULL,
    PRIMARY KEY(key_id,tag_id)
) WITHOUT ROWID;

-- A projection of each keeper admission. It does not create a certificate or a person link.
CREATE TABLE api_join_hosts (
    host_id BLOB PRIMARY KEY CHECK(length(host_id)=16),
    policy_id BLOB NOT NULL CHECK(length(policy_id)=16),
    key_id TEXT REFERENCES api_keys(token_hash) ON DELETE SET NULL,
    owner_id TEXT NOT NULL REFERENCES users(id),
    shared INTEGER NOT NULL CHECK(shared IN (0,1)),
    reach_all INTEGER NOT NULL CHECK(reach_all IN (0,1)),
    offline_seconds INTEGER,
    hostname TEXT NOT NULL,
    use_number INTEGER NOT NULL CHECK(use_number>0),
    accepted_at INTEGER NOT NULL,
    UNIQUE(policy_id,use_number)
) WITHOUT ROWID;

CREATE TABLE api_join_receipts (
    key_id TEXT NOT NULL REFERENCES api_keys(token_hash) ON DELETE CASCADE,
    request_id BLOB NOT NULL CHECK(length(request_id)=16),
    accepted_at INTEGER NOT NULL,
    PRIMARY KEY(key_id, request_id)
) WITHOUT ROWID;
CREATE INDEX api_join_receipts_prune ON api_join_receipts(accepted_at, key_id, request_id);

CREATE TABLE api_join_networks (
    key_id TEXT NOT NULL REFERENCES api_keys(token_hash) ON DELETE CASCADE,
    network TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY(key_id, network)
) WITHOUT ROWID;
CREATE INDEX api_join_networks_prune ON api_join_networks(last_seen, key_id, network);

CREATE TABLE api_join_inbox (
    key_id TEXT NOT NULL REFERENCES api_keys(token_hash) ON DELETE CASCADE,
    batch INTEGER NOT NULL,
    seen_at INTEGER,
    joins INTEGER NOT NULL DEFAULT 0 CHECK(joins>=0),
    PRIMARY KEY(key_id, batch)
) WITHOUT ROWID;
CREATE INDEX api_join_inbox_prune ON api_join_inbox(batch, key_id);

CREATE TABLE api_join_inbox_networks (
    key_id TEXT NOT NULL,
    batch INTEGER NOT NULL,
    network TEXT NOT NULL,
    new_network INTEGER NOT NULL CHECK(new_network IN (0,1)),
    joins INTEGER NOT NULL CHECK(joins>0),
    PRIMARY KEY(key_id, batch, network),
    FOREIGN KEY(key_id, batch) REFERENCES api_join_inbox(key_id, batch) ON DELETE CASCADE
) WITHOUT ROWID;

-- An owner can acknowledge the notification without erasing the removal log.
-- Keep it when a setup key is deleted. The keeper remains the authority.
CREATE TABLE api_join_removals (
    generation INTEGER PRIMARY KEY NOT NULL,
    host_id BLOB NOT NULL UNIQUE CHECK(length(host_id)=16),
    policy_id BLOB NOT NULL CHECK(length(policy_id)=16),
    owner_id TEXT REFERENCES users(id),
    hostname TEXT,
    offline_since INTEGER NOT NULL,
    removed_at INTEGER NOT NULL CHECK(removed_at>=offline_since),
    seen_at INTEGER
);
CREATE INDEX api_join_removals_unread ON api_join_removals(owner_id,generation DESC) WHERE seen_at IS NULL;

-- Advance the replay cursor in the same transaction as its host and Inbox writes.
CREATE TABLE api_join_claim_replay (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    generation INTEGER NOT NULL CHECK(generation>=0)
);
INSERT INTO api_join_claim_replay(singleton,generation) VALUES (1,0);
