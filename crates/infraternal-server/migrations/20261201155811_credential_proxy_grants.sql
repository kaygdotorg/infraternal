-- credential proxy grants.

-- Coordinator intent for the independently assigned proxy role.
CREATE TABLE credential_proxy_nodes (
    node_id INTEGER PRIMARY KEY REFERENCES mesh_nodes(id) ON DELETE CASCADE,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    generation INTEGER NOT NULL DEFAULT 1 CHECK (generation > 0)
) STRICT;

-- The CLI may stage a scope. Only the app's passkey ceremony promotes it.
CREATE TABLE credential_proxy_grants (
    id TEXT PRIMARY KEY,
    request_hash TEXT NOT NULL UNIQUE,
    requester TEXT NOT NULL REFERENCES users(id),
    requester_key_hash TEXT NOT NULL,
    request_deadline INTEGER NOT NULL,
    proxy_node INTEGER NOT NULL REFERENCES mesh_nodes(id) ON DELETE CASCADE,
    program_node INTEGER NOT NULL REFERENCES mesh_nodes(id) ON DELETE CASCADE,
    scope_json TEXT NOT NULL CHECK (json_valid(scope_json)),
    expires_at INTEGER,
    approved_at INTEGER,
    revoked_at INTEGER,
    CHECK (proxy_node <> program_node),
    CHECK (revoked_at IS NULL OR approved_at IS NOT NULL)
) STRICT;

CREATE INDEX credential_proxy_grants_program ON credential_proxy_grants (program_node)
    WHERE approved_at IS NOT NULL AND revoked_at IS NULL;
