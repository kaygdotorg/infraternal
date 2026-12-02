-- One audit entry per attempt at a governed action, from every surface (#686, D318, D410).
--
-- A change by a caller who passed the check has its own row: opened before the handler runs and
-- completed with its outcome. Reads and refused attempts are counted per caller, action, target,
-- outcome and minute (`minute` is set), so a caller who repeats them cannot grow the table at
-- their request rate. A caller who names many targets in one minute has the further ones counted
-- under an empty target (the server bounds the number). Only identifiers are stored: a key or session appears as its one-way hash, never
-- as the secret, and no input is kept beyond a validated target id.
CREATE TABLE action_audit (
    id INTEGER PRIMARY KEY,
    surface TEXT NOT NULL CHECK (surface IN ('local', 'web', 'api', 'cli', 'mcp')),
    actor TEXT NOT NULL CHECK (actor IN ('local', 'session', 'key')),
    actor_id TEXT NOT NULL,
    -- NULL only for the local operator of a server that has no owner yet.
    person_id TEXT,
    action_id TEXT NOT NULL,
    target_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending', 'complete', 'denied', 'failed')),
    -- A fixed word or sentence chosen by the server; empty when there is nothing to add.
    result TEXT NOT NULL DEFAULT '',
    occurred_at INTEGER NOT NULL,
    completed_at INTEGER,
    calls INTEGER NOT NULL DEFAULT 1,
    minute INTEGER
);

-- The caller and minute come first: the server also looks up a caller's targets of one minute.
CREATE UNIQUE INDEX action_audit_counted
    ON action_audit(actor, actor_id, minute, surface, action_id, COALESCE(target_id, ''), state, result)
    WHERE minute IS NOT NULL;
-- Retention deletes by age; only counted reads also have a row cap, found by their minute.
CREATE INDEX action_audit_time ON action_audit(occurred_at);
CREATE INDEX action_audit_reads ON action_audit(minute) WHERE minute IS NOT NULL AND state <> 'denied';
