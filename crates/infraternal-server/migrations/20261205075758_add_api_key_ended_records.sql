-- Keep a public key ID separate from its bearer verifier so ended records need no secret.
ALTER TABLE api_keys ADD COLUMN id TEXT;
ALTER TABLE api_keys ADD COLUMN inventory_order INTEGER;

-- Existing rowids give old keys stable pagination positions; public IDs are newly random.
-- A join key keeps its bearer digest as ID: its signed policy and the join revoke path bind it.
UPDATE api_keys
SET id = CASE WHEN EXISTS (SELECT 1 FROM api_join_policies jp WHERE jp.key_id = api_keys.token_hash)
              THEN token_hash ELSE lower(hex(randomblob(32))) END,
    inventory_order = rowid;

CREATE UNIQUE INDEX api_keys_public_id ON api_keys(id);
CREATE UNIQUE INDEX api_keys_inventory_order ON api_keys(inventory_order);
CREATE INDEX api_keys_user_inventory ON api_keys(user_id, inventory_order);

-- Keep cursor values monotonic after a key moves out of api_keys.
CREATE TABLE api_key_inventory_sequence (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    value INTEGER NOT NULL CHECK (value >= 0)
);
INSERT INTO api_key_inventory_sequence(singleton, value)
SELECT 1, COALESCE(MAX(inventory_order), 0) FROM api_keys;

-- This table contains display and end facts only; it never stores a bearer hash.
CREATE TABLE api_key_ended (
    inventory_order INTEGER PRIMARY KEY CHECK (inventory_order > 0),
    id TEXT NOT NULL UNIQUE CHECK (length(id) = 64 AND id NOT GLOB '*[^0-9a-f]*'),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    scopes TEXT NOT NULL CHECK (json_valid(scopes)),
    expires_at INTEGER NOT NULL,
    hard_expires_at INTEGER,
    ended_at INTEGER NOT NULL,
    ended_by TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('revoked', 'expired'))
);
CREATE INDEX api_key_ended_user_inventory ON api_key_ended(user_id, inventory_order);
CREATE INDEX api_key_ended_retention ON api_key_ended(ended_at, inventory_order);

-- Move recent tombstones and already expired keys before deleting their verifiers.
WITH key_revocations AS (
    SELECT user_id, resource, MAX(occurred_at) AS occurred_at
    FROM mesh_audit
    WHERE action = 'keys.revoke'
    GROUP BY user_id, resource
)
INSERT INTO api_key_ended(
    inventory_order, id, user_id, name, scopes, expires_at, hard_expires_at,
    ended_at, ended_by, reason
)
SELECT k.inventory_order, k.id, k.user_id, k.device, k.scopes,
       CASE WHEN k.dead = 1 THEN k.expires_at ELSE
           MIN(k.expires_at,
               k.renewed_at + s.api_key_lifetime_days * 86400,
               COALESCE(k.hard_expires_at, 9223372036854775807))
       END,
       k.hard_expires_at,
       CASE WHEN k.dead = 1 AND r.occurred_at IS NOT NULL THEN r.occurred_at
            WHEN k.dead = 1 THEN k.expires_at ELSE
           MIN(k.expires_at,
               k.renewed_at + s.api_key_lifetime_days * 86400,
               COALESCE(k.hard_expires_at, 9223372036854775807))
       END,
       CASE WHEN k.dead = 1 AND r.occurred_at IS NOT NULL THEN k.user_id ELSE 'system' END,
       CASE WHEN k.dead = 1 AND r.occurred_at IS NOT NULL THEN 'revoked' ELSE 'expired' END
FROM api_keys AS k
CROSS JOIN server_settings AS s
LEFT JOIN key_revocations AS r ON r.user_id = k.user_id AND r.resource = k.token_hash
WHERE s.id = 1
  AND NOT EXISTS (SELECT 1 FROM api_join_policies AS jp WHERE jp.key_id = k.token_hash)
  AND ((k.dead = 1 AND
         CASE WHEN r.occurred_at IS NOT NULL THEN r.occurred_at ELSE k.expires_at END
         >= unixepoch() - 7776000)
    OR (k.dead = 0
        AND MIN(k.expires_at,
                k.renewed_at + s.api_key_lifetime_days * 86400,
                COALESCE(k.hard_expires_at, 9223372036854775807)) <= unixepoch()
        AND MIN(k.expires_at,
                k.renewed_at + s.api_key_lifetime_days * 86400,
                COALESCE(k.hard_expires_at, 9223372036854775807)) >= unixepoch() - 7776000));

-- Join keys keep their rows: their signed policy, receipts and hosts reference them.
-- Old ended rows outside audit retention and all expired verifiers can now be removed.
DELETE FROM api_keys
WHERE NOT EXISTS (SELECT 1 FROM api_join_policies AS jp WHERE jp.key_id = api_keys.token_hash)
  AND (dead = 1
   OR EXISTS (
       SELECT 1 FROM server_settings AS s
       WHERE s.id = 1
         AND MIN(api_keys.expires_at,
                 api_keys.renewed_at + s.api_key_lifetime_days * 86400,
                 COALESCE(api_keys.hard_expires_at, 9223372036854775807)) <= unixepoch()
   ));

-- Product inserts omit both fields. This serialized trigger assigns a stable ID and cursor.
CREATE TRIGGER api_keys_assign_inventory
AFTER INSERT ON api_keys
WHEN NEW.id IS NULL OR NEW.inventory_order IS NULL
BEGIN
    UPDATE api_key_inventory_sequence SET value = value + 1 WHERE singleton = 1;
    UPDATE api_keys
    SET id = COALESCE(NEW.id, lower(hex(randomblob(32)))),
        inventory_order = COALESCE(
            NEW.inventory_order,
            (SELECT value FROM api_key_inventory_sequence WHERE singleton = 1)
        )
    WHERE rowid = NEW.rowid;
END;
