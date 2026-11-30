-- People grants authorize a recipient ceremony. Only a completed copy can unlock cold.
ALTER TABLE ca_administrators ADD COLUMN copy_pending INTEGER NOT NULL DEFAULT 0
CHECK (copy_pending IN (0, 1));

INSERT INTO ca_administrators(user_id, generation, active, copy_pending)
SELECT id, 1, 1, 1 FROM users
WHERE admin=1 AND owner=0 AND removed_at IS NULL
ON CONFLICT(user_id) DO NOTHING;
