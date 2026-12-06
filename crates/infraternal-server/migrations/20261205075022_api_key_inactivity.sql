-- D383: a key can choose its own inactivity limit independently of hard expiry.
-- NULL keeps the server policy for device approvals. Zero means no inactivity expiry.
ALTER TABLE api_keys ADD COLUMN inactivity_seconds INTEGER
    CHECK (inactivity_seconds BETWEEN 0 AND 4294967295);
