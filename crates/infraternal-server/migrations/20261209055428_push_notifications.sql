-- Push notifications for approvals and finished commands (#770, J1857).
--
-- The server's VAPID signing key is not here: it lives in a 0600 file in the
-- data directory (push/key_file.rs), so no database copy or backup holds it.
--
-- `push_subscriptions`: one Web Push subscription per signed-in browser
-- session. The row hangs off the login session, so signing out, removing a
-- device, removing a person or recovery (each deletes the `sessions` row)
-- removes the subscription in the same transaction. `endpoint` is the push
-- service URL the browser handed out; `p256dh` and `auth` are the browser's
-- public key and auth secret (RFC 8291), both base64url without padding.
CREATE TABLE push_subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_hash TEXT NOT NULL UNIQUE REFERENCES sessions(token_hash) ON DELETE CASCADE ON UPDATE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    endpoint TEXT NOT NULL CHECK (length(endpoint) BETWEEN 1 AND 1024),
    p256dh TEXT NOT NULL CHECK (length(p256dh) = 87),
    auth TEXT NOT NULL CHECK (length(auth) = 22),
    created_at BIGINT NOT NULL
);
CREATE INDEX push_subscriptions_user ON push_subscriptions(user_id);

-- `push_preferences`: which kinds of notification an account wants. A missing
-- row means the defaults the owner chose: approvals on, finished commands off.
CREATE TABLE push_preferences (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    approvals INTEGER NOT NULL DEFAULT 1 CHECK (approvals IN (0, 1)),
    commands INTEGER NOT NULL DEFAULT 0 CHECK (commands IN (0, 1))
);
