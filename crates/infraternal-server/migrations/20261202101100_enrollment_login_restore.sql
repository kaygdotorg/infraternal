-- Only a new passkey-approved system enrollment may restore the owner's login.
-- A reconnect or an existing host starts with no pending restoration.
ALTER TABLE remote_hosts ADD COLUMN login_restore_pending INTEGER NOT NULL DEFAULT 0
    CHECK (login_restore_pending IN (0, 1));
