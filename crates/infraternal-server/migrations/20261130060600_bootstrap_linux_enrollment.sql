-- Record the server's SSH enrollment check separately from OS display facts
-- that the connected infraternal agent can update.
ALTER TABLE remote_host_bootstrap ADD COLUMN linux_at_enrollment INTEGER NOT NULL DEFAULT 0
    CHECK(linux_at_enrollment IN (0, 1));
