-- Link native Console sessions to an enrolled host or device so removing that
-- device ends both mesh access and its Console sign-in in one transaction (D427, #580).
ALTER TABLE sessions ADD COLUMN host_id BLOB CHECK (host_id IS NULL OR (native_console = 1 AND length(host_id) = 16));
CREATE INDEX sessions_native_host ON sessions(host_id) WHERE host_id IS NOT NULL;
