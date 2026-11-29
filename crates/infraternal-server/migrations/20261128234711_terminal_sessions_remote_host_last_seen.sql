-- Index remote_host_id and last_seen so remote.host.list MAX(last_seen) per host
-- resolves in a single covering-index seek instead of scanning terminal_sessions (#628).
CREATE INDEX IF NOT EXISTS terminal_sessions_remote_host_seen
ON terminal_sessions(remote_host_id, last_seen);
