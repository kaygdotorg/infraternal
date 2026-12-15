-- The host ID of the agent running on the server itself (#901, Q10).
-- At most one host is marked; updating this column moves the mark to another host.
-- Created with scripts/new-migration (D347).
ALTER TABLE server_settings
    ADD COLUMN server_agent_host_id BLOB
    CHECK (server_agent_host_id IS NULL OR length(server_agent_host_id) = 16);
