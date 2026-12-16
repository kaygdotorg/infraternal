-- A move or clear of the server agent mark is a mesh change (#1116).
--
-- The mesh's server node is the host named by server_settings.server_agent_host_id. A
-- coordinator caches its compiled view by mesh_state.revision, and every worker rereads only
-- when the revision moves, so a mark write that left it alone kept serving the old server node
-- from the cache until some unrelated change. Bumping it here, in the same transaction as the
-- write, covers every writer of the mark (an owner's own-device approval, fixtures, future
-- paths) without a second copy in Rust, as 0024 and the removal-intent trigger do for removals.
-- A write that leaves the mark as it was bumps nothing.
-- Created with scripts/new-migration (D347).
CREATE TRIGGER server_agent_mark_bumps_mesh_revision
AFTER UPDATE OF server_agent_host_id ON server_settings
WHEN OLD.server_agent_host_id IS NOT NEW.server_agent_host_id
BEGIN
    SELECT RAISE(ABORT, 'Mesh revision exhausted') WHERE
        (SELECT revision FROM mesh_state WHERE singleton=1)=9223372036854775807;
    UPDATE mesh_state SET revision=revision+1 WHERE singleton=1;
END;
