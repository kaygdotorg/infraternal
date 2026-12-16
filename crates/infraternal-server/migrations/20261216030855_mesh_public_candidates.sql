-- mesh public candidates.
-- Two more places a node can be reached directly (#1085, D196, D391):
-- `global_endpoint` is the node's stable global IPv6 address with its mesh port, as one
-- "[ip]:port" string; peers that have IPv6 too try it before any IPv4 mapping.
-- `relay_reflexive_endpoint` is the public "ip:port" the node's relay saw its mesh packets come
-- from, as the node reported it. The coordinator publishes it only while its IP matches the
-- control source or the server-reflexive IP, checked each time it loads the row.
-- Both are public coordinates, never credentials.
-- Created with scripts/new-migration (D347).
ALTER TABLE mesh_nodes ADD COLUMN global_endpoint TEXT;
ALTER TABLE mesh_nodes ADD COLUMN relay_reflexive_endpoint TEXT;
