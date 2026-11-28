-- An edge assignment belongs to the stable mesh node. Existing nodes start unassigned.
ALTER TABLE mesh_nodes ADD COLUMN edge_assigned INTEGER NOT NULL DEFAULT 0 CHECK (edge_assigned IN (0, 1));
