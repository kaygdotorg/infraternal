-- An publish node assignment belongs to the stable mesh node. Existing nodes start unassigned.
ALTER TABLE mesh_nodes ADD COLUMN publish_assigned INTEGER NOT NULL DEFAULT 0 CHECK (publish_assigned IN (0, 1));
