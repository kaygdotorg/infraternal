-- An unchanged collector keeps its generation over a coordinator restart (D416).
ALTER TABLE server_settings ADD COLUMN logs_collector BLOB;
ALTER TABLE server_settings ADD COLUMN logs_generation BLOB;
