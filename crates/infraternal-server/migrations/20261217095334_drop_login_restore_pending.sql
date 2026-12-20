-- drop login restore pending.
-- The server no longer lifts a login refusal on a device after enrollment or before a new
-- browser shell (#1118, signed opens C2s), so nothing reads or writes this flag. Dropped
-- outright: no release has shipped it, so no value is carried anywhere (D548).
ALTER TABLE remote_hosts DROP COLUMN login_restore_pending;
