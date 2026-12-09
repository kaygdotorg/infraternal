-- The RP ID of the passkeys a move left behind (#580, D416 UI1 with D478 #784). Since the
-- passkey domain may be a parent of the host (`server_settings.passkey_rp_id`), the old RP
-- ID can no longer be derived from `previous_origin`; startup and "move back" read it here.
-- NULL for moves recorded before this column: their old RP ID was the old host.
ALTER TABLE server_moves ADD COLUMN previous_rp_id TEXT;
