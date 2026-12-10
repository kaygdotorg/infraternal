-- Pin the passkey domain (WebAuthn RP ID) of this deployment (D416 UI1, #580).
-- NULL until the first startup that runs `auth::passkey_domain::settle`; once a passkey
-- exists the value never changes. Existing deployments get their host at that startup.
ALTER TABLE server_settings ADD COLUMN passkey_rp_id TEXT;
