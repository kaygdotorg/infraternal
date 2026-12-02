-- Public TLS identity registered on the authenticated channel of the assigned node.
ALTER TABLE credential_proxy_nodes ADD COLUMN tls_identity TEXT
    CHECK (tls_identity IS NULL OR length(tls_identity) = 43);
