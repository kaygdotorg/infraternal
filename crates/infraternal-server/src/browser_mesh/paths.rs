//! Browser mesh route names stay available even when the server has no remote hosts.

/// Public path for requesting a short-lived signed browser relay lease.
pub const BROWSER_LEASE_PATH: &str = "/v1/mesh/browser-lease";

/// Public path for the ciphertext-only browser mesh peer WebSocket relay entrance.
pub const BROWSER_RELAY_PATH: &str = "/v1/mesh/browser-relay";

/// Public path for the extension's proof-authenticated read of a node's key to pin.
pub const BROWSER_EXTENSION_PIN_PATH: &str = "/v1/mesh/browser-extension/pin";

/// Public path for reading a target node's browser identity key to pin.
pub const BROWSER_PIN_PATH: &str = "/v1/mesh/browser-pin";
