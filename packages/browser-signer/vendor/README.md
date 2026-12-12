# Roster signer WebAssembly (generated)

`scripts/build-browser-signer-wasm` writes the three `infraternal_browser_signer*` files here
from `crates/infraternal-browser-signer` (#801 U5). They are built on build-std, never on a
development host, and committed as built.

When `infraternal_browser_signer_bg.wasm` is 8 bytes (an empty module), the three files are
placeholders: they let the web app compile and its tests run, and loading them always fails.
Replace them by running the build script; do not edit them by hand.
