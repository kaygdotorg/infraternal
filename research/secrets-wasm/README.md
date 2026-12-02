# The Secrets core in a browser

What the WebAssembly build of the QR unlock core costs to load and run (#609).
`REPORT.md` has the numbers.

## Run it

1. Build the module (writes it and prints its sizes):

       nix develop .#wasm -c scripts/build-secrets-wasm <out-dir>

2. Run the exchange in headless browsers. It uses the Playwright that the web
   app's tests use (`bun install --frozen-lockfile` in `apps/tracer` first):

       nix develop -c node research/secrets-wasm/run.mjs <out-dir> 500 chromium

For the real Safari, on a Mac: start `safaridriver -p 4444` in the logged-in
user's session, then `node research/secrets-wasm/run.mjs <out-dir> 500 safari`.

`run.mjs` serves the page on `127.0.0.1` with the isolation headers that give
browsers their finest timer. `exchange.js` runs two sessions of one account
through the whole unlock, checks that it works and that a changed answer,
another server's code, a locked phone and a short passkey output are refused,
and then times each step.
