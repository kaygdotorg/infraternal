# Shared catalogue search

D425 puts the command palette and list filters on one Rust matcher. Build a
catalogue in display order. Give each row a stable ID and put labels, aliases,
and keywords in its text. An optional title is searchable and sets rank. Rows
in the same group share the best rank among the rows that matched. Input order
breaks ties. Use source order when the list already has a sort.

Queries match all words, in any order. Each word can match the title or body.
A word may match part of a field or one typo away from a full word. An empty
query returns the original order and skips query-only rows. The docs search
keeps its own ranking.

## Web

Import `createSearchIndex` from Tracer's `src/search.ts`. Create one index per
independent surface. Call `replace(rows)` when the corpus changes and
`search(text, options)` on input. Wait for the latest window and use its IDs
to find the original rows. Read `count()` only when the surface needs the
exact total. Superseded searches and counts resolve to `undefined`. Errors
reject the call and can be shown by the surface. Call `close()` on teardown.

The worker and its WebAssembly load on the first request. One worker message
can be active at a time. New input takes priority over count slices, and the
worker sleeps between messages. A failing replacement keeps the previous
catalogue. A fatal worker failure can be retried by opening a new index.

## Mac and iPhone

Create a `NativeSearchIndex` through the generated UniFFI Swift binding. Use a
serial search queue for each surface. Call `replace(input:)` when its rows
change and `window(text:ranked:offset:limit:)` on input. Count in separate tasks
using offsets in increments of 4,096 and the window generation. End the count
when an offset reaches `inputSize` or the binding returns no slice. Use
`cancel()` when the surface closes or the user clears the active operation.
The handle starts no tasks and owns no timer.

## Limits and tests

An index accepts up to 1,000,000 rows, 4 KiB per field, and 128 MiB of input
text. A query accepts up to 512 UTF-8 bytes. A window returns up to 256 IDs.
An exact total is separate from the first window. The dense case for ranked
groups may visit each repeated-group member to find the best matching rank.

Run `cargo test -p infraternal-search` for the Rust checks and deterministic
full-scan comparisons. The `catalogue_search` cargo-fuzz target reuses the
same replay. Run `bun test src/search.test.ts` from `apps/tracer` for worker
queue and error checks.
