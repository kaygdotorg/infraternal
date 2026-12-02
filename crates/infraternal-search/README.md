# Shared catalogue search

D425 shares one Rust matcher across lists and the command palette. A row has
a stable ID, searchable text, an optional title, and an optional group. The
title also sets rank. Rows in the same group take the best rank among the
group's matching rows. Input order breaks ties. Use source order for lists
that already have a sort. Docs search keeps its own ranking.

Queries match all words, in any order. Each word can match the title or body.
A word may match part of a field or one edit away from a full word. An empty
query returns the original order and skips query-only rows.

## Web

Import `createSearchIndex` from Tracer's `src/search.ts`. Open one index per
independent surface. Call `replace(rows)` when the corpus changes. Call
`search(text, options)` on input. Use the returned IDs to find the original
rows. Call `count()` only when the surface needs the exact total. Superseded
searches and counts resolve to `undefined`, including superseded errors.
Active failures reject. Call `close()` on teardown.

Replacement builds in a separate worker. The previous snapshot remains usable
after rejection. When a replacement publishes, its worker takes over and the
old worker releases its memory. A lost worker can be retried by replacing its
catalogue. The build checks the emitted WASM, loader and worker by running a
small query.

Each worker request advances the current window for up to 1 ms, plus the
last bounded Rust slice. The adapter sends only one request at a time. Newer
input can take the next slot. The worker has no timers. The first page can finish from exact and prefix title ranks.
Short groups use one matching pass, and block signatures skip text that cannot
match. Deep pages use resumable rank counts without storing the preceding IDs.

## Mac and iPhone

Create a `NativeSearchIndex` through the generated UniFFI Swift binding. Use
`replace(input:)` off the main queue when the corpus changes. For interactive
queries call `beginWindow(text:ranked:offset:limit:)`, then enqueue one
`stepWindow(generation:)` at a time. Continue on `pending`, read the window on `ready`, and stop on `retired`. A newer query or `cancel()` retires earlier work. The synchronous
`window` method is for callers that can wait for a full scan.

Count in separate tasks with `countChunk(generation:offset:)`. Advance by
the page's `countStride` until the offset reaches `inputSize`, or stop if
the binding returns no count. The handle creates no background tasks.

## Bounds and tests

A catalogue accepts at most 1 million rows, 4 KiB per field, and 128 MiB of
input text. It applies a separate 144 MiB build budget to reserved text,
packed rows, and temporary ID and group tables. A query accepts 512 UTF-8
bytes. A window returns up to 256 IDs. Ranked scans use one byte per row and
per group. Source-order scans can stop once they fill the page.

Run `cargo test -p infraternal-search -p infraternal-client-ffi` for the Rust
checks. The `catalogue_search` fuzz target replays grouped and ungrouped
input against a reference scan. Run `bun test src/search.test.ts` from
`apps/tracer` for queue, byte-boundary and error checks.
