// SPDX-License-Identifier: AGPL-3.0-only
/** Drain invalidations without retaining a queue or throwing away a change during a read. */

/** Start one read. Any number of notices during it require just one follow-up read. */
export function coalesceInboxReads(read: () => Promise<void>): () => Promise<void> {
  let running: Promise<void> | undefined;
  let dirty = false;
  return () => {
    dirty = true;
    return running ??= Promise.resolve().then(async () => {
      try {
        while (dirty) {
          dirty = false;
          await read();
        }
      } finally {
        running = undefined;
      }
    });
  };
}
