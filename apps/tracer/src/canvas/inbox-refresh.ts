// SPDX-License-Identifier: AGPL-3.0-only
/** Read an Inbox list on change hints. A hint received during a read owns one more read. */

/** Subscribe to list changes and the server's acknowledgement on each connection. */
export type InboxChanges = (onChange: () => void) => () => void;

/** Connect a list reader to its event source and coalesce overlapping hints without losing the last one. */
export function inboxRefresh(read: () => Promise<void>, subscribe?: InboxChanges) {
  let reading: Promise<void> | undefined;
  let again = false;
  let stopped = false;
  const refresh = (): Promise<void> => {
    if (stopped) return Promise.resolve();
    return reading ??= (async () => {
      try {
        do {
          again = false;
          await read();
        } while (again && !stopped);
      } finally {
        reading = undefined;
      }
    })();
  };
  const invalidate = (): void => {
    if (stopped) return;
    if (reading) again = true;
    else void refresh();
  };
  // The real server acknowledges after installing its watch. A test double can read its list immediately.
  const off = subscribe?.(invalidate);
  if (!subscribe) invalidate();
  return {
    refresh,
    dispose() { stopped = true; off?.(); },
  };
}
