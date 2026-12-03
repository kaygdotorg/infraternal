// SPDX-License-Identifier: AGPL-3.0-only
/** Read an Inbox list on change hints. A hint received during a read owns one more read. */

/** Subscribe to list changes and the server's acknowledgement on each connection. */
export type InboxChanges = (onChange: () => void) => () => void;

/** Delay before the first failed read is retried. Successful reads restore this delay. */
const INITIAL_RETRY_MS = 1000;
/** Keep one pending refresh during a long outage without continually waking the page. */
const MAX_RETRY_MS = 30_000;

/** Coalesce change hints and keep a failed read pending until it succeeds or the reader stops. */
export function inboxRefresh(read: () => Promise<void>, subscribe?: InboxChanges) {
  let reading: Promise<void> | undefined;
  let again = false;
  let stopped = false;
  let retry: number | undefined;
  let delay = INITIAL_RETRY_MS;
  const readPending = (): Promise<void> => {
    if (stopped || retry !== undefined) return Promise.resolve();
    return reading ??= (async () => {
      try {
        do {
          again = false;
          await read();
          delay = INITIAL_RETRY_MS;
        } while (again && !stopped);
      } catch {
        if (!stopped) {
          retry = window.setTimeout(() => {
            retry = undefined;
            void readPending();
          }, delay);
          delay = Math.min(delay * 2, MAX_RETRY_MS);
        }
      } finally {
        reading = undefined;
      }
    })();
  };
  const invalidate = (): void => {
    if (stopped) return;
    if (reading) again = true;
    else void readPending();
  };
  // The real server acknowledges after installing its watch. A test double can read its list immediately.
  const off = subscribe?.(invalidate);
  if (!subscribe) invalidate();
  return {
    /** A direct refresh may run before the retry deadline. Change hints still respect the backoff. */
    refresh() {
      window.clearTimeout(retry);
      retry = undefined;
      return readPending();
    },
    dispose() {
      stopped = true;
      window.clearTimeout(retry);
      off?.();
    },
  };
}
