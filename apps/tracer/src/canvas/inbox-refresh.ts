// SPDX-License-Identifier: AGPL-3.0-only
/** Read an Inbox list on change hints and retry a missed read only while visible. */

/** A successful read or a new hint starts a fresh backoff. */
const INITIAL_RETRY_MS = 1000;
/** Keep one pending read through an outage without polling a healthy endpoint. */
const MAX_RETRY_MS = 30_000;

/** Coalesce hints received during a read into one more read. A refusal clears the list without retrying. */
export function createInboxReads<T>(read: () => Promise<T>, publish: (answer: T) => void, clear: () => void) {
  let running: Promise<void> | undefined;
  let dirty = false;
  let disposed = false;
  let pending = false;
  let timer: number | undefined;
  let delay = INITIAL_RETRY_MS;

  /** Only a live foreground source may read or publish. */
  const active = (): boolean => !disposed && document.visibilityState === "visible";

  /** A hidden tab keeps the pending read without keeping its timer. */
  const cancelTimer = (): void => {
    if (timer !== undefined) window.clearTimeout(timer);
    timer = undefined;
  };

  /** A list response may arrive after the tab hides or the source closes. */
  const readOne = async (): Promise<void> => {
    pending = false;
    let answer: T;
    try {
      answer = await read();
    } catch (error) {
      if (disposed) return;
      if (error instanceof Error && "status" in error && (error.status === 401 || error.status === 403)) {
        delay = INITIAL_RETRY_MS;
        if (active()) clear();
        return;
      }
      pending = true;
      // A hint queued during the failed read already calls for a fresh attempt.
      if (active() && !dirty) {
        timer = window.setTimeout(() => {
          timer = undefined;
          void request();
        }, delay);
        delay = Math.min(delay * 2, MAX_RETRY_MS);
      }
      return;
    }
    delay = INITIAL_RETRY_MS;
    if (active()) publish(answer);
  };

  /** Keep at most one read in flight and one unread hint. */
  const request = (): Promise<void> => {
    dirty = true;
    return running ??= Promise.resolve().then(async () => {
      try {
        while (dirty && active()) {
          dirty = false;
          await readOne();
        }
      } finally {
        running = undefined;
      }
    });
  };

  /** A pending read wakes on return, even without a new socket notice. */
  const onVisibility = (): void => {
    if (!active()) cancelTimer();
    else if (timer === undefined && (pending || dirty)) void request();
  };
  document.addEventListener("visibilitychange", onVisibility);
  return {
    /** A new hint supersedes the retry wait and starts the backoff again. */
    refresh(): Promise<void> {
      if (!active()) return Promise.resolve();
      cancelTimer();
      delay = INITIAL_RETRY_MS;
      return request();
    },
    /** Release the retry and ignore any response that arrives after disposal. */
    dispose(): void {
      disposed = true;
      cancelTimer();
      document.removeEventListener("visibilitychange", onVisibility);
    },
  };
}
