// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The "Can't reach" watchdog of one terminal window (#893, plan r2 §4). A window that is still not connected a while
 * after it started trying stops looking like it is loading and says it can't reach its device, with a retry. The
 * terminal keeps retrying on its own meanwhile; the watchdog only decides when the window says so.
 *
 * Rules it keeps:
 * - It never runs while the tab is hidden. A hidden tab asks nothing (D422), so it has nothing to be slow at, and a
 *   parked window must not wake to paint a notice. Hiding stops a running watchdog; showing the tab starts it afresh.
 * - It never fires over an answer. `shouldFire` is asked when the time is up, so a window that was refused, ended or
 *   connected meanwhile says nothing; and `end` stops it outright when the answer comes.
 * - A running watchdog keeps its deadline: arming it again never pushes the notice back.
 *
 * `live.ts` makes one per window binding and calls `visibilityChanged` from a `visibilitychange` listener.
 */

/** What a watchdog needs from its window. */
export interface ConnectWatchdogOptions {
  /** How long a window may try before it says it can't reach its device. */
  delayMs: number;
  /** Whether the tab is hidden now. */
  hidden(): boolean;
  /** Asked when the time is up: whether the window still has nothing better to say (not connected, refused or ended). */
  shouldFire(): boolean;
  /** Show the notice. */
  show(): void;
  /** Take the notice down. */
  clear(): void;
  /** Timers, so tests can drive them; the page's `window` timers by default. */
  timers?: { setTimeout(run: () => void, ms: number): number; clearTimeout(id: number): void };
}

/** One window's "Can't reach" watchdog. See the module comment for its rules. */
export class ConnectWatchdog {
  private timer = 0;
  /** The notice is showing. */
  private shown = false;
  /** It was armed while hidden (or hidden while running): it starts once the tab is shown. */
  private parked = false;
  private disposed = false;

  /** Makes a stopped watchdog for one window; nothing runs until `arm`. */
  constructor(private readonly options: ConnectWatchdogOptions) {}

  /** The timers to use: the stand-ins a test gave, or the page's own. */
  private get timers(): NonNullable<ConnectWatchdogOptions["timers"]> {
    return this.options.timers ?? window;
  }

  /** Whether the notice is showing now. */
  get showing(): boolean { return this.shown; }

  /** Starts the watchdog, unless it already runs; on a hidden tab it waits for the tab to be shown. */
  arm(): void {
    if (this.disposed || this.timer !== 0) return;
    if (this.options.hidden()) { this.parked = true; return; }
    this.parked = false;
    this.timer = this.timers.setTimeout(() => {
      this.timer = 0;
      if (this.disposed || this.options.hidden() || !this.options.shouldFire()) return;
      this.shown = true;
      this.options.show();
    }, this.options.delayMs);
  }

  /** Shows the notice now, without waiting (an answer such as "can't open private terminals yet", or new words). */
  showNow(): void {
    if (this.disposed) return;
    this.stopTimer();
    this.shown = true;
    this.options.show();
  }

  /** Stops the watchdog, and takes the notice down if it was showing. */
  end(): void {
    this.stopTimer();
    if (!this.shown) return;
    this.shown = false;
    this.options.clear();
  }

  /** The tab was hidden or shown: a hidden tab parks a running watchdog, a shown one starts a parked one afresh. */
  visibilityChanged(): void {
    if (this.disposed) return;
    if (this.options.hidden()) {
      if (this.timer !== 0) { this.stopTimer(); this.parked = true; }
      return;
    }
    if (this.parked) { this.parked = false; this.arm(); }
  }

  /** Stops everything for good; the window is closing. */
  dispose(): void {
    this.stopTimer();
    this.disposed = true;
  }

  /** Stops a running timer and forgets a parked start. */
  private stopTimer(): void {
    this.parked = false;
    if (this.timer === 0) return;
    this.timers.clearTimeout(this.timer);
    this.timer = 0;
  }
}
