/** Watch scheduling in the app's window from before its first script runs. */
import type { Page } from "playwright/test";

/** A browser timer, with its next due time on the page's monotonic clock. */
interface ArmedTimer {
  id: number;
  kind: "timeout" | "interval";
  delay: number;
  due: number;
  chunk: string;
}

/** App callbacks and still-armed timers at one sampling boundary. */
interface HiddenWork {
  now: number;
  timers: ArmedTimer[];
  fires: { timer: ArmedTimer; count: number }[];
  callbacks: Record<"idle" | "observers" | "frameRequests" | "frames" | "posts" | "messages" | "microtasks", number>;
}

/** The two named Inbox sources pending the commit-driven refresh in J1791 (#765). */
export interface InboxTimerChunks {
  devicesWaiting?: readonly string[];
  accessLeft?: readonly string[];
}

/** The budget shared by the product gate and its browser canaries. */
export const QUIET_HIDDEN_WORK = {
  armed: [], fires: 0, idle: 0, observers: 0, frameRequests: 0, frames: 0, posts: 0, messages: 0, microtasks: 0,
};

/** Install transparent wrappers in the page world and return a reader for its counters. */
export async function watchHiddenWork(page: Page): Promise<() => Promise<HiddenWork>> {
  await page.addInitScript(() => {
    const callbacks: HiddenWork["callbacks"] = {
      idle: 0, observers: 0, frameRequests: 0, frames: 0, posts: 0, messages: 0, microtasks: 0,
    };
    const timers = new Map<number, ArmedTimer>();
    const fires = new Map<number, HiddenWork["fires"][number]>();
    let serial = 0;
    const count = (key: keyof typeof callbacks): void => { if (document.hidden) callbacks[key]++; };
    const counted = <T extends (...args: never[]) => unknown>(callback: T, key: keyof typeof callbacks): T =>
      new Proxy(callback, {
        apply(target, receiver, args) {
          count(key);
          return Reflect.apply(target, receiver, args);
        },
      });
    // Window's DOM overload returns a numeric handle. globalThis also has Node's type in this project.
    const browser: Window = window;
    for (const kind of ["timeout", "interval"] as const) {
      const api = kind === "timeout" ? "setTimeout" : "setInterval";
      const schedule = browser[api].bind(window);
      browser[api] = (handler, delay = 0, ...args: unknown[]) => {
        // Trace the immediate caller, so a timer at the same cadence in another chunk only fails the gate.
        const chunk = new Error().stack?.split("\n")[2]?.match(/\/([^/ :]+\.js):\d+:\d+\)?$/)?.[1] ?? "";
        const ms = Math.max(0, Number(delay) || 0);
        const timer: ArmedTimer = { id: ++serial, kind, delay: ms, due: performance.now() + ms, chunk };
        if (typeof handler !== "function") {
          // Keep native string timer semantics. Retain the registration until cleared so it cannot bypass the gate.
          const handle = schedule(handler, delay, ...args);
          timers.set(handle, timer);
          return handle;
        }
        const handle = schedule(function (this: Window, ...values: unknown[]) {
          if (kind === "timeout") timers.delete(handle);
          else timer.due = performance.now() + ms;
          if (document.hidden) {
            const previous = fires.get(timer.id);
            if (previous) previous.count++;
            else fires.set(timer.id, { timer, count: 1 });
          }
          Reflect.apply(handler, this, values);
        }, delay, ...args);
        timers.set(handle, timer);
        return handle;
      };
    }
    // The two clear APIs share the same timer ID pool.
    for (const api of ["clearTimeout", "clearInterval"] as const) {
      const clear = browser[api].bind(window);
      browser[api] = (handle) => {
        if (handle !== undefined) timers.delete(handle);
        clear(handle);
      };
    }
    const frame = window.requestAnimationFrame.bind(window);
    window.requestAnimationFrame = (callback) => {
      count("frameRequests");
      return frame(counted(callback, "frames"));
    };
    const idle = window.requestIdleCallback?.bind(window);
    if (idle) window.requestIdleCallback = (callback, options) => idle(counted(callback, "idle"), options);
    for (const api of ["IntersectionObserver", "ResizeObserver", "MutationObserver"] as const) {
      Reflect.set(window, api, new Proxy(window[api], {
        construct(target, [callback, ...args], newTarget) {
          return Reflect.construct(target, [counted(callback, "observers"), ...args], newTarget);
        },
      }));
    }
    const posted = <T extends (...args: never[]) => unknown>(send: T): T => counted(send, "posts");
    window.postMessage = posted(window.postMessage);
    MessagePort.prototype.postMessage = posted(MessagePort.prototype.postMessage);
    window.addEventListener("message", () => count("messages"), true);
    window.MessageChannel = new Proxy(MessageChannel, {
      construct(target, args, newTarget) {
        const channel = Reflect.construct(target, args, newTarget) as MessageChannel;
        // Leave delivery to the app's own MessagePort start() or onmessage assignment.
        channel.port1.addEventListener("message", () => count("messages"));
        channel.port2.addEventListener("message", () => count("messages"));
        return channel;
      },
    });
    const microtask = window.queueMicrotask.bind(window);
    window.queueMicrotask = (callback) => microtask(counted(callback, "microtasks"));
    Promise.prototype.then = new Proxy(Promise.prototype.then, {
      apply(target, receiver, args) {
        return Reflect.apply(target, receiver, args.map((callback) =>
          typeof callback === "function" ? counted(callback, "microtasks") : callback));
      },
    });
    Object.defineProperty(window, "__tracerHiddenWork", {
      value: (): HiddenWork => ({ now: performance.now(), timers: [...timers.values()], fires: [...fires.values()], callbacks }),
    });
  });
  return () => page.evaluate(() => {
    const read = (window as Window & { __tracerHiddenWork?: () => HiddenWork }).__tracerHiddenWork;
    if (typeof read !== "function") throw new Error("Hidden-work probe was not installed");
    return read();
  });
}

/** Score a settled sample with a narrow exception for the two source-attributed J1791 intervals. */
export function hiddenActivity(before: HiddenWork, after: HiddenWork, chunks: InboxTimerChunks = {}) {
  const allowed = new Map<string, number>();
  const pending = new Map([...before.timers, ...after.timers].map((timer) => [timer.id, timer]));
  const previousFires = new Map(before.fires.map(({ timer, count }) => [timer.id, count]));
  const fired = after.fires.flatMap(({ timer, count }) => {
    const delta = count - (previousFires.get(timer.id) ?? 0);
    return delta > 0 ? [{ timer, count: delta }] : [];
  });
  const expected = new Set<number>();
  const known = new Map([...pending, ...fired.map(({ timer }) => [timer.id, timer] as const)]);
  for (const timer of known.values()) {
    if (timer.kind !== "interval") continue;
    const name = timer.delay === 15_000 && chunks.devicesWaiting?.includes(timer.chunk) ? "devices-waiting"
      : timer.delay === 60_000 && chunks.accessLeft?.includes(timer.chunk) ? "access-left" : undefined;
    if (name && !allowed.has(name)) {
      allowed.set(name, timer.id);
      expected.add(timer.id);
    }
  }
  const armed = [...pending.values()].filter(({ id }) => !expected.has(id)).map(({ kind, delay, due, chunk }) =>
    ({ kind, delay, dueInMs: Math.round(due - after.now), chunk }));
  const fires = fired.reduce((total, { timer, count }) => total + (expected.has(timer.id) ? 0 : count), 0);
  const callbacks = Object.fromEntries(Object.entries(after.callbacks).map(([key, value]) =>
    [key, value - before.callbacks[key as keyof HiddenWork["callbacks"]]])) as HiddenWork["callbacks"];
  return {
    violations: { armed, fires, ...callbacks },
    expectedInbox: [...allowed].map(([source, id]) => ({
      source,
      delay: known.get(id)!.delay,
      firstDueInMs: Math.round((before.timers.find((timer) => timer.id === id)?.due ?? known.get(id)!.due) - before.now),
      fires: fired.find(({ timer }) => timer.id === id)?.count ?? 0,
    })),
  };
}
