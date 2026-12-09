/** The shared sign-in scheme paints the page and listens for changes once per page, however many scripts use it (#784). */
import { afterEach, expect, test } from "bun:test";
import { createAuthScheme } from "./auth-scheme";

/** The globals this test replaces, restored after each test so other files in the same process never see the doubles. */
const saved = { document: globalThis.document, matchMedia: globalThis.matchMedia, addEventListener: globalThis.addEventListener };
afterEach(() => Object.assign(globalThis, saved));

/** A page double: a root with a dataset, a theme-colour meta, the system preference and a count of installed listeners. */
function page(systemLight: boolean) {
  const root = { dataset: {} as Record<string, string | undefined> };
  const meta = { content: "", setAttribute(_: string, value: string) { meta.content = value; } };
  const listeners = { system: 0, storage: 0 };
  Object.assign(globalThis, {
    document: { documentElement: root, querySelector: () => meta },
    matchMedia: () => ({ matches: systemLight, addEventListener: () => { listeners.system++; } }),
    addEventListener: (type: string) => { if (type === "storage") listeners.storage++; },
  });
  return { root, meta, listeners };
}

test("apply paints the scheme before first paint and installs no listener (#784)", () => {
  const p = page(true);
  expect(createAuthScheme().apply()).toBe(true);
  expect(p.root.dataset.authScheme).toBe("light");
  expect(p.meta.content).toBe("#f6f6f4");
  expect(p.listeners).toEqual({ system: 0, storage: 0 });
});

test("a head script's apply and the page's use leave exactly one pair of listeners (#784)", () => {
  const p = page(false);
  createAuthScheme().apply();
  const scheme = createAuthScheme();
  expect(scheme.use()).toBe(false);
  scheme.use(() => undefined);
  expect(p.root.dataset.authScheme).toBe("dark");
  expect(p.listeners).toEqual({ system: 1, storage: 1 });
});

test("a saved choice wins over the system (#784)", () => {
  page(false);
  expect(createAuthScheme(() => true).isLight()).toBe(true);
});
