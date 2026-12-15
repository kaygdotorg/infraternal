/** Exercises flow lifetime, CA authority and explicit root consent before private SSH work. */
import { expect, test } from "bun:test";
const previous = globalThis.matchMedia;
globalThis.matchMedia = (() => ({ matches: false })) as unknown as typeof matchMedia;
const { Wizard } = await import("./wizard");
if (previous) globalThis.matchMedia = previous;
else Reflect.deleteProperty(globalThis, "matchMedia");

test("a saved-key prompt completing after close never starts an SSH attempt", async () => {
  let finish: (text: string) => void = () => {};
  const unwrapped = new Promise<string>((resolve) => { finish = resolve; });
  let minted = 0, retried = 0;
  const wizard = Object.assign(Object.create(Wizard.prototype) as { alive: boolean; closing: boolean; busy: boolean; submitMethod(): Promise<void> }, {
    alive: true, closing: false, busy: false,
    fixing: { target: "one", entry: {} }, chosen: "saved",
    savedKey: { unwrap: () => unwrapped },
    deps: { service: { mintCredential: async () => { minted++; return "reference"; } } },
    setBusy() {}, addressText: () => "one", retryJob() { retried++; },
    showError() { throw new Error("unexpected fixture refusal"); },
  });
  const work = wizard.submitMethod();
  wizard.alive = false;
  wizard.closing = true;
  finish("fixture-key-input");
  await work;
  expect(minted).toBe(0);
  expect(retried).toBe(0);
});


/**
 * A wizard on the authority page with `service` as its provisioning service, built without the DOM. `observed`
 * records the page it moves to, the batches it starts and how often it tells the page that it unlocked (#807).
 */
function authorityWizard(service: object) {
  const observed: { page?: string; batches: boolean[]; unlocked: number } = { batches: [], unlocked: 0 };
  const wizard = Object.assign(Object.create(Wizard.prototype) as {
    alive: boolean; closing: boolean; authorityInitialized: boolean; authorityRoot: boolean;
    prepareAuthority(root: boolean): Promise<void>; unlockAuthority(): Promise<void>;
  }, {
    alive: true, closing: false, busy: false, deps: { service, sink: { unlocked() { observed.unlocked++; } } },
    setBusy() {}, go(page: string) { observed.page = page; },
    beginBatch(root: boolean) { observed.batches.push(root); },
    showError() { throw new Error("unexpected authority refusal"); },
  });
  return { wizard, observed };
}

test("fresh CA requires setup before any SSH attempt and preserves root consent", async () => {
  const { wizard, observed } = authorityWizard({ authorityStatus: async () => ({ initialized: false, locked: true }) });
  await wizard.prepareAuthority(true);
  expect(observed.page).toBe("authority");
  expect(wizard.authorityInitialized).toBe(false);
  expect(wizard.authorityRoot).toBe(true);
  expect(observed.batches).toEqual([]);
});

test("ready CA begins the requested installation mode without another prompt", async () => {
  const { wizard, observed } = authorityWizard({ authorityStatus: async () => ({ initialized: true, locked: false }) });
  await wizard.prepareAuthority(false);
  expect(observed.batches).toEqual([false]);
});

test("closing during CA confirmation never starts an SSH attempt", async () => {
  let finish: () => void = () => {};
  const confirmation = new Promise<void>((resolve) => { finish = resolve; });
  const { wizard, observed } = authorityWizard({ unlockAuthority: () => confirmation });
  const work = wizard.unlockAuthority();
  wizard.alive = false;
  wizard.closing = true;
  finish();
  await work;
  expect(observed.batches).toEqual([]);
  expect(observed.unlocked).toBe(0);
});

test("the card's own unlock tells the page, so no later toast offers the same unlock again (#807)", async () => {
  const { wizard, observed } = authorityWizard({ unlockAuthority: async () => undefined });
  await wizard.unlockAuthority();
  expect(observed.unlocked).toBe(1);
  expect(observed.batches.length).toBe(1);
});


test("a typed root login requires explicit consent before any installation", () => {
  const pages: string[] = [], batches: boolean[] = [];
  const wizard = Object.assign(Object.create(Wizard.prototype) as { proceed(): void }, {
    selected: [{ id: "manual", label: "machine", user: "root", address: "machine" }],
    go(page: string) { pages.push(page); },
    startBatch(root: boolean) { batches.push(root); },
  });
  wizard.proceed();
  expect(pages).toEqual(["root"]);
  expect(batches).toEqual([]);
});

/** A wizard stub that records whether a stopped host was retried or sent to the sign-in page, and with which words. */
function retryWizard(method: string | undefined) {
  const observed: { pages: string[]; retried: number } = { pages: [], retried: 0 };
  const job = { target: "one", entry: { label: "box" }, view: { state: "failed", authentication: method ? { method } : undefined } };
  const wizard = Object.assign(Object.create(Wizard.prototype) as { chooseLede?: string; fixing?: unknown; retryOrSignInAgain(job: unknown, before?: string): void }, {
    go(page: string) { observed.pages.push(page); },
    retryJob() { observed.retried++; },
  });
  return { wizard, job, observed };
}

test("a retry after a one-off key asks for the key again and says why (#807)", () => {
  const { wizard, job, observed } = retryWizard("user-key");
  wizard.retryOrSignInAgain(job);
  expect(observed).toEqual({ pages: ["choose"], retried: 0 });
  expect(wizard.fixing).toBe(job);
  expect(wizard.chooseLede).toBe("Your key was used once and isn't kept, so sign in to box again.");
});

test("a retry after a one-off password says password, after the unlock line (#807)", () => {
  const { wizard, job } = retryWizard("password");
  wizard.retryOrSignInAgain(job, "Device connections are unlocked. ");
  expect(wizard.chooseLede).toBe("Device connections are unlocked. Your password was used once and isn't kept, so sign in to box again.");
});

test("a device the server signs in to by itself is simply retried (#807)", () => {
  for (const method of ["server-key", "network", undefined]) {
    const { wizard, job, observed } = retryWizard(method);
    wizard.retryOrSignInAgain(job);
    expect(observed).toEqual({ pages: [], retried: 1 });
  }
});
