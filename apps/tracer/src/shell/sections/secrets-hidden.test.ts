// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Secrets section stays hidden until a host answers that it stores vaults (#830). Until the owner relay lands the server
 * refuses every relayed owner call, so the real source never gets that answer: the person must never see a Secrets entry, a
 * Settings or palette row for it, or a page that says Secrets are not available. No DOM is built here; the shell lists a
 * section only while one of its pages gives a navigation entry (`shell/index.ts`), which is what these tests read.
 */
import { expect, test } from "bun:test";
import { createWindowRegistry } from "../registry";
import { createMemoryPins } from "./secrets-pins";
import type { VaultSource, VaultSourceStatus } from "./secrets-source";
import { createConnectionTransport } from "./secrets-transport";
import { createOwnerListSource } from "./secrets-vault-list";
import { createVaultSource, type LiveVaultSource } from "./secrets-vault-source";

// The section's modules read `matchMedia` when they load (the shared pointer check); this test has no page, so it answers "no match".
(globalThis as { matchMedia?: unknown }).matchMedia ??= () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
const { leaveHiddenSecrets, registerSecrets, SECRETS_EXIT_SECTION, secretsVisibility } = await import("./secrets.on-demand");

/** True when the Secrets section would be in the sidebar, the dock and the palette's "Go to": some page gives an entry. */
function sectionShown(views: ReturnType<typeof createWindowRegistry>): boolean {
  return views.inSection("secrets").some((definition) => definition.navigation?.() !== undefined);
}

/** Resolves once `source` says `status`. */
function settled(source: LiveVaultSource, status: VaultSourceStatus): Promise<void> {
  return new Promise((resolve) => {
    if (source.status() === status) { resolve(); return; }
    const off = source.onChange(() => { if (source.status() === status) { off(); resolve(); } });
  });
}

/** A source whose status a test sets, holding no vaults. */
function stubSource(initial: VaultSourceStatus): VaultSource & { set(next: VaultSourceStatus): void } {
  let status = initial;
  const listeners = new Set<() => void>();
  return {
    status: () => status,
    vaults: () => [],
    onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    retry() {},
    set(next) { status = next; for (const listener of listeners) listener(); },
  } as VaultSource & { set(next: VaultSourceStatus): void };
}

test("with no owner relay the real source ends unavailable and the section never shows, not even while it asks (#830)", async () => {
  // The server today: it does not know the relayed owner actions and refuses each call.
  const asked: string[] = [];
  const call = async (actionId: string): Promise<Record<string, unknown>> => { asked.push(actionId); throw new Error("unknown action"); };
  const transport = createConnectionTransport(call);
  const source = createVaultSource({
    accountId: "account-1", transport, list: createOwnerListSource(transport, () => ["host-1", "host-2"]), pins: createMemoryPins(),
    loadModule: () => { throw new Error("the module is never loaded without a storing host"); },
    unlockKey: async () => { throw new Error("no unlock without a storing host"); },
  });
  const views = createWindowRegistry();
  registerSecrets(views, source, { show: () => "" } as never);
  const seen: boolean[] = [sectionShown(views)];
  const off = source.onChange(() => seen.push(sectionShown(views)));
  await settled(source, "unavailable");
  off();
  expect(asked.length).toBe(2);
  expect(seen.every((shown) => !shown)).toBe(true);
  expect(sectionShown(views)).toBe(false);
  source.dispose();
});

test("the section shows only after a host answered, and hides again when the source says unavailable", () => {
  const source = stubSource("loading");
  const visible = secretsVisibility(source);
  expect(visible()).toBe(false);
  source.set("error");
  expect(visible()).toBe(false);
  source.set("locked");
  expect(visible()).toBe(true);
  // An unlock loads the list again, and a failed read errs: the section stays, it does not blink.
  for (const status of ["loading", "error", "ready"] as const) {
    source.set(status);
    expect(visible()).toBe(true);
  }
  source.set("unavailable");
  expect(visible()).toBe(false);
  // A later probe starts with `loading` again: the section waits for a host to answer once more (Neon P3-1).
  for (const status of ["loading", "error"] as const) {
    source.set(status);
    expect(visible()).toBe(false);
  }
  source.set("locked");
  expect(visible()).toBe(true);
});

test("the registered section follows the same rule, so the shell lists it only after a host answered", () => {
  const source = stubSource("loading");
  const views = createWindowRegistry();
  registerSecrets(views, source, { show: () => "" } as never);
  expect(sectionShown(views)).toBe(false);
  source.set("unavailable");
  expect(sectionShown(views)).toBe(false);
  source.set("locked");
  expect(sectionShown(views)).toBe(true);
});

/** A shell double: the section on screen, and every move it was asked for. */
function stubShell(section: string | undefined) {
  const moves: string[] = [];
  return {
    moves,
    activeSection: () => section,
    goInstead(next: string) { moves.push(next); section = next; },
    show(next: string) { section = next; },
  };
}

test("a person in the Secrets section when it becomes unavailable lands in the default section, replacing the address (#830)", async () => {
  const source = stubSource("ready");
  const shell = stubShell("secrets");
  const check = leaveHiddenSecrets(shell, source);
  check();
  await Promise.resolve();
  expect(shell.moves).toEqual([]);
  source.set("unavailable");
  // Two changes in the same moment (the source, then the shell's own redraw) move the person once.
  check();
  check();
  expect(shell.moves).toEqual([]);
  await Promise.resolve();
  expect(shell.moves).toEqual([SECRETS_EXIT_SECTION]);
});

test("a later link to #/secrets while it is unavailable is left again, and other sections are never moved (#830)", async () => {
  const source = stubSource("unavailable");
  const shell = stubShell("mesh");
  const check = leaveHiddenSecrets(shell, source);
  check();
  await Promise.resolve();
  expect(shell.moves).toEqual([]);
  shell.show("secrets");
  check();
  await Promise.resolve();
  expect(shell.moves).toEqual([SECRETS_EXIT_SECTION]);
});

test("a source that answers before the move runs keeps the person in Secrets (#830)", async () => {
  const source = stubSource("unavailable");
  const shell = stubShell("secrets");
  const check = leaveHiddenSecrets(shell, source);
  check();
  source.set("locked");
  await Promise.resolve();
  expect(shell.moves).toEqual([]);
});
