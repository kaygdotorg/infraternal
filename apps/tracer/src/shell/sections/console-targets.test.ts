// SPDX-License-Identifier: AGPL-3.0-only
/** Deep links must preserve the admitted host identity and can never start a new shell. */
import { expect, test } from "bun:test";
import { createWindowRegistry } from "../registry";
import { formatAddress, parseAddress } from "../route";
import { newTerminalTarget, terminalIdentity, terminalRoute, terminalTarget } from "./console-targets";

/** The existing and provisional types have only one public route between them. */
test("a Console link restores the exact machine and session, and a new shell has no link", () => {
  const registry = createWindowRegistry();
  const host = "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa";
  const session = "bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb";
  const existing = terminalTarget(host, session);
  const pending = newTerminalTarget(host);
  registry.register({ section: "console", kind: "terminal", title: "", icon: "", route: terminalRoute, mount: () => ({ dispose() {} }) });
  registry.register({ section: "console", kind: "new-terminal", title: "", icon: "", persist: false, mount: () => ({ dispose() {} }) });
  const link = formatAddress(registry, { section: "console", target: existing });
  expect(link).toBe(`#/console/terminal/${host}%2F${session}`);
  expect(parseAddress(registry, link!)).toEqual({ section: "console", target: existing });
  expect(formatAddress(registry, { section: "console", target: pending })).toBeUndefined();
  expect(parseAddress(registry, `#/console/new-terminal/${host}`)).toBeUndefined();
  expect(parseAddress(registry, `#/console/terminal/${host}/${session}`)).toBeUndefined();
  expect(terminalIdentity(`embedded/${session}`)).toEqual({ hostId: "embedded", sessionId: session });
  expect(terminalIdentity(`duplicate-host-name/${session}`)).toBeUndefined();
});
