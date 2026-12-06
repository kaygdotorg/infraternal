// SPDX-License-Identifier: AGPL-3.0-only
/** Route tests cover reference identity, section registration and exact suffix matching. */
import { expect, test } from "bun:test";
import { createWindowRegistry } from "./registry";
import { formatAddress, parseAddress, suffixRoute } from "./route";

/** Provides two live-route shapes and an unaddressable action. */
function registry() {
  const views = createWindowRegistry();
  /** The tests exercise addresses without constructing views. */
  const mount = () => ({ dispose() {} });
  views.register({ section: "console", kind: "inventory", title: "Console", icon: "", route: suffixRoute([]), mount });
  views.register({ section: "console", kind: "terminal", title: "Terminal", icon: "", route: suffixRoute(["terminal"], "required"), mount });
  views.register({ section: "console", kind: "new-terminal", title: "New terminal", icon: "", persist: false, mount });
  return views;
}

test("a stable remote terminal reference is one encoded path part", () => {
  const views = registry();
  const address = { section: "console", target: { section: "console", kind: "terminal", ref: "host/session#% ü" } };
  const hash = formatAddress(views, address);
  expect(hash).toBe("#/console/terminal/host%2Fsession%23%25%20%C3%BC");
  expect(parseAddress(views, hash!)).toEqual(address);
});

test("reserved or malformed paths never match a generic window", () => {
  const views = registry();
  for (const hash of ["#/console/terminal", "#/console/terminal/", "#/console/terminal/%F", "#/console/terminal/a/b", "#/unavailable", "#/workspaces/a/b"])
    expect(parseAddress(views, hash)).toBeUndefined();
  expect(parseAddress(views, "#/console")).toEqual({ section: "console", target: { section: "console", kind: "inventory", ref: "" } });
  expect(parseAddress(views, "#/workspaces/work")).toEqual({ workspace: "work" });
  expect(formatAddress(views, { section: "console", target: { section: "console", kind: "new-terminal", ref: "host" } })).toBeUndefined();
});

test("a workspace can open to a stable window slot", () => {
  const views = registry();
  const address = { workspace: "work", slot: "win" };
  const hash = formatAddress(views, address);
  expect(hash).toBe("#/workspaces/work/window/win");
  expect(parseAddress(views, hash!)).toEqual(address);
});
