// SPDX-License-Identifier: AGPL-3.0-only
/** Covers where a copyable command may break across lines (#1059): at spaces and after a path's `/`, never in a word. */
import { expect, test } from "bun:test";
import { commandParts } from "./copy-command";

test("a command splits into its words and the spaces between them, and a hyphenated word stays whole", () => {
  expect(commandParts("sudo infraternal server setup-token")).toEqual(["sudo", " ", "infraternal", " ", "server", " ", "setup-token"]);
});

test("a path splits after each slash, and the parts join back to the exact command", () => {
  const command = "cd '/home/kayg/.local/share/a-long-server-folder/state' && infraternal server setup-token --data .";
  const parts = commandParts(command);
  expect(parts.slice(0, 4)).toEqual(["cd", " ", "'/", "home/"]);
  expect(parts).toContain("a-long-server-folder/");
  expect(parts).toContain("state'");
  expect(parts.join("")).toBe(command);
});

test("runs of whitespace and a trailing slash survive the split", () => {
  expect(commandParts("a  b/")).toEqual(["a", "  ", "b/"]);
  expect(commandParts("").join("")).toBe("");
});

test("a URL's scheme stays whole: the line may break after a path's slash, never inside ://", () => {
  const command = "curl -fsSL https://git.kayg.org/install.sh | sh";
  const parts = commandParts(command);
  expect(parts).toContain("https://");
  expect(parts.slice(4, 7)).toEqual(["https://", "git.kayg.org/", "install.sh"]);
  expect(parts.join("")).toBe(command);
});

test("a run of slashes is one part with the segment before it", () => {
  expect(commandParts("a//b///c/")).toEqual(["a//", "b///", "c/"]);
  expect(commandParts("//srv").join("")).toBe("//srv");
});
