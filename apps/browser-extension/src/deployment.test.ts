// SPDX-License-Identifier: AGPL-3.0-only
/** The setup page's address reading and the grant it asks for. */
import { expect, test } from "bun:test";
import { hostPattern, parseServerAddress, suggestedServer } from "./channel";

test("an address is read the way a person types or pastes it, and only HTTPS is accepted", () => {
  expect(parseServerAddress("ssh.example.org")).toBe("https://ssh.example.org");
  expect(parseServerAddress("  https://ssh.example.org/ ")).toBe("https://ssh.example.org");
  expect(parseServerAddress("https://ssh.example.org/#/settings/you/browser-extension")).toBe("https://ssh.example.org");
  expect(parseServerAddress("https://ssh.example.org:8443/x?y")).toBe("https://ssh.example.org:8443");
  expect(parseServerAddress("http://ssh.example.org")).toBeUndefined();
  expect(parseServerAddress("https://user:pw@ssh.example.org")).toBeUndefined();
  expect(parseServerAddress("chrome://extensions")).toBeUndefined();
  expect(parseServerAddress("")).toBeUndefined();
});

test("Chromium asks for exactly the chosen origin's host and port; Firefox for the host", () => {
  expect(hostPattern("https://ssh.example.org", true)).toBe("https://ssh.example.org:443/*");
  expect(hostPattern("https://localhost:8443", true)).toBe("https://localhost:8443/*");
  expect(hostPattern("https://localhost:8443", false)).toBe("https://localhost/*");
});

test("the setup page reads the toolbar's suggestion, and a malformed one only leaves the field empty (review #5)", () => {
  expect(suggestedServer("#https%3A%2F%2Fssh.example.org")).toBe("https://ssh.example.org");
  expect(suggestedServer("#https://ssh.example.org:8443")).toBe("https://ssh.example.org:8443");
  expect(suggestedServer("")).toBe("");
  expect(suggestedServer("#")).toBe("");
  expect(suggestedServer("#%E0%A4%A")).toBe("");
  expect(suggestedServer("#http://ssh.example.org")).toBe("");
});
