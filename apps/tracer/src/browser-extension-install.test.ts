// SPDX-License-Identifier: AGPL-3.0-only
/** Where the install prompts send a person (#952, #931 Q10): a store listing or infraternal.com, never the server. */
import { describe, expect, test } from "bun:test";
import {
  browserFamily, extensionInstallUrl, INSTALL_STEPS_PATH, INSTALL_STEPS_URL, SITE_ORIGIN, STORE_LISTINGS,
} from "./browser-extension-install";

/** Real user-agent strings, one per case the family split has to get right. */
const AGENTS = {
  chrome: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
  edge: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36 Edg/148.0.0.0",
  chromium: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chromium/148.0.0.0 Safari/537.36",
  firefox: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
  safari: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15",
  iphoneChrome: "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/148.0 Mobile/15E148 Safari/604.1",
  iphoneFirefox: "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/140.0 Mobile/15E148 Safari/605.1.15",
};

/**
 * The store hosts a listing may live on. A listing on any other host (a mirror, the server itself) is refused, so a
 * slip in `STORE_LISTINGS` cannot send people to a package nobody vetted.
 */
const STORE_HOSTS = new Set(["chromewebstore.google.com", "microsoftedge.microsoft.com", "addons.mozilla.org"]);

describe("browserFamily", () => {
  test("Chromium-based desktop browsers, Firefox, and everything else", () => {
    expect(browserFamily(AGENTS.chrome)).toBe("chromium");
    expect(browserFamily(AGENTS.edge)).toBe("chromium");
    expect(browserFamily(AGENTS.chromium)).toBe("chromium");
    expect(browserFamily(AGENTS.firefox)).toBe("firefox");
    expect(browserFamily(AGENTS.safari)).toBe("other");
    expect(browserFamily(AGENTS.iphoneChrome)).toBe("other");
    expect(browserFamily(AGENTS.iphoneFirefox)).toBe("other");
    expect(browserFamily("")).toBe("other");
  });
});

describe("extensionInstallUrl", () => {
  test("the fallback is the install steps on infraternal.com, an absolute https address", () => {
    expect(SITE_ORIGIN).toBe("https://infraternal.com");
    expect(INSTALL_STEPS_PATH).toBe("/docs/you/browser-extension/");
    expect(INSTALL_STEPS_URL).toBe("https://infraternal.com/docs/you/browser-extension/");
  });

  test("with no store listing yet, every browser goes to infraternal.com (TODO kayg: listings, #952)", () => {
    for (const family of ["chromium", "firefox", "other"] as const) {
      expect(extensionInstallUrl(family)).toBe(INSTALL_STEPS_URL);
    }
  });

  test("a listing, once filled in, wins for its own family only", () => {
    const listings = { chromium: "https://chromewebstore.google.com/detail/x", firefox: undefined };
    expect(extensionInstallUrl("chromium", listings)).toBe("https://chromewebstore.google.com/detail/x");
    expect(extensionInstallUrl("firefox", listings)).toBe(INSTALL_STEPS_URL);
    expect(extensionInstallUrl("other", listings)).toBe(INSTALL_STEPS_URL);
  });

  test("every address a prompt can open is https and off the server: infraternal.com or a store host", () => {
    const opened = [INSTALL_STEPS_URL, ...Object.values(STORE_LISTINGS).filter((url): url is string => url !== undefined)];
    for (const address of opened) {
      const url = new URL(address);
      expect(url.protocol).toBe("https:");
      expect(url.host === "infraternal.com" || STORE_HOSTS.has(url.host)).toBe(true);
      expect(url.pathname.startsWith("/downloads/")).toBe(false);
    }
  });
});
