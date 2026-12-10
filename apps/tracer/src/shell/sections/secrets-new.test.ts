// SPDX-License-Identifier: AGPL-3.0-only
/** The generated password and the name of a new login (#830). */
import { describe, expect, test } from "bun:test";
import { generatePassword, loginFromDraft, loginName, newLoginFields, PASSWORD_ALPHABET, PASSWORD_LENGTH } from "./secrets-new";

describe("generatePassword", () => {
  test("has the default length and only alphabet characters", () => {
    for (let round = 0; round < 200; round += 1) {
      const password = generatePassword();
      expect(password).toHaveLength(PASSWORD_LENGTH);
      for (const char of password) expect(PASSWORD_ALPHABET).toContain(char);
    }
  });

  test("throws away bytes above the last whole multiple, so no character is favoured", () => {
    // 66 letters: 256 - 256 % 66 = 198. Bytes 198..255 must be skipped, not folded onto the first letters.
    const bytes = [255, 198, 0, 197, 65];
    const password = generatePassword(3, (buffer) => { buffer.fill(255); buffer.set(bytes.slice(0, buffer.length)); return buffer; });
    expect(password).toBe(`${PASSWORD_ALPHABET[0]}${PASSWORD_ALPHABET[197 % 66]}${PASSWORD_ALPHABET[65]}`);
  });

  test("every character of the alphabet turns up over many passwords", () => {
    const seen = new Set(Array.from({ length: 400 }, () => generatePassword()).join(""));
    expect(seen.size).toBe(PASSWORD_ALPHABET.length);
  });
});

describe("loginName", () => {
  const withSite = (value: string) => newLoginFields("x").map((field) => field.id === "site" ? { ...field, value } : field);
  test("takes the host of the website, without www.", () => {
    expect(loginName(withSite("https://www.example.com/login?next=/"))).toBe("example.com");
    expect(loginName(withSite("mail.example.com"))).toBe("mail.example.com");
  });
  test("falls back to Login for an empty or unreadable website", () => {
    expect(loginName(withSite(""))).toBe("Login");
    expect(loginName(withSite("http://"))).toBe("Login");
  });
});

describe("loginFromDraft", () => {
  test("uses the name the person typed, else the website's", () => {
    const fields = newLoginFields("x").map((field) => field.id === "site" ? { ...field, value: "https://www.example.com" } : field);
    expect(loginFromDraft(fields, "  Work mail ").name).toBe("Work mail");
    expect(loginFromDraft(fields, "   ").name).toBe("example.com");
    expect(loginFromDraft(fields).name).toBe("example.com");
  });
});
