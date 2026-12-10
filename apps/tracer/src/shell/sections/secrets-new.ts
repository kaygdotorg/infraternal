// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What a new Secrets login starts with: a strong generated password, the three usual fields, and a name taken from the
 * website when the person gives none (#830, core UX).
 *
 * The password comes from Web Crypto. Rejection sampling keeps every character equally likely: a byte at or above the
 * largest multiple of the alphabet's size is thrown away rather than folded back, which would favour the first characters.
 */
import type { VaultField, VaultItem } from "./secrets-source";

/**
 * The characters a generated password is made of. Letters and digits that are easy to tell apart when read aloud or shown
 * large (no `0/O`, `1/l/I`), plus symbols that every sign-in form we know accepts and that need no escaping in a shell.
 */
export const PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!@#%+=";

/** Length of a generated password: 20 characters of a 66-letter alphabet is about 120 bits. */
export const PASSWORD_LENGTH = 20;

/** The item id the draft of a new login has in its route (`#/secrets/vault/<vault>/+new`). A stored id never starts with `+`. */
export const DRAFT_ITEM = "+new";

/**
 * Makes a password of `length` characters from {@link PASSWORD_ALPHABET}, each one uniformly random. `random` is
 * `crypto.getRandomValues` unless a test passes its own.
 */
export function generatePassword(length = PASSWORD_LENGTH, random: (bytes: Uint8Array) => Uint8Array = (bytes) => crypto.getRandomValues(bytes)): string {
  const size = PASSWORD_ALPHABET.length;
  const limit = 256 - (256 % size);
  let out = "";
  while (out.length < length) {
    for (const byte of random(new Uint8Array(length * 2))) {
      if (byte >= limit) continue;
      out += PASSWORD_ALPHABET[byte % size];
      if (out.length === length) break;
    }
  }
  return out;
}

/** The fields of a new login, in the order of every other login: username, a generated password, website. */
export function newLoginFields(password = generatePassword()): VaultField[] {
  return [
    { id: "user", key: "Username", type: "text", value: "" },
    { id: "password", key: "Password", type: "hidden", value: password },
    { id: "site", key: "Website", type: "url", value: "" },
  ];
}

/**
 * The name a new login gets: the host of its website without a leading `www.` (`https://www.example.com/login` becomes
 * `example.com`), else "Login". The person can still rename it like any item.
 */
export function loginName(fields: readonly VaultField[]): string {
  const site = fields.find((field) => field.type === "url" && field.value.trim())?.value.trim();
  if (!site) return "Login";
  try {
    const host = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(site) ? site : `https://${site}`).hostname;
    return host.replace(/^www\./, "") || "Login";
  } catch {
    return "Login";
  }
}

/** The new item a draft becomes when it is saved: named as the person typed in Name, else from its website. */
export const loginFromDraft = (fields: readonly VaultField[], name?: string): Omit<VaultItem, "id" | "changed"> => ({
  name: name?.trim() || loginName(fields), kind: "login", fields: fields.map((field) => ({ ...field })),
});
