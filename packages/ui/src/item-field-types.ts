// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What a field of a Secrets item is (D455): its type, how the type shows its value, and the plain functions the field
 * list, the "Show large" screen and the QR screen share. Nothing here touches the page, so every rule has one home and
 * a test can read it.
 *
 * The nine types are text, hidden, URL, email, phone, one-time code, date, note and file. Two of them hold something
 * secret: `hidden` and `otp` (the setup key of a one-time code). Those stay masked until the person reveals them, and
 * "Show large" and "Show as QR" ask for the same reveal first.
 *
 * A one-time code is made from its setup key by `totp.ts` (RFC 6238); this module only says how a code reads once made.
 */
import { setupKeyText } from "./totp";

/** The nine field types. */
export type FieldType = "text" | "hidden" | "url" | "email" | "phone" | "otp" | "date" | "note" | "file";

/** One field of an item. `key` is the field's name as the person wrote it; `value` is what is stored (for a file, its name). */
export interface ItemField {
  id: string;
  key: string;
  type: FieldType;
  value: string;
  /** A file's size, as shown ("3.2 KB"). */
  size?: string;
}

/** What the type picker and the menus show for a type: a name, one plain line, and its glyph on the 24 px grid. */
export interface FieldTypeInfo { type: FieldType; label: string; hint: string; icon: string }

/** The types in picker order. The glyphs are the inner markup of a 24 px stroke icon. */
export const FIELD_TYPES: readonly FieldTypeInfo[] = [
  { type: "text", label: "Text", hint: "A short line", icon: '<path d="M5 7V5h14v2M12 5v14M9 19h6"/>' },
  { type: "hidden", label: "Hidden", hint: "Masked until you reveal it", icon: '<rect x="5" y="11" width="14" height="9" rx="2.5"/><path d="M8.5 11V8a3.5 3.5 0 0 1 7 0v3"/>' },
  { type: "url", label: "URL", hint: "A web address", icon: '<path d="M10 14a4 4 0 0 0 5.7 0l2.8-2.8a4 4 0 0 0-5.7-5.7L11.5 6.8"/><path d="M14 10a4 4 0 0 0-5.7 0l-2.8 2.8a4 4 0 0 0 5.7 5.7l1.3-1.3"/>' },
  { type: "email", label: "Email", hint: "An email address", icon: '<rect x="3.5" y="5.5" width="17" height="13" rx="2.5"/><path d="m4 8 8 5.5L20 8"/>' },
  { type: "phone", label: "Phone", hint: "A phone number", icon: '<path d="M6.5 4h3l1.5 4-2 1.3a10 10 0 0 0 5.7 5.7L16 13l4 1.5v3a2 2 0 0 1-2 2A14 14 0 0 1 4.5 6a2 2 0 0 1 2-2z"/>' },
  { type: "otp", label: "One-time code", hint: "Changes every 30 seconds", icon: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>' },
  { type: "date", label: "Date", hint: "A day", icon: '<rect x="4" y="5.5" width="16" height="14" rx="2.5"/><path d="M4 10h16M8.5 3.5v4M15.5 3.5v4"/>' },
  { type: "note", label: "Note", hint: "Several lines", icon: '<path d="M6 4h12v16H6z"/><path d="M9 9h6M9 13h6M9 17h3"/>' },
  { type: "file", label: "File", hint: "A file kept with the item", icon: '<path d="M7 3.5h6.5L18 8v12.5H7z"/><path d="M13.5 3.5V8H18"/>' },
];

/** The info of a type. */
export const fieldType = (type: FieldType): FieldTypeInfo => FIELD_TYPES.find((entry) => entry.type === type)!;

/** True for the types that stay masked until a reveal. */
export const isSecretType = (type: FieldType): boolean => type === "hidden" || type === "otp";

/** True when "Show large" and "Show as QR" make sense: a file has no characters to show. */
export const hasCharacters = (type: FieldType): boolean => type !== "file";

/** A fixed count of dots: it fits any width and says nothing about the value's length. */
export const MASK = "••••••••";

/** A code as the eye reads it: three digits, a thin gap, three digits. A key that makes no code reads as a dash. */
export const spacedCode = (code: string | undefined): string => (code ? `${code.slice(0, 3)} ${code.slice(3)}` : "—");

/** The text a field shows when it is not hidden, not masked and not a code. */
export function displayValue(field: ItemField): string {
  if (field.type === "date") {
    const parsed = new Date(`${field.value}T00:00:00`);
    return Number.isNaN(parsed.getTime()) ? field.value : parsed.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
  }
  if (field.type === "url") return field.value.replace(/^https?:\/\//u, "");
  return field.value;
}

/** What "Copy" puts on the clipboard. A one-time code copies `code`, the code on screen now (empty while none is made). */
export const copyText = (field: ItemField, code = ""): string => (field.type === "otp" ? code : field.value);

/**
 * What "Show as QR" encodes. A one-time code's setup key goes out as the address an authenticator app reads, so another
 * device can start making the same codes; the key is written the standard way first (`setupKeyText`), because many apps
 * refuse spaces, dashes or padding in it. Every other field encodes its text as it is.
 */
export function qrText(field: ItemField, account: string): string {
  return field.type === "otp" ? `otpauth://totp/${encodeURIComponent(account)}?secret=${encodeURIComponent(setupKeyText(field.value))}&period=30&digits=6` : field.value;
}

/** What kind of character one cell of "Show large" holds; the colours follow this. */
export type CharKind = "digit" | "letter" | "symbol" | "space";

/** The characters of a value, one per cell, each with its kind. A cell is one code point, so an emoji is one cell. */
export function characters(value: string): { char: string; kind: CharKind }[] {
  return [...value].map((char) => ({
    char,
    kind: /\p{Nd}/u.test(char) ? "digit" : /\p{L}/u.test(char) ? "letter" : /\s/u.test(char) ? "space" : "symbol",
  }));
}
