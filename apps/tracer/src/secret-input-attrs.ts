// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Attributes for a secret that belongs to someone else's machine and is used once: an SSH password, a key passphrase, or
 * the sudo, doas or root password that gives a host's infraternal agent full access (#824). The add-host wizard writes
 * them into its templates; the access-level pane sets them on the element it builds. Both use this one list.
 *
 * It stays `type="password"`: iOS then treats it as a secure field, so VoiceOver and the accessibility tree see dots, copy
 * and cut are blocked, and the keyboard learns nothing from it. (A text field drawn as dots with `-webkit-text-security` was
 * tried and rejected: on the iPhone Simulator its accessibility value was the plain secret, and its menu offered Select.)
 * `autocomplete="current-password"` says this is an existing password being entered, not a new one, which is the signal
 * Safari's generator ("Use Strong Password?") keys off; `autocomplete="off"` is not honoured for password fields (MDN,
 * "Turning off form autocompletion"). The `data-*` flags ask third-party password managers to stay out as well.
 */

/** Each attribute and its value; an empty value is a bare flag. */
export const ONE_OFF_SECRET: Readonly<Record<string, string>> = {
  type: "password",
  autocomplete: "current-password",
  autocorrect: "off",
  autocapitalize: "none",
  spellcheck: "false",
  enterkeyhint: "go",
  "data-1p-ignore": "",
  "data-lpignore": "true",
  "data-bwignore": "true",
  "data-form-type": "other",
};

/** The same attributes written out for an HTML template: `type="password" autocomplete="current-password" …`. */
export const ONE_OFF_SECRET_ATTRS = Object.entries(ONE_OFF_SECRET).map(([name, value]) => (value ? `${name}="${value}"` : name)).join(" ");

/** Sets the one-off secret attributes on a field built in code. */
export function markOneOffSecret(field: HTMLInputElement): void {
  for (const [name, value] of Object.entries(ONE_OFF_SECRET)) field.setAttribute(name, value);
}
