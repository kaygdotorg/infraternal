// SPDX-License-Identifier: AGPL-3.0-only
/** What a Secrets field's QR code holds (`qrText`): the plain rules the QR view reads, with no page. */
import { expect, test } from "bun:test";
import { qrText, type ItemField } from "./item-field-types";

/** A one-time-code field with `value` as its setup key. */
const otp = (value: string): ItemField => ({ id: "totp", key: "One-time code", type: "otp", value });

test("a one-time code's QR carries its setup key in the standard form: upper case, no spaces, dashes or padding (#830)", () => {
  const plain = "otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP&period=30&digits=6";
  expect(qrText(otp("JBSWY3DPEHPK3PXP"), "Mail")).toBe(plain);
  // The same key as a setup page or a person may write it: grouped, lower case, with padding.
  expect(qrText(otp("jbsw y3dp-ehpk 3pxp"), "Mail")).toBe(plain);
  expect(qrText(otp(" JBSW\tY3DP EHPK 3PXP====\n"), "Mail")).toBe(plain);
});

test("any other field's QR holds its text as it is, and the account name is escaped", () => {
  expect(qrText({ id: "p", key: "Password", type: "hidden", value: "a b-c==" }, "Mail")).toBe("a b-c==");
  expect(qrText(otp("JBSWY3DPEHPK3PXP"), "Bank & co")).toBe("otpauth://totp/Bank%20%26%20co?secret=JBSWY3DPEHPK3PXP&period=30&digits=6");
});
