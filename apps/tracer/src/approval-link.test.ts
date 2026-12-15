/** The approval link is read from the right place, once, and cleaned without disturbing anything else (D311, #263). */
import { expect, test } from "bun:test";
import { readApprovalLink } from "./approval-link";

const at = (path: string) => {
  const url = new URL(`https://infra.example${path}`);
  return readApprovalLink(url);
};

test("a join link carries its code in the fragment and the fragment is cleared", () => {
  const read = at("/#join=AbCdEfGhIjKlMnOp");
  expect(read.link).toEqual({ code: "AbCdEfGhIjKlMnOp", kind: "join_machine" });
  expect(read.cleaned).toBe("/");
});

test("the CLI sign-in link keeps working from the query string", () => {
  const read = at("/?device_code=AbCdEfGhIjKlMnOp");
  expect(read.link).toEqual({ code: "AbCdEfGhIjKlMnOp", kind: "sign_in" });
  expect(read.cleaned).toBe("/");
});

test("unrelated query and fragment parts survive the cleaning", () => {
  const read = at("/app?mock=1&device_code=AbCdEfGhIjKlMnOp#keep=1");
  expect(read.cleaned).toBe("/app?mock=1#keep=1");
});

test("this reader takes only the exact older fragment; anything else naming an approval is left to the strict path", () => {
  // Extra parts, a `?` a form decoder would strip, encoded names: none of these is a phone link. The page hands each
  // to `takeStrictJoinFragment`, which refuses and clears it; this reader must not read a code out of it first.
  for (const path of [
    "/app?mock=1#join=AbCdEfGhIjKlMnOp&keep=1",
    "/#?join=abcdefghijklmnop&extra=x",
    "/#?waiting=EEEE",
    "/#%6aoin=AbCdEfGhIjKlMnOp",
    "/#waiting=EEEE&keep=1",
  ]) {
    const read = at(path);
    expect(read.link).toBeUndefined();
    expect(read.cleaned).toBeUndefined();
  }
  // The sign-in code in the query is still read, and a fragment the reader doesn't own is kept as it was.
  expect(at("/app?device_code=AbCdEfGhIjKlMnOp#?join=abcdefghijklmnop").cleaned).toBe("/app#?join=abcdefghijklmnop");
});

test("a code in the query is never taken for a join code, and a fragment is never taken for a sign-in code", () => {
  expect(at("/?join=AbCdEfGhIjKlMnOp").link).toBeUndefined();
  expect(at("/#device_code=AbCdEfGhIjKlMnOp").link).toBeUndefined();
});

test("a page without a link is left alone", () => {
  const read = at("/?mock=1#top");
  expect(read.link).toBeUndefined();
  expect(read.cleaned).toBeUndefined();
});

test("two codes of any kind are refused and still cleared", () => {
  for (const path of [
    "/#join=AbCdEfGhIjKlMnOp&join=QwErTyUiOpAsDfGh",
    "/?device_code=AbCdEfGhIjKlMnOp&device_code=QwErTyUiOpAsDfGh",
    "/?device_code=AbCdEfGhIjKlMnOp#join=QwErTyUiOpAsDfGh",
  ]) {
    const read = at(path);
    expect(read.link).toHaveProperty("error");
    expect(read.link && "error" in read.link ? read.link.error : "").toContain("more than one code");
    expect(read.cleaned).toBe("/");
  }
});

test("a waiting-list entry is read from the fragment, marked as listed, and cleared", () => {
  const read = at("/?mock=1#waiting=EEEE");
  expect(read.link).toEqual({ code: "EEEE", kind: "join_machine", listed: true });
  expect(read.cleaned).toBe("/?mock=1");
});

test("an entry mixed with any other approval link is refused and still cleared", () => {
  for (const path of ["/#waiting=a&waiting=b", "/#waiting=a&join=AbCdEfGhIjKlMnOp", "/?device_code=AbCdEfGhIjKlMnOp#waiting=a"]) {
    const read = at(path);
    expect(read.link).toHaveProperty("error");
    expect(read.cleaned).toBe("/");
  }
});
