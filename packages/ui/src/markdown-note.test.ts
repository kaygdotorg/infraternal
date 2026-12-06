// SPDX-License-Identifier: AGPL-3.0-only
/** Unit tests for the safe subset Markdown note parser (D424, J1579). */
import { expect, test } from "bun:test";
import { parseInline, parseSafeMarkdown } from "./markdown-note";

test("renders bold, italic, code and https links", () => {
  expect(parseInline("CI reads **deps** with *fast* `nix copy` per [docs](https://infraternal.com/docs).")).toEqual([
    { kind: "text", text: "CI reads " },
    { kind: "strong", text: "deps" },
    { kind: "text", text: " with " },
    { kind: "em", text: "fast" },
    { kind: "text", text: " " },
    { kind: "code", text: "nix copy" },
    { kind: "text", text: " per " },
    { kind: "link", label: "docs", href: "https://infraternal.com/docs" },
    { kind: "text", text: "." },
  ]);
});

test("keeps remote images, raw HTML and javascript links as plain text", () => {
  expect(parseInline("![tracker](https://evil.example/px.png) <script>alert(1)</script> [click](javascript:alert(1))")).toEqual([
    { kind: "text", text: "![tracker](https://evil.example/px.png) <script>alert(1)</script> [click](javascript:alert(1))" },
  ]);
});

test("groups paragraphs, unordered lists and ordered lists", () => {
  const blocks = parseSafeMarkdown("Line one\nline two.\n\n- Alpha\n- Beta\n\n1. First\n2. Second");
  expect(blocks.map((b) => b.kind)).toEqual(["paragraph", "ul", "ol"]);
  expect(blocks[0]).toEqual({ kind: "paragraph", runs: [{ kind: "text", text: "Line one line two." }] });
  expect(blocks[1]).toEqual({ kind: "ul", items: [[{ kind: "text", text: "Alpha" }], [{ kind: "text", text: "Beta" }]] });
  expect(blocks[2]).toEqual({ kind: "ol", items: [[{ kind: "text", text: "First" }], [{ kind: "text", text: "Second" }]] });
});
