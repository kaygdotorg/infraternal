#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Gate row "no middle dots": no user-facing text may use a middle dot (U+00B7) as a separator.

Why. The owner's standing rule (kayg, 2026-12-09, docs/design/TASTE.md "No middle dots"): "no middle dots anywhere". Mockups and
pages kept bringing back "a · b" as a separator. Two things side by side are given real structure instead: a second line, a row of
their own, a label, or a comma.

What it checks. Every source file that ships text to a person:
  - the web app: apps/tracer (sources, style sheets, HTML, the docs and site builders, and the test fixtures that stand in for
    real copy in mockups), packages/ui and the browser extension;
  - the CLI and every other Rust crate under crates/ (string literals; the CLI prints them);
  - the macOS and iPhone apps (apps/macos, ios), including their test files, which assert the shown words.
Comments are stripped first: a comment may quote a middle dot when it explains this rule. Docs (docs/, research/, DECISIONS.md)
are not checked. A dot written as an escape counts too: \\u00b7, \\u{b7}, \\xb7, &middot;, &#183; and &#xb7;.

Spec and unit test files (*.spec.ts, *.test.ts, Rust #[cfg(test)] modules are still scanned as source) are skipped, so a test
may assert that a middle dot is absent.

Usage: no-middle-dot.py [repo root]   (exits 1 and lists each hit as path:line: text)
"""
import os
import re
import sys

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
SCAN = ["apps/tracer", "packages/ui", "apps/browser-extension", "apps/macos", "ios", "crates"]
SKIP_DIRS = {"node_modules", "dist", "docs-dist", "site-dist", "target", "vendor", "fonts", "licenses", "figures", ".git"}
SUFFIXES = (".ts", ".css", ".html", ".rs", ".mjs", ".js", ".swift")
# The dot itself and the ways it can be written as an escape in the languages scanned.
DOT = re.compile(r"·|\\u00[bB]7|\\u\{0*[bB]7\}|\\x[bB]7|&middot;|&#183;|&#x0*[bB]7;")


def strip_comments(text: str, suffix: str) -> str:
    """Blanks out comments but keeps line breaks, so line numbers stay true. Strings are left alone (a `//` inside one is not a comment)."""
    out = []
    i, n = 0, len(text)
    quote = None
    while i < n:
        c = text[i]
        if quote:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'`" and suffix != ".css":
            # A Rust lifetime ('a) or char is short; treat ' as a quote only in web sources.
            if c == "'" and suffix in (".rs", ".swift"):
                m = re.match(r"'(\\.|[^\\'])'", text[i:])
                if m:
                    out.append(m.group(0))
                    i += len(m.group(0))
                    continue
                out.append(c)
                i += 1
                continue
            quote = c
            out.append(c)
            i += 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append(re.sub(r"[^\n]", " ", text[i:end]))
            i = end
            continue
        if text.startswith("//", i) and suffix != ".css":
            end = text.find("\n", i)
            end = n if end < 0 else end
            i = end
            continue
        if text.startswith("<!--", i) and suffix == ".html":
            end = text.find("-->", i)
            end = n if end < 0 else end + 3
            out.append(re.sub(r"[^\n]", " ", text[i:end]))
            i = end
            continue
        out.append(c)
        i += 1
    return "".join(out)


def scan() -> list[str]:
    hits = []
    for top in SCAN:
        for directory, dirs, files in os.walk(os.path.join(ROOT, top)):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in files:
                if not name.endswith(SUFFIXES) or name.endswith((".spec.ts", ".test.ts", ".d.ts")):
                    continue
                path = os.path.join(directory, name)
                try:
                    text = open(path, encoding="utf-8").read()
                except (UnicodeDecodeError, OSError):
                    continue
                if not DOT.search(text):
                    continue
                code = strip_comments(text, os.path.splitext(name)[1])
                for number, line in enumerate(code.split("\n"), 1):
                    if DOT.search(line):
                        hits.append(f"{os.path.relpath(path, ROOT)}:{number}: {line.strip()[:160]}")
    return hits


def main() -> int:
    hits = scan()
    if hits:
        print("Middle dots in user-facing text (TASTE \"No middle dots\"; use a second line, a row, a label or a comma):")
        print("\n".join(hits))
        return 1
    print("no middle dots")
    return 0


if __name__ == "__main__":
    sys.exit(main())
