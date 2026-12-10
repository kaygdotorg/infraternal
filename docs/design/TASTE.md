# TASTE.md: the owner's design taste, written down

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

This file shapes every piece of UI in infraternal, whoever builds it: the
orchestrator, a fork, or a future design agent. Read it before you touch UI,
and check your work against it before anyone else sees it.

Each rule comes from something the owner actually spotted. The quote is
there so the reason is never lost. **When the owner spots a new annoyance,
add it here the same day**, with the quote, the rule and how to check it.
Never delete a rule. If the owner changes their mind, mark the rule
superseded and say why.

Related decisions: D72 (overlay material), D158–D162 (windows, gestures,
one component per concept, mockup rounds), D171 (Claude builds the UI).
Related documents: `segmented-selection.md` and `toast.md` in this folder.

---

## Where the rows live

The rows are split by area so each file stays small enough to read whole
and stays under the repository's 200,000-byte file cap (#863). Each area
file keeps the round headings its rows came from, and every row keeps its
bold title, which is its id: code and docs cite a row as `TASTE "<title>"`,
so find one with `grep -rn "<title>" docs/design/taste/`.

| Area | File | What it covers |
|---|---|---|
| Look | [taste/look.md](taste/look.md) | Type, colour, contrast, glass and blur, icons, and how text and surfaces render. |
| Layout | [taste/layout.md](taste/layout.md) | Spacing, alignment, rows, cards, pills, chips, headings, the sidebar and Settings rows. |
| Behaviour | [taste/behaviour.md](taste/behaviour.md) | Controls, flows, confirmations, copying, toasts, tooltips, the palette, search and status. |
| Canvas and windows | [taste/canvas.md](taste/canvas.md) | The canvas, windows, splits, resizing, and where scrolling and gestures go. |
| Motion | [taste/motion.md](taste/motion.md) | Animation, timing, easing, springs and frame rate. |
| Copy | [taste/copy.md](taste/copy.md) | The words: names, messages, captions, descriptions and prompts. |
| Phone | [taste/phone.md](taste/phone.md) | The iPhone web app and home-screen app: safe areas, bars, sticky titles, the drawer, the keyboard. |
| Process | [taste/process.md](taste/process.md) | How taste gets enforced: who builds UI, mockups and verification. |

Before UI work, read every area file the change touches; most changes touch
Look, Layout and Behaviour, and anything on a phone also touches Phone. A new
row goes into the area file it belongs to, under a heading for the round it
came from, with the quote, the rule and how to check it.
