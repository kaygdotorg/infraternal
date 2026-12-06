<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Design foundations for the new app shell

J1524 · [#691](https://git.kayg.org/kayg/infraternal/issues/691) · 2026-12-01 · Proposal for owner review

This page gives the spacing, sizes, alignment and motion of the new app shell,
for the web, the Mac app and the iPhone app. It also gives a review checklist
and the places where today's product breaks these rules.

It changes no product code and no decision. [TASTE.md](TASTE.md) and
[DECISIONS.md](../../DECISIONS.md) win over this page until the owner approves a
change.

**How to read the tables.** Every value has one of these marks.

| Mark | Meaning |
| --- | --- |
| **Decided** | A decision, a TASTE row or an owner rule already says it |
| **Proposed** | New here. It needs the owner's approval in the mockup |
| **Measured** | Read from a running system on 2026-12-01 (section 18) |

Source keys such as [H-layout] are listed in [section 17](#17-sources). Web values are
CSS pixels at 100 % UI size (root 16 px). Native values are points.

Contents: [1 Owner questions](#1-questions-for-the-owner) ·
[2 Platforms](#2-platforms-and-units) · [3 Spacing](#3-spacing) ·
[4 Type](#4-type) · [5 Icons and alignment](#5-icons-and-alignment) ·
[6 Controls](#6-control-heights-and-hit-areas) · [7 List rows](#7-list-rows) ·
[8 Sidebar](#8-sidebar) · [9 Window header](#9-window-header-and-toolbar) ·
[10 Windows](#10-windows-columns-and-gutters) ·
[11 Focus, contrast](#11-focus-and-contrast) · [12 Motion](#12-motion) ·
[13 Density](#13-density) ·
[14 Phone tabs, search, sidebar blocks](#14-phone-tab-bar-search-and-a-three-block-sidebar) ·
[15 Checklist](#15-review-checklist) ·
[16 Today's faults](#16-what-breaks-these-rules-today) ·
[17 Sources](#17-sources) · [18 Method](#18-how-the-numbers-were-measured)

---

## 1. Questions for the owner

Question 1 is a conflict with an earlier decision, so it comes first.

| # | Question, and what it is for | Recommendation |
| --- | --- | --- |
| 1 | **Text size per platform.** D174 says one text size everywhere. D372 and D373 set the phone body to 15 px. On 2026-12-01 you said sizes follow each platform. This is Q66 of the app shell grill. Which wins? | Per platform (section 4). It replaces D174 and the phone sizes of D372 and D373. It matches the J1472 [size audit](https://git.kayg.org/kayg/infraternal/src/commit/fc4125acf2f8a3a585b1971ed0848b1f14dfbf6a/docs/design/ui-size-audit.md): phone body 17, labels 15, captions 13 |
| 2 | **Icon line weight.** Icons are drawn with "1.5 stroke" (TASTE, D372). The 1.5 is in a 24-unit drawing, so on screen the line is 1.0 px at 16 px. It looks thinner than the text. | Make the line 1.5 px **on screen** (section 5). Compare both in the mockup |
| 3 | **Selected row.** Today's tint has a contrast of 1.24:1 to 1.26:1 with the page. WCAG asks 3:1 for the thing that shows a state. You do not want borders on selection. | Keep the tint. Also colour the row's icon with the accent (7.4:1 Ink, 4.8:1 Paper) |
| 4 | **Heading size.** You asked for much bigger headings on 2026-11-30. On 2026-12-01 oversized headings are a fault to catch. D372 sets one title size. | One H1 per window: 20 px desktop, 22 px phone. No larger heading inside the app |
| 5 | **Rows in the shell mockup.** The J1522 mockup draws one-line settings rows 44 px high on desktop. D372 sets 32 px. | Keep 32 px for one-line rows on desktop. Use 44 px only for two-line rows |
| 6 | **Phone tab bar.** You asked for a custom bar that scrolls and holds more items. This replaces "at most five" in Q41 of the app shell grill. Apple advises against hidden tabs. | Build the scrolling bar with the rules of section 14.3, and show "four + More" beside it in the mockup. Decide on a real phone |
| 7 | **Phone search.** This is how you find anything from the phone: a pull-down gesture, or an icon in the sidebar? | Neither alone. A Search button that stays at the end of the bottom bar. Pull-down only as an extra on list screens (section 14.4) |
| 8 | **Sidebar in three blocks** (Views, app items, Inbox), each with its own scroll. | Yes on desktop when the window is tall enough. One scroll on the phone and in short windows (section 14.5) |

---

## 2. Platforms and units

| Platform | Input | Unit | Size control |
| --- | --- | --- | --- |
| Web desktop | `pointer: fine` | CSS px, written in rem | UI size 50 to 150 % (Decided, TASTE) |
| Web phone and tablet | `pointer: coarse` | CSS px, written in rem | Browser zoom and text resize |
| macOS app | Pointer and keyboard | pt | App UI size. macOS has no Dynamic Type [H-type] |
| iPhone and iPad app | Touch | pt | Dynamic Type [H-type] |

Choose the touch or pointer set from the pointer type. Choose the layout from the
width. Apple gives the same advice for layout: use size classes, not the device
type [H-layout].

In native apps, use system components for sidebars, toolbars, menus and lists.
Take their metrics from the system. Do not copy the web numbers into SwiftUI.

---

## 3. Spacing

### 3.1 Scale

The base is 4 px. 2 px and 6 px are half steps for the inside of small controls.

| Token | Value | Use |
| --- | --- | --- |
| `--sp-2` | 2 | Inside a toolbar capsule or segmented track |
| `--sp-4` | 4 | Label to its second line |
| `--sp-6` | 6 | Icon to text inside a chip |
| `--sp-8` | 8 | Default gap |
| `--sp-12` | 12 | Between windows; card inset on desktop |
| `--sp-16` | 16 | Content inset; between groups |
| `--sp-20` | 20 | macOS window edge |
| `--sp-24` | 24 | Around large empty states |
| `--sp-32` | 32 | Page-level separation |
| `--sp-48` | 48 | Empty-state breathing room |

- **Decided (D372):** 4 px grid with 2 px half steps. 3 px and 5 px round to 4.
  D372 also allows 10 and 14. **Proposed:** do not use them in the new shell.
- **Why this scale:** it is the common subset of published scales. Atlassian uses
  an 8 px base with 2, 4 and 6 [ATL]. Carbon uses 2, 4, 8, 12, 16, 24, 32, 40, 48
  [CAR]. Fluent uses a 4 px base and allows 2, 6 and 10 for icon alignment [FLU].
  Primer uses 2, 4, 6, 8, 12, 16 [PRI].

### 3.2 Named gaps (use these, not the numbers)

| Name | Web desktop | Web phone | macOS | iOS | Mark and source |
| --- | --- | --- | --- | --- | --- |
| `--gap-icon` icon to text | 8 | 8 | System `Label` | System. Measured: 16 in a plain list cell, 10 in a sidebar cell | Proposed. 8 is today's most common value |
| `--gap-icon-chip` | 6 | 6 | System | System | Proposed |
| `--gap-stack` title to second line | 2 to 4 | 4 | System | Measured 0 to 4 | Proposed |
| `--gap-control` between buttons | 8 | 12 | 8 (measured standard spacing) | System | [H-a11y], [UIS-space] |
| Inside a capsule | 0 to 2, hit areas touch | 0 | System toolbar | System toolbar | [H-point]: keep bar hit areas contiguous |
| `--gap-heading` heading to its card | 8 | 8 | System form | System grouped list | Proposed |
| `--gap-group` end of a group to next group | 24 | 24 | System | System | Adopted in 3.4 (J1752): 3 × heading gap |
| Card to its note | 6 | 6 | System | System | Today |
| `--inset-window` window edge to content | 16 | 16 | 20 (measured standard edge) | 16 (measured list margin) | Proposed |
| `--inset-row` card edge to row text | 12 | 16 | System | 16 (measured) | Web desktop is today's value |
| `--gap-window` between windows | 12 | 16 screen gutter | 1 pt divider if flush | n/a | Decided (TASTE: 12 px; phone gutter 16 px) |

Rules:

1. The space between groups is at least twice the space inside a group
   [UIS-layout]. With an 8 px heading gap, use 16 px or more above the heading.
2. Group with space first, then a card, then a line [UIS-layout], [H-layout].
3. Around a control with a visible shape, keep about 12 pt of free space on
   touch. Around a control without a shape, about 24 pt [H-a11y].
4. The same job has the same gap on every page. A page never writes its own
   number.

### 3.4 The vertical rhythm of a page (J1752, adopted)

The owner saw uneven space on desktop: a page title sat 12 px above a list but 36 px above a heading; the space between
two groups was 40 px; Themes had 38 px and a 4 px gap under its preview. Cause: three rules each added their own number
(a group gap of 16, a heading margin of 24, a toolbar margin of 12) and they stacked. Now a page has three gaps, each one
token in `shell-tokens.css`, and nothing else.

| Token | px | Where | Why |
| --- | --- | --- | --- |
| `--sh-gap-lead` | 16 | Page title (or the window header, when the title is hidden) to the first block; a toolbar or filter row to the next block | One step of the 4 px scale for the first level of nesting [UIS-layout]. Before: 12, 24 or 36 |
| `--sh-gap-heading` | 8 | A group's heading text to its card | Heading and card read as one group [H-layout] |
| `--sh-gap-group` | 24 | The end of a group to the first pixel of the next (its heading, or its card when it has none) | Three times the heading gap; the rule says at least 2 times [UIS-layout]. Before: 40 |

Rules:

1. A heading owns no space above itself. The gap between groups belongs to the groups, so the first heading of a page needs
   no rule to cancel a margin. A page-local `margin-top` on a heading is a finding.
2. The same job has the same gap on every page and on desktop and phone. Row heights stay `--sh-row-one` (32 / 44 on
   touch) and `--sh-row-two` (44 / 60); a menu row with a second line takes `--sh-row-two`.
3. `check-spacing.ts` measures all three gaps on Secrets, Publish, Mesh, Containers, Themes, Layout, Access and People (lists
   and details), desktop and phone, Ink and Paper, and fails on a drift of more than 0.5 px.

Sources. Apple's Layout page asks to group related items and to keep the same space for the same job, but it publishes no
section spacing numbers [H-layout]; the 8 / 16 / 24 values are ours, on the 4 px scale. UI Skills' better-layout gives
"group gap at least 2 x inner gap" and 16 px as the default step per level [UIS-layout]. Carbon's 8 / 16 / 24 steps and
Atlassian's 4 px grid agree on the scale [CAR], [ATL]. WCAG 2.2 sets no vertical gap, but 1.4.12 text spacing and 1.4.10
reflow need layout that survives wider spacing, so no gap is a fixed-height box [W-1.4.12].

### 3.3 Map to the J1522 mockup tokens

The mockup file `shell-tokens.css` waits for this page.

| Mockup token | Has | Use |
| --- | --- | --- |
| `--sh-mark-gap` | 6 | **8** (`--gap-icon`) |
| `--sh-inset` | 16 | 16, keep |
| `--sh-head-top`, `--sh-title-gap`, `--sh-content-gap` | 12 | 12, keep |
| `--sh-group-gap` | 16 | 24 (alias of `--sh-gap-group`, 3.4); heading gap 8; lead gap 16 |
| `--sh-sidebar-pad` | 12 | 12, keep; see section 8 |
| `--sh-window-gap` | 12 | 12, keep |
| `--sh-control` | control height | keep |
| `--sh-row` | control + 12 (44) | 32 one line, 44 two lines on desktop; 44 and 60 on phone |
| `--sh-sidebar-standard`, `-min`, `-max` | 264, 200, 440 | keep |
| `--ui-split-hit` | 12, 24 on touch | keep; also give a menu command (section 10) |

---

## 4. Type

Font: Maple Mono NF (Decided, D175). Apple asks that a custom font follow the
platform's sizes and accessibility settings [H-type]. Maple Mono is wide, so
check line lengths and truncation on real devices.

### 4.1 Web (size / line height / weight, px)

| Role | Desktop today | Desktop proposed | Phone today | Phone proposed (question 1) |
| --- | --- | --- | --- | --- |
| H1, one per window | 20 | 20 / 26 / 600 | 22 | 22 / 28 / 600 |
| Body, prose | 14 / 21.7 | 14 / 22 / 450 | 15 | 17 / 24 / 450 |
| Row name | 13 | 13 / 20 / 500 | 15 sidebar, **13 settings** | 17 / 24 / 500 |
| Label, second value | 13 | 13 / 20 / 450 | 13 | 15 / 20 / 450 |
| Control text | **13.5** | 13 / 16 / 500 | 15 | 16 / 20 / 500 |
| Secondary, help | 12 | 12 / 16 / 450 | 15 | 15 / 20 / 450 |
| Group heading | 12 / 12 / 650 caps | 12 / 16 / 600 caps | 13 | 13 / 18 / 600 caps |
| Caption (smallest) | 12 | 12 / 16 | 13 | 13 / 18 |
| Text input | 13 | 13 | 16 | 16 or more |
| Terminal | 14 | own setting | 13 | own setting |

- Line height: 1.1 to 1.3 for headings, 1.4 or more for text that wraps to three
  lines or more [UIS-type]. 120 to 145 % reads well in running text [PT-lh].
- A one-line label beside an icon uses `line-height: normal` (Decided, TASTE
  "one centre line"). Section 16 shows that this fixes today's high rows.
- Never fix the height of a box that holds text. Use a minimum height. The page
  must survive 200 % text size [W-1.4.4], reflow at 320 px [W-1.4.10] and a
  user's wider text spacing [W-1.4.12].
- Inputs on iOS stay at 16 px or more, or the browser zooms [UIS-type].
- Line length for prose: aim for 60 to 75 characters [UIS-type]; 45 to 90 is the
  wider range [PT-len]; never above 80 [W-1.4.8]. Use `max-width: 70ch`.
- Hierarchy comes from size and weight. A heading is never smaller than the
  body text under it, unless it is a short upper-case group label [UIS-type].
- Upper-case group labels take one letter spacing, `0.05em` [UIS-type].
- Changing numbers use `font-variant-numeric: tabular-nums` [UIS-type].
- Smallest text: 12 px on the web. Apple's minimum is 10 pt on macOS and 11 pt
  on iOS [H-type].

### 4.2 macOS (pt, size / line height)

Platform default 13, minimum 10 [H-type]. Measured on macOS 27.2: the system text
styles match this table. Default menu font 13, tooltip font 11.

| System style | Size / line | Weight | Our role |
| --- | --- | --- | --- |
| Large Title | 26 / 32 | Regular | Not used |
| Title 1 | 22 / 26 | Regular | Empty states, first run |
| Title 2 | 17 / 22 | Regular | H1 inside a window (semibold) |
| Title 3 | 15 / 20 | Regular | Card title |
| Headline | 13 / 16 | Bold | Row name that needs weight |
| Body | 13 / 16 | Regular | Row name, controls |
| Callout | 12 / 15 | Regular | Help text |
| Subheadline | 11 / 14 | Regular | Second line, group heading |
| Footnote, Caption 1 | 10 / 13 | Regular | Counts only |
| Caption 2 | 10 / 13 | Medium | Avoid |

### 4.3 iOS (pt, default "Large" size)

Platform default 17, minimum 11 [H-type]. Use text styles, so Dynamic Type works.

| Text style | Size / leading | Weight | Our role |
| --- | --- | --- | --- |
| Large Title | 34 / 41 | Regular | System large title on a top screen |
| Title 1 | 28 / 34 | Regular | Not used |
| Title 2 | 22 / 28 | Regular | H1 inside a screen |
| Title 3 | 20 / 25 | Regular | Card title |
| Headline | 17 / 22 | Semibold | Row name that needs weight |
| Body | 17 / 22 | Regular | Row name, text |
| Callout | 16 / 21 | Regular | Controls |
| Subhead | 15 / 20 | Regular | Second line |
| Footnote | 13 / 18 | Regular | Group heading, help |
| Caption 1 | 12 / 16 | Regular | Counts |
| Caption 2 | 11 / 13 | Regular | Avoid |

Dynamic Type range, measured on iOS 27: Body goes from 14 pt (extra small) to
23 pt (largest standard) and 53 pt (largest accessibility size). At large sizes,
stack items that sat side by side, use fewer columns, let rows grow and avoid
truncation [H-type]. Support at least 200 % text [H-a11y].

---

## 5. Icons and alignment

| Role | Web desktop | Web phone | macOS | iOS |
| --- | --- | --- | --- | --- |
| Standard icon | 16 (Decided) | 20 (J1472 audit; today 18) | System symbol size for the text style | Same |
| Small icon | 14 (Decided) | 16 (today 14) | Same | Same |
| Dock or tab icon | n/a | 24 (owner-approved) | n/a | System tab bar |
| Line weight on screen | 1.5 (question 2; today 1.0) | 1.5 (today 1.1) | Match text weight | Match text weight |

Alignment rules:

1. **One icon slot per list.** The slot is as wide as the standard icon (16 or
   20). Every glyph sits in the centre of the slot, also a status dot. The gap is
   measured from the slot to the text. A small glyph in a wide slot makes the
   visible gap larger than the token.
2. **One centre line.** The icon centre, the capital-letter centre of the text
   and the row centre agree within 0.5 px (Decided, TASTE).
3. **Wrapped text:** the icon centres on the first line (Decided, TASTE).
4. **Same baseline.** Texts of different sizes on one line share the baseline.
5. **Size to text:** an inline icon is 1 to 1.25 × the font size [UIS-icon].
6. **Weight to text:** the icon line looks as heavy as the letters beside it
   [H-icons], [UIS-icon]. A common rule is 1.5 px at weight 400 and 2 px at 500
   to 600 [UIS-icon]. In an SVG with a 24-unit box drawn at 16 px, the stroke
   value is `px × 24 / 16`. So 1.5 px needs `stroke-width: 2.25`.
7. **Optical centring:** an uneven glyph may need a small shift. Fix it in the
   icon drawing, not with a page margin [H-icons], [UIS-icon].
8. **A pill with a leading icon** may use 2 px less padding on the icon side
   [UIS-icon].
9. **Hit area is not icon size.** Grow the target around the glyph.
10. On the web, `text-box: trim-both cap alphabetic` centres capitals without
    nudges. It works in current Chrome, Safari and Firefox [MDN-trim]. Not tried
    in this product.

---

## 6. Control heights and hit areas

| Control | Web desktop | Web phone | macOS regular (measured) | iOS (measured) |
| --- | --- | --- | --- | --- |
| Button, text field, select | 32 (Decided) | 44 (Decided) | 24 (large 28, extra large 36) | button 34 medium, 50 large; text field 34 |
| Icon button, visible | 28 | 36 | system toolbar item | system bar button |
| Icon button, hit area | 28 or more | 44 | 28 default, 20 minimum [H-a11y] | 44 default, 28 minimum [H-a11y] |
| Segmented control, whole track | 32 | 44 | 24 | 31 |
| Switch | 46 × 26 (today) | 46 × 26 | 54 × 24 | 61 × 28 |
| Checkbox | system or shared | 44 target | 16 high | n/a |
| Search field | 32 | 44 | 24.5 | search bar 64 |
| Menu item | **28** (today 34) | 44 | system menu | system menu |
| Title pill, capsule | 32 (Decided) | 36 visible, 44 hit (Decided) | toolbar | navigation bar 54 |
| Tab bar | n/a | 44 targets | n/a | system, 83 with the home area |

Target rules:

- The legal floor on the web is 24 × 24 CSS px, or 24 px circles that do not
  touch [W-2.5.8]. The best practice level is 44 × 44 [W-2.5.5], [UIS-touch].
- **Product floor (Proposed):** 28 with a pointer, 44 on touch.
- Apple asks for 44 × 44 pt hit regions for buttons [H-buttons].
- Material uses 48 dp with 8 dp between targets [MAT]. A touch target under
  about 1 cm is hard to hit [NNG].
- Hit areas never overlap [UIS-a11y].
- Controls side by side have one height (Decided, TASTE).
- A child never makes its parent taller than the parent's token. Example: a
  segmented track of 32 holds 24 px segments.
- One action that needs a drag also has a click path [W-2.5.7].
- A text field centres its text: equal space above capitals and below the
  baseline, within 0.5 px.

---

## 7. List rows

| Metric | Web desktop | Web phone | macOS | iOS (measured) |
| --- | --- | --- | --- | --- |
| Sidebar row | 28 (Decided) | 44 (Decided) | system: 24 small, 32 medium, 40 large (measured) | 45 sidebar cell |
| Settings or form row | 32 (Decided) | 44 | system form | 53 plain cell |
| Two-line row | 44 to 48 | 60 to 64 | system | 69 |
| Palette or menu row | 32 | 44 | system | system |
| Row text inset | 12 in a card, 8 in a free list | 16, 8 | system | 16 |
| Cell vertical padding | centred | centred | system | 15 plain, 11 sidebar |

**Separators** (grouped cards): 1 px hairline. It starts where the row text
starts and runs to the card's trailing edge (Decided, TASTE). No line after the
last row. No lines in the sidebar.

**Grouped cards** (Decided, TASTE): a heading above one rounded card; the card
fills the content width; labels lead; values trail; help sits below the card.

- **Proposed:** the heading, the row text and the note share one left edge, the
  row text edge.
- **Proposed:** if a card needs more than one note, split it into one card per
  setting. A reader cannot match five notes to five rows.

**Tint** (hover and selection):

1. The tint is the row's own box. It never goes past the row or the card
   (Decided, owner 2026-11-30 and 12-01).
2. In a card, the tint fills the row from edge to edge. First and last rows take
   the inner corner radius (Decided, TASTE).
3. In a free list, the tint fills the row box. Its radius is the container radius
   minus the padding. Leave 0 or 2 px between rows, the same everywhere.
4. One selection state only (Decided, owner 2026-12-01). Hover is lighter than
   selection. A hovered selected row stays selected.
5. Selection also needs a cue with 3:1 contrast, not only a faint tint
   (question 3) [W-1.4.11], [W-1.4.1].
6. Keep the selected parent row marked while its child is open [H-split].
7. No borders or outlines for selection (Decided, TASTE).

**Text in rows:** one line for the name (Decided). The name is never smaller than
the second line. Long values truncate in the middle when both ends matter
[H-lists], and the full text stays reachable.

---

## 8. Sidebar

| Metric | Web desktop | Web phone | macOS | iOS |
| --- | --- | --- | --- | --- |
| Width | 264 standard, 200 to 440 (today 292) | full screen slide-over (Decided) | system; measured minimum 144 | first screen of the stack |
| Padding | 12 | 12 | system | system |
| Item height | 28 | 44 | system sidebar size | system |
| Indent per tree level | **16** (today 38) | 16 | 13 (measured default) | system |
| Icon to text | 8 | 8 | system | system |
| Gap above a top-level item | 12 | 12 | system | system |
| Text | 13 | 17 | system | system |

Rules:

- The header title, top-level labels, profile and search start on one left edge.
  Children step in by one indent. No other left edges.
- A parent label is never smaller than its children. Mark hierarchy with indent,
  weight and colour.
- Show two levels where possible [H-side]. Today Console has three (section,
  host, session); question 6 of the app shell grill covers this.
- Keep the tree of the current sidebar: guide lines, badges and account pill
  (Decided, owner 2026-11-30). Your 2026-12-01 answers for the new shell ask for
  a flat design and the same tree, so the glass look of 11-30 is under review in
  the mockup.
- The top-level items sit centred in the sidebar's height (owner's sketch,
  12-01). If they do not fit, they start at the top (section 14.5).
- Trailing counts and marks share one right edge.
- The resize handle sits in the middle of the gap beside the sidebar (Decided,
  owner 2026-11-30).
- Apple advises against important actions at the bottom of a Mac sidebar
  [H-side]. D234 and your 2026-12-01 sketch put profile and search there. Keep
  your design, and show the Inbox elsewhere when the sidebar is closed (Q14 of
  the app shell grill).
- The Mac app lets the system draw the sidebar [H-side].

---

## 9. Window header and toolbar

```
┌─ window ───────────────────────────────────────────┐
│ 12                                                 │
│ 16 [icon Title pill]              [capsule: ◻ ◻ ×] 16
│ 12                                                 │
│ 16 H1                                              │
│ 12                                                 │
│ 16 GROUP HEADING  (text on the row text edge)      │
│ 8                                                  │
│ 16 ┌ card ─ 12 Row name ───────────── value 12 ┐   │
└────────────────────────────────────────────────────┘
```

| Metric | Web desktop | Web phone | macOS | iOS |
| --- | --- | --- | --- | --- |
| Header controls | 32 | 36 visible, 44 hit | toolbar: 52 unified, 40 compact, 32 title bar only (measured) | navigation bar 54, toolbar 44 (measured) |
| Window edge to header | 12 top, 16 sides | 12, 16 | system | system |
| Header to H1, H1 to content | 12, 12 | 12, 12 | system | system |
| H1 | 20 / 26 | 22 / 28 | 17 / 22 | 22 / 28 |
| Capsule | height 32, buttons contiguous, inner pad 2 | 36 / 44 | system | system |

- One H1 per window (Decided, owner 2026-12-01). The title pill shows the path
  ("Appearance → Themes", parent dimmed). It does not repeat the H1 at the same
  size.
- Keep toolbar titles short; Apple suggests under 15 characters [H-tool].
- Use at most three groups in a toolbar [H-tool]. The one main action sits at the
  trailing end [H-tool].
- Icon buttons have a tooltip and a spoken name (Decided, TASTE).
- Title pill and capsule have the same height and the same centre line (Decided).
- Content that scrolls under the header fades out. It never ends in a hard cut
  [H-layout] (scroll edge effect).
- On the Mac, every toolbar item is also a menu command [H-tool].

---

## 10. Windows, columns and gutters

| Metric | Web | macOS |
| --- | --- | --- |
| Gap between columns and between stacked windows | 12 (Decided) | 12, or a 1 pt divider if flush [H-split] |
| Gap sidebar to first window | 12 | system |
| Workspace edge, desktop | 12 | system |
| Workspace edge, phone | 16 for the bar and the windows (Decided, TASTE) | n/a |
| Resize hit width | 12 pointer, 24 touch | system |
| Window radius, card radius, control radius | 18, 12, 8 (today's tokens) | system |

- A divider needs a visible hover state, a keyboard way and a menu command
  [W-2.5.7]. A 12 px hit width is under 24 px, so the menu command is needed
  [W-2.5.8].
- Keep each window above its minimum width. Minimums are in section 3.1 of the
  app shell grill. Apple asks for pane minimums that keep the divider visible
  [H-split].
- **No side bands and no cut borders** (Decided, owner 2026-12-01). A window that
  continues past the viewport fades inside the viewport. A fully visible window
  shows all four borders and its focus edge.
- Nested corners: inner radius = outer radius − padding − border [UIS-radius]
  (Decided, TASTE).

---

## 11. Focus and contrast

| Item | Rule | Source |
| --- | --- | --- |
| Ring | 2 px solid accent, offset 2 px; −2 px inside a clipping list. One value for each case | Today; [W-2.4.13] |
| When | Only during Tab navigation | Decided, TASTE |
| Never hidden | A focused item is not fully covered by sticky parts | [W-2.4.11] |
| Never clipped | Leave 6 px (`--focus-ring-room`) | Decided, TASTE |
| Ring contrast | 3:1 or more. Accent on Ink 7.4:1, on Paper 4.8:1 | [W-2.4.13] |
| Native | System focus: a ring on fields, a highlight in lists | [H-focus] |
| Text | 4.5:1; large text (24 px, or 18.7 px bold) 3:1 | [W-1.4.3] |
| Apple's table | Up to 17 pt: 4.5:1. 18 pt, or bold: 3:1 | [H-a11y] |
| Our themes | All text 4.5:1 or more, primary 7:1 | Decided, D365 |
| Controls and state marks | 3:1 | [W-1.4.11] |
| Colour | Never the only cue | [W-1.4.1] |

---

## 12. Motion

| Use | Duration | Curve |
| --- | --- | --- |
| Press, hover tint | `--t-press` 120 ms | `--ease-out` `cubic-bezier(0.23, 1, 0.32, 1)` |
| Popover, menu, tooltip | `--t-pop` 180 ms | `--ease-out` |
| Panel, drawer, window reflow | `--t-panel` 240 ms | `--ease-out`; drawer `cubic-bezier(0.32, 0.72, 0, 1)` |
| Keyboard action | 0 | none |

All of this is Decided (D372, TASTE section 3): nothing over 300 ms, no ease-in,
no overshoot, interruptible, and reduced motion keeps opacity only.

Outside sources agree: press 100 to 160 ms, popover 125 to 200 ms, menu 150 to
250 ms [UIS-motion]; ease-out for entrances [UIS-ease]; exits no slower than
entrances [UIS-motion]; avoid motion on frequent actions and let people cancel it
[H-motion]; a way to turn off movement [W-2.3.3]. Native apps use system springs
without bounce.

---

## 13. Density

- Two densities only, chosen by pointer type: pointer and touch (Decided,
  TASTE "pick the right behaviour"). No density setting.
- The web UI size slider scales type, rows, icons and gaps together.
- The Mac sidebar follows the system sidebar icon size [H-side].
- A dense list still keeps the target floor of section 6 [MAT-density].

---

## 14. Phone tab bar, search and a three-block sidebar

The owner asked for these three on 2026-12-01. This is research and a
recommendation. Nothing here is decided.

**Already decided or proposed:** phone dock variant A and a full-screen sidebar
slide-over (owner, 12-01). The top-level items are the tab bar, and the phone
sidebar shows only the open item's children (owner answers to J1522). The lower
dock row holds places and search (app shell grill Q39). The left-edge swipe goes
back (Q40). Views sit at the top of the sidebar (Q25). The Inbox sits at the
bottom (D234) as one card (TASTE). The owner's sketch centres the top-level items
and puts profile and search at the bottom.

### 14.1 What the sources say about tab bars

- A tab bar is for places, not actions [H-tab].
- The current page gives no fixed maximum for the iPhone. It says use the fitting
  number, fewer is easier, and think about a sidebar for a complex app [H-tab].
- **Avoid overflow tabs.** If tabs do not fit, the last one becomes "More". Hidden
  items are harder to reach and to notice [H-tab].
- Never hide or disable a tab. Give each a short label. Use badges only for
  critical news [H-tab].
- Let people choose their tabs. The iPad advice is five or fewer by default
  [H-tab].
- Current iOS: the bar floats over content. It can shrink while the person
  scrolls [H-tab], [A-minimize]. Search can be its own button at the trailing end
  [H-search].
- The sidebar-adaptable style shows a bottom bar on iPhone, a top bar that turns
  into a sidebar on iPad, and a sidebar on the Mac [A-adaptable].
- Material allows three to five items, says more puts targets too close, and says
  to avoid scrolling content in the bar [M-bottom], [AND-nav].
- NN/g: more than five are hard to fit. A scrolling bar may work, but people may
  not think to scroll, mostly when the visible items do not suggest the hidden
  ones [NNG-nav].
- NN/g study of websites on phones: hidden navigation was used in 57 % of cases,
  partly visible navigation in 86 %. Content was harder to find when navigation
  was hidden [NNG-hidden]. It did not test tab bars.

**Apps with more than five sections** (only what I could check):

- Microsoft Teams pins up to five items on phones, puts the rest under More and
  lets people reorder them [TEAMS].
- Google Play for Android used a scrolling top bar, and an older Weather Channel
  app a scrolling bottom bar. NN/g uses the second as its example of items that
  people were unlikely to find [NNG-nav].
- Apple Music lets people add a playlist to the tab bar on iPad [H-tab].

I found no checked source for a current, well-known app with a scrolling bottom
bar.

### 14.2 What fits

The J1522 mockup has seven places: Console, Mesh, Containers, Publish, Secrets,
Views and Settings. More can follow. On a 393 pt phone, with 8 px at each side and
a 56 px search button, 321 px remain. Maple Mono is wide: "Containers" is about
65 px at 11 px and 77 px at 13 px.

| Label size | Slot | Places visible | Note |
| --- | --- | --- | --- |
| 11 | 72 | 4 and a half | The half item shows that the bar scrolls |
| 13 | 92 | 3 and a half | Fewer places than a normal five-tab bar |

So the tab label needs the 11 px size, the smallest Apple allows [H-type]. This is
the one exception to the 13 px phone caption in section 4.1.

### 14.3 Options

| | A. Four + More | B. Scrolling bar (asked) | C. Four you choose, rest in the sidebar |
| --- | --- | --- | --- |
| Places visible | 4 | 4 and a half | 4 |
| Reach a hidden place | Two taps | Swipe, tap | Sidebar, tap |
| Positions stay put | Yes | Only until you scroll | Yes |
| Fits platform advice | Partly: overflow is discouraged | No | Yes |
| Native iPhone | System bar | Our own bar; we lose system behaviour such as shrink on scroll | System bar |

**Recommendation.** C follows the advice best. B is what you asked for, and it is
acceptable for a small set of named places if all these rules hold. Mock B and A
side by side. Decide B for the native iPhone app separately, because it replaces a
system control.

Rules for B:

1. The order is fixed. You can change it. The first four never move by
   themselves.
2. When more places exist, part of the next one is always visible (16 to 32 px)
   [UIS-layout], [H-scroll]. Fade only that edge.
3. Search stays outside the scrolling part, at the trailing end.
4. The selected place scrolls fully into view.
5. A badge on an off-screen place also shows at that edge.
6. Use the browser's own scrolling and snap to items. A custom drag would need a
   second way to move [W-2.5.7].
7. Build it as navigation links with the current one marked. Use the ARIA tabs
   roles only with the full tab keyboard pattern [APG-tabs].
8. Targets are 44 × 44 or more. Labels are always visible. A focused item is never
   hidden [W-2.4.11]. At large text, slots grow and fewer are visible.
9. Start the bar inside the side edges and above the home indicator, so it does
   not fight the system's back and app-switch swipes [H-gestures]. Test on a real
   iPhone.

**Costs that remain:** hidden places are found later; muscle memory is weaker; a
screen-reader user moves through every item; a swipe on a narrow strip is harder
than a tap.

### 14.4 Search on the phone

Apple names three entry points: a tab, a toolbar (the bottom one if there is room)
and a field beside the content [H-search]. If search matters, give it a primary
place, and one place that finds everything [H-searching]. A pull-down gesture is
not one of the three. A system option can hide one screen's search bar and show it
again at the top of the list [A-hides].

| | Button on the bottom bar | Pull down | Icon in the sidebar |
| --- | --- | --- | --- |
| Can be seen | Always | No | Only with the sidebar open |
| Taps | 1 | 1 gesture, only at the top of a list | 2 |
| One-hand reach | Good | Good | Poor at the top, fair at the bottom |
| Conflicts | None | Pull to refresh [A-refresh]; the browser's own refresh; terminal scrollback and app windows, where one finger belongs to the window (owner, 11-30) | None |
| Needs another way | No | Yes [W-2.5.1], [H-gestures] | No |

**Recommendation.** A Search button that stays at the trailing end of the bottom
bar. It opens the one search (D78) with the keyboard up and the field above the
keyboard [H-search]. Pull-down may be an extra on list screens that are already at
the top and have no pull to refresh. Never in a terminal, app window or log. Do
not make a sidebar icon the only way. If the sidebar later has a field that filters
the sidebar, put it at the sidebar's top [H-search]. On desktop, keep ⌘K.

### 14.5 Sidebar with three scrolling blocks

```
┌ infraternal ───────┐
│ VIEWS            5 │  block 1: grows to 5 rows, then scrolls
├╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┤
│ Console            │  block 2: takes the rest; scrolls
│ Mesh …             │
├╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌┤
│ INBOX            3 │  block 3: header + 3 rows; expands, then scrolls
├────────────────────┤
│ profile     search │  fixed
└────────────────────┘
```

- Apple's sidebar page asks for groups with disclosure, two levels at most, user
  control of the contents, and no critical action at the bottom [H-side]. None of
  the pages I read says anything about separate scroll areas in one sidebar.
- Do not put a scroll area inside another one with the same direction [H-scroll].
- Nested scroll areas trap scrolling and hide content, mostly on touch. Separate
  panes beside each other, which control separate parts, are a familiar desktop
  pattern without that dependency [BAY].

**Verdict:** a good pattern on desktop if the blocks are neighbours, never nested.
A poor one on a phone or in a short window: three small lists, hidden scroll bars,
and a thumb that cannot tell where one list ends.

| Rule | Value |
| --- | --- |
| The sidebar itself | Does not scroll while the three blocks fit |
| Size | Content first. A block scrolls only when its content does not fit |
| Views | At most 5 rows (heading + rows = 168 px), then scroll |
| App items | Takes the rest; at least 168 px. The sketch centres the items: use `justify-content: safe center`, so a long list starts at the top [MDN-safe] |
| Inbox | Collapsed: heading and up to 3 rows (112 px). Expanded: at most 40 % of the sidebar. Hidden when empty |
| Short sidebar | Under about 560 px high: one scroll for everything, and the Inbox is one row with its count. The page must still work at 256 px [W-1.4.10] |
| Cue | Half a row stays visible at a cut edge, with a fade; the heading and count stay put [H-scroll] |
| Wheel | A scroll never passes into the next block (`overscroll-behavior: contain`) |
| Keyboard | Arrows walk all three as one list; the focused row scrolls into view |
| Selection | One selected row in the whole sidebar |
| Phone | One scroll in the slide-over: Views, then the open item's children. The Inbox is one row with a count above the footer |

---

## 15. Review checklist

Run it on every screenshot at 1440 × 900 and 393 × 852, in Ink and Paper.

### 15.1 Make the overlay

**Live page.** Open the state, open the developer console, paste this, and take
the screenshot. Run it again after a change.

```js
(() => {
  document.getElementById("review-overlay")?.remove();
  const c = document.createElement("canvas"), d = devicePixelRatio, W = innerWidth, H = innerHeight;
  const g = c.getContext("2d"), min = matchMedia("(pointer: coarse)").matches ? 44 : 24;
  c.id = "review-overlay"; c.width = W * d; c.height = H * d;
  c.style.cssText = `position:fixed;inset:0;width:${W}px;height:${H}px;z-index:2147483647;pointer-events:none`;
  g.scale(d, d);
  const line = (x1, y1, x2, y2, s) => { g.strokeStyle = s; g.beginPath(); g.moveTo(x1, y1); g.lineTo(x2, y2); g.stroke(); };
  const onTop = (e, x, y) => { const h = document.elementFromPoint(x, y); return !!h && e.contains(h); };
  for (let x = 0.5; x <= W; x += 8) line(x, 0, x, H, "rgba(0,200,255,.10)");
  for (let y = 0.5; y <= H; y += 8) line(0, y, W, y, "rgba(0,200,255,.10)");
  const edges = new Map(), walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walk.nextNode());) {
    if (!n.textContent.trim() || n.parentElement.closest(".terminal-host,script,style")) continue;
    const r = document.createRange(); r.selectNodeContents(n); const b = r.getClientRects()[0];
    if (!b || b.height < 10 || !onTop(n.parentElement, b.left + 2, b.top + b.height / 2)) continue;
    const x = Math.round(b.left); edges.set(x, [...(edges.get(x) ?? []), b]);
  }
  for (const [x, boxes] of edges) {
    if (boxes.length < 2) continue;
    const top = Math.min(...boxes.map((b) => b.top));
    line(x + 0.5, top, x + 0.5, Math.max(...boxes.map((b) => b.bottom)), "#f0c");
    g.fillStyle = "#f0c"; g.font = "9px monospace"; g.fillText(String(x), x - 4, top - 2);
  }
  for (const e of document.querySelectorAll("button,a[href],input,select,[role=button],[role=tab]")) {
    const b = e.getBoundingClientRect(), cx = b.x + b.width / 2, cy = b.y + b.height / 2;
    if (!b.width || !b.height || !onTop(e, cx, cy)) continue;
    g.strokeStyle = "rgba(255,200,0,.6)"; g.strokeRect(b.x + 0.5, b.y + 0.5, b.width - 1, b.height - 1);
    line(b.left, Math.round(cy) + 0.5, b.right, Math.round(cy) + 0.5, "rgba(255,200,0,.8)");
    if (b.width < min - 0.5 || b.height < min - 0.5) { g.strokeStyle = "#f33"; g.strokeRect(cx - min / 2, cy - min / 2, min, min); }
  }
  document.body.append(c);
})();
```

Cyan is the 8 px grid. Pink lines are left edges that two or more texts share,
with their x position. Yellow shows each control's box and centre line. Red shows
the minimum target around a control that is drawn smaller; check by tapping
whether an invisible hit area covers it.

**Flat screenshot** (Mac, iPhone, or a picture from the owner). Zoom to 4×. Lay a
grid of 8 pt on it (16 pixels at 2×, 24 pixels at 3×). Measure with guides.

### 15.2 Checks

| # | Check | Pass when |
| --- | --- | --- |
| 1 | **Icon to text gap.** Measure every icon and text pair in one list, and across lists | One gap per kind (8; chips 6). Glyph centres share one x. Visible gaps differ by 1 px at most |
| 2 | **Section gaps.** Measure above and below every group heading | The same two numbers everywhere (16 above, 8 below; 12 above a top-level sidebar item). Above a content heading is at least 2 × below |
| 3 | **Tints.** Hover and select first, middle and last rows | No tint pixel outside the row box or card. Corners follow the card |
| 4 | **Text centred in fields, rows and pills.** Compare space above capitals and below the baseline | Difference 1 px at most (centre within 0.5 px) |
| 5 | **Headings.** List all text sizes | One H1 per window, at the token size. No size outside section 4. No heading smaller than the text under it |
| 6 | **Pills and baselines.** Put one horizontal guide through each row of pills | Equal heights and centres. Mixed sizes share a baseline |
| 7 | **Viewport edges.** Look at all four edges and at scroll ends | No cut border, shadow, ring or glyph. No solid side band. Hidden content fades |
| 8 | **Left edges.** Read the pink lines in each container | Title, H1, heading, rows and notes use the edges of section 9, and no others |
| 9 | **Even inset.** Measure leading and trailing, top and bottom | Equal per level (±0.5) |
| 10 | **Grid.** Check gaps and sizes against the cyan grid | Only scale values (section 3.1) |
| 11 | **Fit.** Look for a child larger than its parent | Segments, switches and buttons stay inside their row and never touch a separator |
| 12 | **Targets.** Read the red boxes, then tap | 28 with a pointer, 44 on touch; no overlap |
| 13 | **Hierarchy.** Compare a row name with its help text | Help is never larger or brighter than the name |
| 14 | **One selection.** Select, then open the child | One selected row per list; it has a 3:1 cue; no border |
| 15 | **Corners.** Look at nested shapes at 4× | Inner corner is concentric with the outer |
| 16 | **Contrast.** Sample text and state marks on the real background | 4.5:1 text, 3:1 marks |
| 17 | **Focus.** Press Tab through the state | A whole, visible ring at every stop; none after a click |
| 18 | **Large data and long names** | No overlap, no wrapped label, truncation keeps meaning |
| 19 | **Text size** at 150 % UI size, and 200 % zoom | No clipped text, no sideways page scroll |

---

## 16. What breaks these rules today

Base `origin/dev` `d2d0c3fbb`. "U" is `packages/ui/styles.css`. "S" is
`apps/tracer/style.css`. "C" is `apps/tracer/clusters.css`. Pixel numbers are
from the running app (section 18). "CSS" means read from the style sheet.

### 16.1 Shared tokens and components (`packages/ui`)

| # | Where | Today | Rule broken | Fix |
| --- | --- | --- | --- | --- |
| F1 | U:759, U:765 segmented control | Segments are control − 6 and the track adds 8: **34 px in a 32 px row, 46 px in a 44 px row**. On a phone it crosses the row separators. A segment is 38 px high | Checks 11, 12 | Segment height = control − 8; grow the hit area |
| F2 | U:1208, U:1502, U:1163, U:1154, U:796 row names; U:549 and U:1256 help text | **Phone: row names 13 px, their help 15 px** | TASTE phone text 15 to 16; D373; check 13 | Row names use the row role |
| F3 | U:508-509 heading padding; U:1233 row inset | Group heading starts at x39, row text and note at x52 (13 px apart). A settings window has three left edges: 29, 39, 52 | Check 8 | Heading takes the row inset; title pill joins the content inset |
| F4 | U:509 with U:1206; U:788; U:1045 | Space above / below a heading: 22 / 12, 20 / 12, 20 / 12; palette (S:538) 10 / 4 | Check 2 | One pair: 16 / 8 |
| F5 | U:790, U:1046, U:1145, U:1181; S:538 | Upper-case labels spaced 0.02em in four places, 0.09em in the palette; line height 1 (U:505) | One token | `0.05em`, line height 16 |
| F6 | U:35 `.ui-icon` | Stroke 1.5 in a 24 box: **1.0 px at 16, 1.125 px at 18**. 32 more declarations in U use other widths, from 1.2 to 3 (U:184, 325, 453, 838, 935, 1029, 1403 and others) | Section 5; D372 | One on-screen weight (question 2) |
| F7 | Gaps: U:765, 828, 907 (6); U:569, 1064, 1410 (8); U:160, 698, 1003, 1147, 1208 (10); S:532 (12) | Four icon-to-text gaps | Check 1 | `--gap-icon` 8, chips 6 |
| F8 | U:1301-1302 state dot | 7 px dot in an 18 px slot: visible gap in the sidebar is **13.5 px** where the token is 8 | Check 1 | Slot = icon size; size the dot to the slot |
| F9 | U:697-698 menu item | 34 px on desktop (owner, 2026-11-30: context-menu rows are too big) | Section 6 | 28 |
| F10 | U:144, U:157 button default | 44 px on desktop | D372 one control height | Default = `--ui-control-h` |
| F11 | U:905, U:988-989, U:1433, U:1506, U:998 | Chip 30, rename field 22, inbox action 28, setting field 28, footer pill 40, beside a 32 control token | Check 6 | Derive from the control token |
| F12 | U:765, U:923, U:994, U:791-806 | Phone targets under 44: segment 38, chip remove 28, rename 32, copy cells 23 to 28 (measured) | Check 12 | Add hit areas |
| F13 | U:485 `--ui-size-button` | 13.5 px | One scale | 13 desktop, 16 phone |
| F14 | U:569-573 title pill | Capitals sit 0.45 px high on desktop, **1.5 px on phone** (line height 1.4) | Check 4 | `line-height: normal` or text-box trim |
| F15 | U:1324 sidebar host label | 12 px parent above 13 px children | Check 5 | Same size as children, quieter colour |
| F16 | U:341, U:998, U:1181, U:1460, U:1606 | Visible spacing of 3, 5, 7 and 9 px. Dots and marks of 7, 9, 15 and 17 px (U:418, 426, 452, 1082, 1274, 1302) | D372 | Round to the scale; use icon tokens |
| F17 | U:973, U:1578, U:1612, U:1618 | Durations 220 ms and 140 ms outside the three tokens (also S:728, 280 ms) | D372 | `--t-pop`, `--t-press` |
| F18 | U:31, U:122, U:1431 | Ring offsets 2, −2 and 1 | Section 11 | Remove the 1 |
| F19 | U:136 with `themes.ts`:359 | Selected tint 1.26:1 (Ink), 1.24:1 (Paper); hover 1.12:1 | W-1.4.11 | Add the accent cue (question 3) |

### 16.2 App styles that the new shell must not copy

| # | Where | Today (measured) | Fix |
| --- | --- | --- | --- |
| A1 | S:460-461 tree rows; S:401 top pill | Capitals sit **0.92 px high** on desktop and **1.88 px** on phone. Screenshot pixels: 8 px above and 10 below; on phone 15 and 18. A test with `line-height: normal` gives 0 on desktop and 1.0 on phone | `line-height: normal`; then try text-box trim for the phone rest |
| A2 | S:478 tree indent | 38 px per level | 16 |
| A3 | S:446, S:461, S:478 | Sidebar left edges at x37 (title), 55 (sections), 93 (hosts), 119 (sessions) | One edge, then one indent per level |
| A4 | S:478 | 4 px between the end of one section and the next | 12 |
| A5 | S:461 | Row radius 6 inside an 18 px panel with 8 px padding | 9 (computed from the panel) |
| A6 | S:532-534 | Palette typed text is 4 px right of result names (489 / 485; phone 65 / 61) | One text edge |
| A7 | S:542 | Palette tint is 8 px shorter than its row | Tint = row box |
| A8 | C:590, C:409 | Colour dots 18 px and view menu 22 px with a pointer. The dots pass 24 px only by spacing, and are under the macOS minimum of 20 | 28 targets |
| A9 | S:681 and window layout | Phone: top bar edge at 16, settings window at 22 | One 16 px gutter |

Not a fault: window insets are even (19 px both sides), windows are 12 px apart,
sidebar and settings rows are 28, 32 and 44 px as decided, input text on phone is
16 px, and no screen used text under 12 px except the test badge.

---

## 17. Sources

All read on 2026-12-01.

**Apple Human Interface Guidelines**

| Key | Page |
| --- | --- |
| H-layout | <https://developer.apple.com/design/human-interface-guidelines/layout> |
| H-type | <https://developer.apple.com/design/human-interface-guidelines/typography> |
| H-a11y | <https://developer.apple.com/design/human-interface-guidelines/accessibility> |
| H-side | <https://developer.apple.com/design/human-interface-guidelines/sidebars> |
| H-split | <https://developer.apple.com/design/human-interface-guidelines/split-views> |
| H-tool | <https://developer.apple.com/design/human-interface-guidelines/toolbars> |
| H-lists | <https://developer.apple.com/design/human-interface-guidelines/lists-and-tables> |
| H-buttons | <https://developer.apple.com/design/human-interface-guidelines/buttons> |
| H-focus | <https://developer.apple.com/design/human-interface-guidelines/focus-and-selection> |
| H-icons | <https://developer.apple.com/design/human-interface-guidelines/icons> |
| H-motion | <https://developer.apple.com/design/human-interface-guidelines/motion> |
| H-point | <https://developer.apple.com/design/human-interface-guidelines/pointing-devices> |
| H-tab | <https://developer.apple.com/design/human-interface-guidelines/tab-bars> |
| H-search | <https://developer.apple.com/design/human-interface-guidelines/search-fields> |
| H-searching | <https://developer.apple.com/design/human-interface-guidelines/searching> |
| H-gestures | <https://developer.apple.com/design/human-interface-guidelines/gestures> |
| H-scroll | <https://developer.apple.com/design/human-interface-guidelines/scroll-views> |

**Apple developer documentation**

| Key | Page |
| --- | --- |
| A-minimize | <https://developer.apple.com/documentation/swiftui/tabbarminimizebehavior> |
| A-adaptable | <https://developer.apple.com/documentation/swiftui/tabviewstyle/sidebaradaptable> |
| A-hides | <https://developer.apple.com/documentation/uikit/uinavigationitem/hidessearchbarwhenscrolling> |
| A-refresh | <https://developer.apple.com/documentation/swiftui/view/refreshable(action:)> |

Apple's pages give default and minimum control sizes, text styles and some
spacing. They do not give macOS control heights, sidebar row heights or tree
indents. Those numbers here are measured (section 18).

**WCAG 2.2** (<https://www.w3.org/TR/WCAG22/>)

| Key | Criterion | Level |
| --- | --- | --- |
| W-1.4.1 | [Use of color](https://www.w3.org/TR/WCAG22/#use-of-color) | A |
| W-1.4.3 | [Contrast (minimum)](https://www.w3.org/TR/WCAG22/#contrast-minimum) | AA |
| W-1.4.4 | [Resize text](https://www.w3.org/TR/WCAG22/#resize-text) | AA |
| W-1.4.8 | [Visual presentation](https://www.w3.org/TR/WCAG22/#visual-presentation) | AAA |
| W-1.4.10 | [Reflow](https://www.w3.org/TR/WCAG22/#reflow) | AA |
| W-1.4.11 | [Non-text contrast](https://www.w3.org/TR/WCAG22/#non-text-contrast) | AA |
| W-1.4.12 | [Text spacing](https://www.w3.org/TR/WCAG22/#text-spacing) | AA |
| W-2.3.3 | [Animation from interactions](https://www.w3.org/TR/WCAG22/#animation-from-interactions) | AAA |
| W-2.4.11 | [Focus not obscured](https://www.w3.org/TR/WCAG22/#focus-not-obscured-minimum) | AA |
| W-2.4.13 | [Focus appearance](https://www.w3.org/TR/WCAG22/#focus-appearance) | AAA |
| W-2.5.1 | [Pointer gestures](https://www.w3.org/TR/WCAG22/#pointer-gestures) | A |
| W-2.5.5 | [Target size (enhanced)](https://www.w3.org/TR/WCAG22/#target-size-enhanced) | AAA |
| W-2.5.7 | [Dragging movements](https://www.w3.org/TR/WCAG22/#dragging-movements) | AA |
| W-2.5.8 | [Target size (minimum)](https://www.w3.org/TR/WCAG22/#target-size-minimum) | AA |

**UI Skills** (<https://www.ui-skills.com/>) is a catalogue of instruction files
for AI coding tools, written by many authors, with short lessons in its
[playbook](https://www.ui-skills.com/playbook). It is community advice, not a
standard. The rules used here:

| Key | Page | Rules taken |
| --- | --- | --- |
| UIS-layout | [better-layout](https://www.ui-skills.com/skills/jakubkrehel/better-layout) | Group gap ≥ 2 × inner gap; shared edges; one step per level (16 default); 12 between bordered controls, 24 between bare glyphs; preview 16 to 32 px of the next item |
| UIS-type | [better-typography](https://www.ui-skills.com/skills/jakubkrehel/better-typography) | Line height by role; measure 60 to 75; tracking by size; 16 px iOS inputs; tabular numbers |
| UIS-icon | [better-ui](https://www.ui-skills.com/skills/jakubkrehel/better-ui) and its [icon file](https://github.com/jakubkrehel/skills/blob/main/skills/better-ui/icons.md) | Stroke by text weight; icon 1 to 1.25 em; optical nudge; one icon set |
| UIS-radius | [concentric radius](https://www.ui-skills.com/playbook/use-concentric-border-radius) | Outer = inner + padding |
| UIS-a11y | [better-accessibility](https://www.ui-skills.com/skills/jakubkrehel/better-accessibility) | 24 floor, 40 to 44 aim; no overlapping hit areas; 3:1 ring |
| UIS-touch | [large touch targets](https://www.ui-skills.com/playbook/use-large-touch-targets) | 44 × 44 |
| UIS-space | [space between controls](https://www.ui-skills.com/playbook/give-targets-breathing-room) | About 12 px between bordered controls |
| UIS-motion | [emil-design-eng](https://www.ui-skills.com/skills/emilkowalski/emil-design-eng) | Durations by use; under 300 ms; faster exits |
| UIS-ease | [ease-out on enter](https://www.ui-skills.com/playbook/use-ease-out-on-enter) | Ease-out |

Not adopted, because the owner decided otherwise or it does not fit: sentence
case instead of upper-case group labels; a 0.96 press scale (ours is 0.97); a
fade instead of an ellipsis for long text; "never introduce custom easing" from
[baseline-ui](https://www.ui-skills.com/skills/ibelick/baseline-ui).

**Other guidance**

| Key | Page |
| --- | --- |
| ATL | [Atlassian spacing](https://atlassian.design/foundations/spacing) |
| CAR | [Carbon spacing](https://carbondesignsystem.com/elements/spacing/overview/) |
| FLU | [Fluent layout](https://fluent2.microsoft.design/layout) |
| PRI | [Primer size tokens](https://primer.style/product/primitives/size/) |
| MAT | [Material: structure and targets](https://m3.material.io/foundations/designing/structure) |
| MAT-density | [Material: density](https://m3.material.io/foundations/layout/understanding-layout/density) |
| NNG | [Touch target size](https://www.nngroup.com/articles/touch-target-size/) |
| PT-len | [Line length](https://practicaltypography.com/line-length.html) |
| PT-lh | [Line spacing](https://practicaltypography.com/line-spacing.html) |
| MDN-trim | [`text-box-trim`](https://developer.mozilla.org/en-US/docs/Web/CSS/Reference/Properties/text-box-trim) |
| MDN-safe | [`justify-content`, the `safe` keyword](https://developer.mozilla.org/en-US/docs/Web/CSS/Reference/Properties/justify-content) |
| M-bottom | [Material: bottom navigation](https://m1.material.io/components/bottom-navigation.html) |
| AND-nav | [Android: layouts and navigation patterns](https://developer.android.com/design/ui/mobile/guides/layout-and-content/layout-and-nav-patterns) |
| NNG-nav | [Basic patterns for mobile navigation](https://www.nngroup.com/articles/mobile-navigation-patterns/) |
| NNG-hidden | [Hidden navigation hurts UX metrics](https://www.nngroup.com/articles/hamburger-menus/) |
| BAY | [Avoid inline scroll areas](https://baymard.com/blog/inline-scroll-areas) |
| TEAMS | [Microsoft support: Teams navigation on phones](https://support.microsoft.com/en-us/viva/connections/viva-connections-on-mobile-devices) |
| APG-tabs | [ARIA pattern: tabs](https://www.w3.org/WAI/ARIA/apg/patterns/tabs/) |

Also read: the [web interface guidelines](https://github.com/vercel-labs/web-interface-guidelines)
list (focus, forms, truncation and touch rules; no sizes).

---

## 18. How the numbers were measured

- **Web:** a production build of `apps/tracer` at `d2d0c3fbb` (with the preview
  flag, so the canvas runs on the test double), served by the test latency proxy.
  Chromium through Playwright on an arm64 Linux build VM. Desktop 1440 × 900 at
  2×. Phone 393 × 852 at 3× with iPhone emulation. Ink theme, plain background.
  Computed styles and element boxes; capital-letter centres from font metrics,
  checked against screenshot pixels for five rows.
- **Contrast of tints:** computed from the Ink and Paper theme colours.
- **macOS:** a small AppKit program on macOS 27.2 (Xcode 27.2). It read control
  sizes, text styles, table and outline defaults, window chrome heights and
  standard Auto Layout spacing. It showed no window.
- **iOS:** a small UIKit program in a temporary iOS 27.0 iPhone simulator, deleted
  afterwards.
- **Limits:** the phone numbers are Chromium emulation, not Safari on a real
  iPhone. Paper was not captured; its sizes use the same tokens. The measured
  screens were Console, sidebar, palette and Settings (Themes, Updates,
  Shortcuts, Account). Other areas and the J1472 and J1522 previews were not
  audited. SwiftUI defaults can differ from the AppKit and UIKit values.
- **Section 14** is desk research. Its widths are arithmetic from the font's
  advance (about 0.59 em, measured in the app). No tab bar, search gesture or
  three-block sidebar was built or tried on a device.
