# TASTE: Process

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

How taste gets enforced: who builds UI, mockups and verification. Part of [TASTE.md](../TASTE.md): read that index first for how rows are
added, superseded and checked. Rows sit under the heading of the round they came from.

## 2. Consistency with the product

| Rule | Owner said | Check |
|---|---|---|
| **Mockups are built inside the product** Merged into "New concepts are built on the existing app, never beside it." (#863). | | |

- **Worst-case data is part of every mockup.** Every new surface ships with a realistic worst-case fixture (long names, unbreakable emails, one item, zero items, huge counts) and is checked at the narrowest sidebar width, at 320 px and at 200% zoom. (owner, 2026-10-15: "how do i test if the card is responsive?")

## 4. Layout and behaviour

| Rule | Owner said | Check |
|---|---|---|
| **New concepts are built on the existing app, never beside it.** A mockup of a new idea reuses the product's real chrome (windows, pills, top pill, sidebar, palette, material, type) so approving it cannot pull the look elsewhere; only layout and motion are new. Mockups are built inside the product, behind a flag, against the mock test double, never as standalone pages. | "I like all the animations… but it does not follow our app aesthetics… if I approve this, it's going to result in a derailment"; "I only want mock-ups that actually look like our product" | Put the mockup's captures next to the current preview's: same borders, radii, type, material, pills. It runs in `apps/tracer` with `?proto=`. |

## 6. Process (how taste gets enforced)

- **Only the orchestrator builds UI** (D171). Codex jobs never design or restyle UI.
- **Nothing reaches the owner unverified.** Click through every state in a real browser at 1440×900, 393×852 and 375×667, in the ink and paper themes, including the unhappy ones: errors, offline, expired, empty and loading states, not only the happy path. Read every screenshot, and check this file row by row. A passing test suite is not proof of taste.
- **Mockups come before product** (D162). No new UI ships without mockup rounds and the owner's approval.
- **When the owner spots something, write it here first, then fix it.**
