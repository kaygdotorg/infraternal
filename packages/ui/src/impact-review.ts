// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Shared impact review block (J1579, J1587): presents point-by-point rule explanations,
 * gain/loss impact lists, live connection warnings, an expandable "Show affected access" panel
 * and an action pair (secondary + primary or destructive).
 *
 * Used across rule details, Add rule Review (including duplicate/overlap states), Remove rule review
 * and Owner transfer review so every confirmation and explanation shares one layout and contrast model.
 */
import { entityChip, type EntityRef } from "./entity-chip";

/** One bullet point in an impact review section. */
export interface ImpactPoint {
  /** Plain human-readable sentence. */
  text: string;
  /** Optional visual emphasis for warnings or cut connections. */
  tone?: "default" | "warn" | "danger" | "ok";
}

/** One titled section of points or entity chips inside a review block. */
export interface ImpactSection {
  /** Section heading (for example "What this means", "Who loses access", "Live connections"). */
  title: string;
  /** Bullet points in display order. */
  points?: readonly ImpactPoint[];
  /** Optional entity chips rendered inline under the heading (for example "Matches now"). */
  chips?: readonly EntityRef[];
  /** Optional callback when a chip is activated. */
  onChipClick?(chip: EntityRef): void;
}

/** One row inside the expandable "Show affected access" detail list. */
export interface AffectedAccessRow {
  /** Short label (for example machine or selector). */
  subject: string;
  /** Outcome description (for example "Loses TCP 443 to nix-cache"). */
  detail: string;
  /** Visual tone for kept, gained or lost access. */
  tone?: "default" | "ok" | "warn" | "danger";
}

/** One button in the review action pair. */
export interface ImpactAction {
  /** Button label. */
  label: string;
  /** Button emphasis: secondary (outline/tonal), primary (accent), or danger (`--danger-fill`). */
  tone: "secondary" | "primary" | "danger";
  /** True to focus this button first when opened from the keyboard (for example "Keep rule"). */
  initialFocus?: boolean;
  /** True when the button cannot currently be pressed. */
  disabled?: boolean;
  /** Runs when the button is clicked. */
  run(): void;
}

/** Options for {@link createImpactReview}. */
export interface ImpactReviewOptions {
  /** Optional notice banner shown above the sections (for example duplicate or stale-preview warning). */
  notice?: { text: string; tone: "info" | "warn" | "danger"; linkLabel?: string; onLink?(): void };
  /** Ordered sections of points and entity chips. */
  sections: readonly ImpactSection[];
  /** Optional expandable affected-access rows behind a "Show affected access" disclosure button. */
  affectedAccess?: readonly AffectedAccessRow[];
  /** Optional action buttons rendered at the bottom. */
  actions?: readonly ImpactAction[];
}

/** Handle returned by {@link createImpactReview}. */
export interface ImpactReview {
  readonly root: HTMLElement;
  /** Moves keyboard focus to the preferred initial action, if any. */
  focusInitial(): void;
  /** Releases listeners. */
  dispose(): void;
}

/**
 * Builds a structured impact review block from {@link ImpactReviewOptions}.
 */
export function createImpactReview(options: ImpactReviewOptions): ImpactReview {
  const events = new AbortController();
  const { signal } = events;

  const root = document.createElement("div");
  root.className = "ui-impact";

  if (options.notice) {
    const notice = document.createElement("div");
    notice.className = "ui-impact-notice";
    notice.dataset.tone = options.notice.tone;
    notice.setAttribute("role", options.notice.tone === "danger" ? "alert" : "status");
    const text = document.createElement("span");
    text.textContent = options.notice.text;
    notice.append(text);
    if (options.notice.linkLabel && options.notice.onLink) {
      const link = document.createElement("button");
      link.type = "button";
      link.className = "ui-impact-link";
      link.textContent = options.notice.linkLabel;
      const run = options.notice.onLink;
      link.addEventListener("click", () => run(), { signal });
      notice.append(link);
    }
    root.append(notice);
  }

  for (const section of options.sections) {
    const block = document.createElement("section");
    block.className = "ui-impact-section";
    const h = document.createElement("h3");
    h.className = "ui-impact-heading";
    h.textContent = section.title;
    block.append(h);

    if (section.points?.length) {
      const ul = document.createElement("ul");
      ul.className = "ui-impact-points";
      for (const point of section.points) {
        const li = document.createElement("li");
        li.className = "ui-impact-point";
        if (point.tone && point.tone !== "default") li.dataset.tone = point.tone;
        li.textContent = point.text;
        ul.append(li);
      }
      block.append(ul);
    }

    if (section.chips?.length) {
      const tray = document.createElement("div");
      tray.className = "ui-impact-chips";
      for (const ref of section.chips) {
        const chip = entityChip(ref);
        if (section.onChipClick) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "ui-chip-button";
          btn.setAttribute("aria-label", `Open ${ref.name}`);
          btn.append(chip);
          const onClick = section.onChipClick;
          btn.addEventListener("click", () => onClick(ref), { signal });
          tray.append(btn);
        } else {
          tray.append(chip);
        }
      }
      block.append(tray);
    }

    root.append(block);
  }

  if (options.affectedAccess?.length) {
    const wrap = document.createElement("div");
    wrap.className = "ui-impact-affected";
    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "ui-btn ui-btn-quiet ui-impact-affected-toggle";
    toggle.setAttribute("aria-expanded", "false");
    toggle.textContent = "Show affected access";

    const list = document.createElement("div");
    list.className = "ui-row-card ui-impact-affected-list";
    list.hidden = true;
    for (const row of options.affectedAccess) {
      const item = document.createElement("div");
      item.className = "ui-impact-affected-row";
      if (row.tone && row.tone !== "default") item.dataset.tone = row.tone;
      const subject = document.createElement("span");
      subject.className = "ui-impact-affected-subject";
      subject.textContent = row.subject;
      const detail = document.createElement("span");
      detail.className = "ui-impact-affected-detail";
      detail.textContent = row.detail;
      item.append(subject, detail);
      list.append(item);
    }

    toggle.addEventListener("click", () => {
      const open = list.hidden;
      list.hidden = !open;
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      toggle.textContent = open ? "Hide affected access" : "Show affected access";
    }, { signal });

    wrap.append(toggle, list);
    root.append(wrap);
  }

  let initialButton: HTMLButtonElement | undefined;
  if (options.actions?.length) {
    const bar = document.createElement("div");
    bar.className = "ui-action-pair";
    for (const action of options.actions) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `ui-btn ui-btn-${action.tone}`;
      btn.textContent = action.label;
      btn.disabled = Boolean(action.disabled);
      btn.addEventListener("click", () => action.run(), { signal });
      if (action.initialFocus) initialButton = btn;
      bar.append(btn);
    }
    root.append(bar);
  }

  return {
    root,
    focusInitial() { initialButton?.focus({ preventScroll: true }); },
    dispose() { events.abort(); },
  };
}
