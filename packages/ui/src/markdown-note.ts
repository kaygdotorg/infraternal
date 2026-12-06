// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Safe subset Markdown renderer and inline note editor (D424, J1579).
 *
 * Renders only paragraphs, unordered and ordered lists, bold, italic, inline code and safe links
 * (`https:`, `http:`, `mailto:`). Unsupported markup — raw HTML tags, remote images (`![alt](url)`),
 * embedded frames and tables — stays literal plain text, so user-written notes never fetch external
 * resources or run scripts.
 *
 * The editor switches in place between Markdown text and a live preview, with Cancel and Save actions
 * and an optional stale-note banner ("View latest note") that keeps the author's draft intact.
 */

/** Protocols permitted in rendered note links. */
const SAFE_LINK = /^(https?:|mailto:)/i;

/** Inline token pattern: bold, italic, code, or a markdown link (excluding image syntax `![...]`). */
const INLINE_TOKEN = /(!\[[^\]]*\]\([^)]*\))|\*\*([^*\n]+)\*\*|\*([^*\n]+)\*|`([^`\n]+)`|\[([^\]]+)\]\(([^)\s]+)\)/g;

/** One inline run produced by {@link parseInline}. */
export type MarkdownInline =
  | { kind: "text"; text: string }
  | { kind: "strong"; text: string }
  | { kind: "em"; text: string }
  | { kind: "code"; text: string }
  | { kind: "link"; label: string; href: string };

/** One block produced by {@link parseSafeMarkdown}. */
export type MarkdownBlock =
  | { kind: "paragraph"; runs: MarkdownInline[] }
  | { kind: "ul" | "ol"; items: MarkdownInline[][] };

/** Parses inline Markdown runs for one line. Remote images and unsafe link schemes stay plain text. */
export function parseInline(text: string): MarkdownInline[] {
  const runs: MarkdownInline[] = [];
  const pushText = (value: string): void => {
    if (!value) return;
    const prev = runs[runs.length - 1];
    if (prev && prev.kind === "text") prev.text += value;
    else runs.push({ kind: "text", text: value });
  };
  let cursor = 0;
  for (const match of text.matchAll(INLINE_TOKEN)) {
    const start = match.index ?? 0;
    if (start > cursor) pushText(text.slice(cursor, start));
    const [full, image, bold, italic, code, linkLabel, linkHref] = match;
    if (image) {
      // Remote images are kept as literal text so notes never trigger network fetches.
      pushText(full);
    } else if (bold !== undefined) {
      runs.push({ kind: "strong", text: bold });
    } else if (italic !== undefined) {
      runs.push({ kind: "em", text: italic });
    } else if (code !== undefined) {
      runs.push({ kind: "code", text: code });
    } else if (linkLabel !== undefined && linkHref !== undefined && SAFE_LINK.test(linkHref)) {
      runs.push({ kind: "link", label: linkLabel, href: linkHref });
    } else {
      pushText(full);
    }
    cursor = start + full.length;
  }
  if (cursor < text.length) pushText(text.slice(cursor));
  return runs;
}

/** Parses `source` into safe note blocks (paragraphs and lists only). */
export function parseSafeMarkdown(source: string): MarkdownBlock[] {
  const blocks: MarkdownBlock[] = [];
  const lines = source.replace(/\r\n?/g, "\n").split("\n");
  let index = 0;
  while (index < lines.length) {
    const line = lines[index]!;
    if (!line.trim()) { index++; continue; }
    if (/^\s*[-*]\s+/.test(line)) {
      const items: MarkdownInline[][] = [];
      while (index < lines.length && /^\s*[-*]\s+/.test(lines[index]!)) {
        items.push(parseInline(lines[index]!.replace(/^\s*[-*]\s+/, "")));
        index++;
      }
      blocks.push({ kind: "ul", items });
      continue;
    }
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: MarkdownInline[][] = [];
      while (index < lines.length && /^\s*\d+\.\s+/.test(lines[index]!)) {
        items.push(parseInline(lines[index]!.replace(/^\s*\d+\.\s+/, "")));
        index++;
      }
      blocks.push({ kind: "ol", items });
      continue;
    }
    const paragraphLines: string[] = [];
    while (index < lines.length && lines[index]!.trim() && !/^\s*([-*]|\d+\.)\s+/.test(lines[index]!)) {
      paragraphLines.push(lines[index]!.trim());
      index++;
    }
    blocks.push({ kind: "paragraph", runs: parseInline(paragraphLines.join(" ")) });
  }
  return blocks;
}

/** Appends parsed inline runs to `parent`. */
function appendRuns(parent: Node, runs: readonly MarkdownInline[]): void {
  for (const run of runs) {
    if (run.kind === "text") {
      parent.appendChild(document.createTextNode(run.text));
    } else if (run.kind === "strong") {
      const strong = document.createElement("strong");
      strong.textContent = run.text;
      parent.appendChild(strong);
    } else if (run.kind === "em") {
      const em = document.createElement("em");
      em.textContent = run.text;
      parent.appendChild(em);
    } else if (run.kind === "code") {
      const el = document.createElement("code");
      el.className = "ui-note-code";
      el.textContent = run.text;
      parent.appendChild(el);
    } else {
      const anchor = document.createElement("a");
      anchor.className = "ui-note-link";
      anchor.href = run.href;
      anchor.target = "_blank";
      anchor.rel = "noopener noreferrer";
      anchor.textContent = run.label;
      parent.appendChild(anchor);
    }
  }
}

/**
 * Renders a Markdown note into a `DocumentFragment` using only the safe note subset.
 * Returns an empty fragment when `source` has no visible text.
 */
export function renderSafeMarkdown(source: string): DocumentFragment {
  const out = document.createDocumentFragment();
  for (const block of parseSafeMarkdown(source)) {
    if (block.kind === "paragraph") {
      const p = document.createElement("p");
      p.className = "ui-note-p";
      appendRuns(p, block.runs);
      out.append(p);
    } else {
      const list = document.createElement(block.kind);
      list.className = block.kind === "ol" ? "ui-note-list ui-note-list-ordered" : "ui-note-list";
      for (const item of block.items) {
        const li = document.createElement("li");
        appendRuns(li, item);
        list.append(li);
      }
      out.append(list);
    }
  }
  return out;
}

/** Options for {@link createNoteEditor}. */
export interface NoteEditorOptions {
  /** Initial Markdown source text. */
  value: string;
  /** Accessible label for the editor textarea. */
  label: string;
  /** Placeholder shown when the note is empty. */
  placeholder?: string;
  /** Optional conflict notice when someone else saved a newer note while this draft was open. */
  conflictNote?: { author: string; editedAt: string; body: string };
  /** Called with the saved Markdown text when the user presses Save notes. */
  onSave(next: string): void;
  /** Called when the user cancels editing. */
  onCancel(): void;
}

/** Handle returned by {@link createNoteEditor}. */
export interface NoteEditor {
  readonly root: HTMLElement;
  /** Moves keyboard focus into the textarea. */
  focus(): void;
  /** Current draft text. */
  draft(): string;
  /** Releases event listeners. */
  dispose(): void;
}

/**
 * Builds an inline Markdown note editor with an in-place Preview toggle, Cancel and Save notes buttons,
 * and an optional concurrent-edit banner ("View latest note") that never discards the author's draft.
 */
export function createNoteEditor(options: NoteEditorOptions): NoteEditor {
  const events = new AbortController();
  const { signal } = events;

  const root = document.createElement("div");
  root.className = "ui-note-editor";

  const bar = document.createElement("div");
  bar.className = "ui-note-editor-bar";
  const heading = document.createElement("span");
  heading.className = "ui-note-editor-heading";
  heading.textContent = "Notes";

  const previewBtn = document.createElement("button");
  previewBtn.type = "button";
  previewBtn.className = "ui-btn ui-btn-quiet ui-note-toggle";
  previewBtn.setAttribute("aria-pressed", "false");
  previewBtn.textContent = "Preview";
  bar.append(heading, previewBtn);

  const area = document.createElement("textarea");
  area.className = "ui-note-input";
  area.value = options.value;
  area.rows = 4;
  area.setAttribute("aria-label", options.label);
  area.placeholder = options.placeholder ?? "Explain why this rule exists. Supports bold, italic, lists, code and links.";

  const preview = document.createElement("div");
  preview.className = "ui-note-preview ui-note-body";
  preview.hidden = true;

  let showingPreview = false;
  const setPreview = (on: boolean): void => {
    showingPreview = on;
    previewBtn.setAttribute("aria-pressed", on ? "true" : "false");
    previewBtn.textContent = on ? "Edit" : "Preview";
    area.hidden = on;
    preview.hidden = !on;
    if (on) {
      preview.replaceChildren();
      const rendered = renderSafeMarkdown(area.value);
      if (rendered.childNodes.length) {
        preview.append(rendered);
      } else {
        const empty = document.createElement("p");
        empty.className = "ui-note-empty";
        empty.textContent = "Nothing to preview yet.";
        preview.append(empty);
      }
    } else {
      area.focus({ preventScroll: true });
    }
  };
  previewBtn.addEventListener("click", () => setPreview(!showingPreview), { signal });

  // Optional stale-note banner: keeps the draft and lets the user view the latest saved note.
  let conflictEl: HTMLElement | undefined;
  if (options.conflictNote) {
    const conflict = options.conflictNote;
    conflictEl = document.createElement("div");
    conflictEl.className = "ui-note-conflict";
    conflictEl.setAttribute("role", "status");
    const msg = document.createElement("span");
    msg.textContent = `${conflict.author} updated this note (${conflict.editedAt}). Your draft is kept.`;
    const viewBtn = document.createElement("button");
    viewBtn.type = "button";
    viewBtn.className = "ui-btn ui-btn-quiet";
    viewBtn.textContent = "View latest note";
    const latestBox = document.createElement("div");
    latestBox.className = "ui-note-latest ui-note-body";
    latestBox.hidden = true;
    latestBox.append(renderSafeMarkdown(conflict.body));
    viewBtn.addEventListener("click", () => {
      latestBox.hidden = !latestBox.hidden;
      viewBtn.textContent = latestBox.hidden ? "View latest note" : "Hide latest note";
    }, { signal });
    const row = document.createElement("div");
    row.className = "ui-note-conflict-row";
    row.append(msg, viewBtn);
    conflictEl.append(row, latestBox);
  }

  const actions = document.createElement("div");
  actions.className = "ui-action-pair";
  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.className = "ui-btn ui-btn-secondary";
  cancelBtn.textContent = "Cancel";
  cancelBtn.addEventListener("click", () => options.onCancel(), { signal });

  const saveBtn = document.createElement("button");
  saveBtn.type = "button";
  saveBtn.className = "ui-btn ui-btn-primary";
  saveBtn.textContent = "Save notes";
  saveBtn.addEventListener("click", () => options.onSave(area.value), { signal });
  actions.append(cancelBtn, saveBtn);

  root.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      options.onCancel();
    } else if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) {
      event.preventDefault();
      options.onSave(area.value);
    }
  }, { signal });

  root.append(bar);
  if (conflictEl) root.append(conflictEl);
  root.append(area, preview, actions);

  return {
    root,
    focus() { area.focus({ preventScroll: true }); },
    draft: () => area.value,
    dispose() { events.abort(); },
  };
}
