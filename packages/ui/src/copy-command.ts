/**
 * A command and its Copy control. The text shown and copied come from one value.
 *
 * A command must stay readable when it wraps on a phone, so it breaks only where a person would break it: at a space,
 * or after a `/` inside a path. Each word, and each path segment of a word, is one part ({@link commandParts}) drawn
 * as an inline block (`.auth-command code > span`), so `setup-token` never splits after its hyphen (#1059). A single
 * part wider than the whole row still wraps inside itself, so nothing is ever clipped.
 */
import { CLIPBOARD, copyFeedback, swapIcon } from "./copy-feedback";

/** Labels and optional feedback for the host view. */
interface CopyCommandOptions {
  label: string;
  beforeCopy?(): void;
  afterCopy?(copied: boolean): void;
}

/**
 * Splits `command` into the parts a line may break between, in order: runs of whitespace as they are, and the words
 * between them, each word cut after every run of `/` it contains. A run stays whole, so `https://` is never cut
 * inside its `://`. Joining the parts gives back `command` exactly.
 *
 * ```ts
 * commandParts("cd /srv/a && x") // ["cd", " ", "/", "srv/", "a", " ", "&&", " ", "x"]
 * ```
 */
export function commandParts(command: string): string[] {
  return command.split(/(\s+)/).filter((part) => part !== "").flatMap((part) => /^\s/.test(part) ? [part] : part.split(/(?<=\/)(?=[^/])/));
}

/** Create a command row and return its elements for the host view to place and label. */
export function createCopyCommand(command: string, options: CopyCommandOptions) {
  const root = document.createElement("div");
  root.className = "auth-command";
  const code = document.createElement("code");
  // Whitespace stays plain text (a break point); a word's parts are spans with an empty <wbr> between them (a break
  // point after each `/`). Neither adds a character, so the text a person selects is the command, as the copy is.
  for (const [index, part] of commandParts(command).entries()) {
    if (/^\s/.test(part)) {
      code.append(part);
      continue;
    }
    if (index > 0 && !code.lastChild?.textContent?.match(/\s$/)) code.append(document.createElement("wbr"));
    const span = document.createElement("span");
    span.textContent = part;
    code.append(span);
  }
  const button = document.createElement("button");
  button.className = "icon-action";
  button.type = "button";
  button.setAttribute("aria-label", options.label);
  button.innerHTML = swapIcon(CLIPBOARD);
  root.append(code, button);
  button.addEventListener("click", async (event) => {
    options.beforeCopy?.();
    const copied = await copyFeedback(button, command, event.detail === 0);
    options.afterCopy?.(copied);
  });
  return { root, code, button };
}
