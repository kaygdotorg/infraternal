/** A command and its Copy control. The text shown and copied come from one value. */
import { CLIPBOARD, copyFeedback, swapIcon } from "./copy-feedback";

/** Labels and optional feedback for the host view. */
interface CopyCommandOptions {
  label: string;
  beforeCopy?(): void;
  afterCopy?(copied: boolean): void;
}

/** Create a command row and return its elements for the host view to place and label. */
export function createCopyCommand(command: string, options: CopyCommandOptions) {
  const root = document.createElement("div");
  root.className = "auth-command";
  const code = document.createElement("code");
  code.textContent = command;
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
