// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Browser entrypoint for `/install/` (`/docs/install-links.js`, lazy-imported by `doc.js` only on the install page).
 *
 * Mounts the web install wizard (Mode, Platform, Channel, Server, and Root for Linux only) using shared `packages/ui`
 * components (`createCapsuleTabs`, `createSettingRow`, `.ui-row-card`), keeps the zsh-safe `curl | sh` command
 * updated live, and resolves the signed channel pointer against the embedded `release/allowed_signers` trust
 * anchors before populating any download link. Refuses unverified releases and never falls back from stable to edge.
 */
import { createCapsuleTabs } from "../../packages/ui/src/capsule-tabs";
import { createSettingRow } from "../../packages/ui/src/setting-row";
import {
  buildInstallCommand,
  DEFAULT_SITE_ORIGIN,
  parseInstallWizardQuery,
  resolveChannelRelease,
  SERVER_IMAGE_NAME,
  type InstallMode,
  type InstallPlatform,
  type InstallWizardState,
  type ReleaseChannel,
} from "./install-release";

/** Contents of `release/allowed_signers`, injected at build time by `site-build.ts`. */
declare const __INFRATERNAL_ALLOWED_SIGNERS__: string;

/** The verified release, as {@link resolveChannelRelease} returns it. */
type VerifiedRelease = Extract<Awaited<ReturnType<typeof resolveChannelRelease>>, { state: "verified" }>;

/**
 * Renders the six files of the verified release into `container` without raw HTML injection, each labelled with its file
 * name, all from the same release folder, so a by-hand install puts together exactly the set the installer would (#1055).
 */
function renderVerifiedLinks(container: HTMLElement, release: VerifiedRelease): void {
  const link = (href: string, label: string): HTMLAnchorElement => {
    const anchor = document.createElement("a");
    anchor.href = href;
    anchor.textContent = label;
    return anchor;
  };
  container.replaceChildren(
    link(release.binaryUrl, SERVER_IMAGE_NAME),
    link(release.webUrl, "infraternal-web.tar"),
    link(release.versionUrl, "VERSION"),
    link(release.sumsUrl, "SHA256SUMS"),
    link(release.signatureUrl, "SHA256SUMS.sig"),
    link(release.compositeSignatureUrl, "SHA256SUMS.csig"),
  );
}

/** Shows the edge-channel warning banner when `channel` is `edge`; hides it for `stable`. */
function updateChannelNotice(root: HTMLElement, channel: ReleaseChannel): void {
  const notice = root.querySelector<HTMLElement>("[data-install-notice]");
  if (!notice) return;
  if (channel !== "edge") {
    notice.hidden = true;
    notice.replaceChildren();
    return;
  }
  const p = document.createElement("p");
  const strong = document.createElement("strong");
  strong.textContent = "Edge channel.";
  p.append(strong, document.createTextNode(" Edge builds are for update testing and may break."));
  notice.replaceChildren(p);
  notice.hidden = false;
}

/** Builds one shared `.ui-setting` text input row for the install wizard card. */
function wizardInputRow(
  id: string,
  label: string,
  value: string,
  placeholder: string,
  onInput: (next: string) => void,
): HTMLElement {
  const row = document.createElement("label");
  row.className = "ui-setting ui-list-tint";
  row.htmlFor = id;
  const title = document.createElement("span");
  title.className = "ui-setting-title";
  title.textContent = label;
  const input = document.createElement("input");
  input.id = id;
  input.type = "text";
  input.className = "ui-setting-field ui-setting-input";
  input.value = value;
  input.placeholder = placeholder;
  input.autocomplete = "off";
  input.spellcheck = false;
  input.addEventListener("input", () => onInput(input.value));
  row.append(title, input);
  return row;
}

/**
 * Enhances the `/install/` page root element: mounts the interactive web install wizard,
 * keeps the zsh-safe `curl | sh` command in sync with the chosen options, and resolves the
 * signed channel pointer into verified download links or a fail-closed status message.
 */
export async function enhanceInstallPage(
  root: HTMLElement,
  options?: { search?: string; allowedSigners?: string; fetchFn?: typeof fetch },
): Promise<void> {
  const origin = window.location.origin;
  const siteOrigin = root.dataset.siteOrigin || DEFAULT_SITE_ORIGIN;
  const state: InstallWizardState = parseInstallWizardQuery(options?.search ?? window.location.search);
  const allowedSigners = options?.allowedSigners ?? __INFRATERNAL_ALLOWED_SIGNERS__;

  const cmdEl = root.querySelector<HTMLElement>("[data-install-cmd]");
  const hintEl = root.querySelector<HTMLElement>("[data-install-wizard-hint]");
  const versionEl = root.querySelector<HTMLElement>("[data-install-version]");
  const linksEl = root.querySelector<HTMLElement>("[data-install-links]");
  const statusEl = root.querySelector<HTMLElement>("[data-install-status]");
  const wizardEl = root.querySelector<HTMLElement>("[data-install-wizard]");

  let checkSerial = 0;
  const refreshRelease = async (channel: ReleaseChannel): Promise<void> => {
    const token = ++checkSerial;
    updateChannelNotice(root, channel);
    const result = await resolveChannelRelease({
      origin,
      channel,
      allowedSigners,
      ...(options?.fetchFn ? { fetchFn: options.fetchFn } : {}),
    });
    if (token !== checkSerial) return;

    if (result.state === "verified") {
      if (versionEl) versionEl.textContent = `${SERVER_IMAGE_NAME} ${result.version}`;
      if (linksEl) renderVerifiedLinks(linksEl, result);
      if (statusEl) {
        delete statusEl.dataset.state;
        const prefix = channel === "edge"
          ? `Signed edge release ${result.version} verified. SHA-256: `
          : `Signed release ${result.version} verified. SHA-256: `;
        const code = document.createElement("code");
        code.textContent = result.binarySha256;
        statusEl.replaceChildren(document.createTextNode(prefix), code);
      }
      return;
    }

    if (versionEl) versionEl.textContent = SERVER_IMAGE_NAME;
    if (result.state === "empty") {
      if (linksEl) linksEl.textContent = result.message;
      if (statusEl) {
        delete statusEl.dataset.state;
        statusEl.textContent = "";
      }
      return;
    }

    if (linksEl) linksEl.textContent = "Verification failed";
    if (statusEl) {
      statusEl.dataset.state = "error";
      statusEl.textContent = `Could not verify the release: ${result.message}.`;
    }
  };

  const updateCommand = (): void => {
    if (cmdEl) cmdEl.textContent = buildInstallCommand(siteOrigin, state);
    if (hintEl) {
      if (state.mode === "join") {
        hintEl.hidden = false;
        hintEl.textContent = state.platform === "macos"
          ? "Run in Terminal on the Mac and open the link it prints to approve the Mac with your passkey. When macOS then asks, allow infraternal on the Local Network."
          : "Run on the Linux host, then open the link it prints to approve the host with your passkey.";
      } else {
        hintEl.hidden = true;
        hintEl.textContent = "";
      }
    }
  };

  if (wizardEl) {
    const tabRow = document.createElement("div");
    tabRow.className = "install-wizard-tabs";

    const joinCard = document.createElement("div");
    joinCard.className = "ui-row-card";
    joinCard.dataset.installJoinFields = "";

    const platformWrap = document.createElement("div");
    // Filled in below. A Mac joined as root opens no shells (D354), so a Mac has no "Install as root" row (#799).
    let rootRowEl: HTMLElement | undefined;
    const syncVisibility = (): void => {
      const joining = state.mode === "join";
      platformWrap.hidden = !joining;
      // `.ui-row-card` sets its own display, so the `hidden` attribute alone left the join fields showing in
      // Install server mode.
      joinCard.style.display = joining ? "" : "none";
      // Detach the row rather than hide it: a hidden last child would still be the card's `:last-child`, so the
      // visible Server row would keep its divider and lose its rounded hover corners.
      if (rootRowEl) {
        if (state.platform === "macos") rootRowEl.remove();
        else if (!rootRowEl.isConnected) joinCard.append(rootRowEl);
      }
    };

    const modeTabs = createCapsuleTabs(
      [
        { id: "join", label: "Join a device" },
        { id: "server", label: "Install server" },
      ],
      state.mode,
      (id) => {
        state.mode = id as InstallMode;
        syncVisibility();
        updateCommand();
      },
      "Install mode",
    );
    const platformTabs = createCapsuleTabs(
      [
        { id: "linux", label: "Linux" },
        { id: "macos", label: "macOS" },
      ],
      state.platform,
      (id) => {
        state.platform = id as InstallPlatform;
        syncVisibility();
        updateCommand();
      },
      "Target platform",
    );
    const channelTabs = createCapsuleTabs(
      [
        { id: "stable", label: "Stable" },
        { id: "edge", label: "Edge" },
      ],
      state.channel,
      (id) => {
        state.channel = id as ReleaseChannel;
        updateCommand();
        void refreshRelease(state.channel);
      },
      "Release channel",
    );

    platformWrap.append(platformTabs.root);
    tabRow.append(modeTabs.root, platformWrap, channelTabs.root);

    const serverRow = wizardInputRow(
      "install-server",
      "Server address",
      state.server,
      "https://ssh.example.com",
      (next) => {
        state.server = next;
        updateCommand();
      },
    );
    const rootRow = createSettingRow({
      id: "install-root",
      title: "Install as root",
      explain: "Install a system service instead of a rootless user agent.",
      spec: { kind: "switch", default: false },
      value: state.root,
      onSave: (value) => {
        state.root = Boolean(value);
        updateCommand();
      },
    });
    rootRow.root.classList.add("ui-list-tint");

    // No Host name row: every host joins under the hostname it reports (D339, #799).
    rootRowEl = rootRow.root;
    joinCard.append(serverRow);
    wizardEl.replaceChildren(tabRow, joinCard);
    syncVisibility();
  }

  updateCommand();
  await refreshRelease(state.channel);
}
