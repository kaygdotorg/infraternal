<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Role: how to install and connect the browser extension, behind the "How to install it" link in Settings → You → Browser Extension (#580, J1879, JEXT2). Published at /docs/you/browser-extension/. -->
# Install the browser extension

The browser extension links one browser profile to your account, and until it is in a store you load it by hand.

One package works with any infraternal server: you choose yours the first time you use it.

## What you need

> [!FACTS]
> A Chromium-based browser at version 148 or newer (Chrome, Edge, Brave, Arc, Aside and others), or Firefox 140 or newer. Private windows are refused.

To see your browser's Chromium version, open `chrome://version` and read the first line (for example `Chromium 148.0…` or `Google Chrome 148.0…`).

## Get the package

Your server offers the package that matches its own version. Download the zip for your browser:

- [Chromium-based browsers](/downloads/infraternal-browser-extension-chromium.zip)
- [Firefox](/downloads/infraternal-browser-extension-firefox.zip)

If you are reading this page somewhere else, add `/downloads/infraternal-browser-extension-chromium.zip` (or `-firefox.zip`) to your server's address. An update to your server brings a new package; load it again the same way.

A server built from source has no package. Build it yourself (`nix develop`, then `cd apps/browser-extension && bun run build.ts`). The build writes `dist/chromium` and `dist/firefox`.

## Chromium-based browsers

1. Unzip the package into a folder you keep. The browser loads from that folder.
2. Open `chrome://extensions` and turn on **Developer mode**.
3. Choose **Load unpacked** and pick the folder.
4. Pin the infraternal button to the toolbar.

## Firefox

1. Open `about:debugging#/runtime/this-firefox`.
2. Choose **Load Temporary Add-on** and pick `manifest.json` in the unzipped folder.
3. Pin the infraternal button to the toolbar.

Firefox forgets a temporary add-on when it closes. Load it again after a restart. The link to your account is kept only in the add-on's own storage, so it goes with it.

## Choose your server, once

1. Open infraternal and press the infraternal button in the toolbar.
2. The extension's setup page opens with your server's address filled in. Check it and choose **Allow and open**.
3. Your browser asks whether the extension may read and change data on that one server. Allow it.
4. The setup page says **Allowed** and opens infraternal. A tab that was already open finds the extension by itself; you do not need to reload it.

To change servers later, open the extension's options (or press the button again before choosing) and enter the other address. The old server's access and link are removed.

## Connect this browser

1. In infraternal, open **Settings**, then **You**, then **Browser Extension**.
2. Choose **Connect this browser**.
3. If your passkey was last used a while ago, your browser asks for it here. Touch your key. The window is the one under **Admin Window** in Settings.
4. The row says **Connected**, with the browser and the day.

To undo it, choose **Disconnect this browser**. The extension forgets its key and gives back its access to this server, so the row says **Not found**. To connect again, press its toolbar button on this page, allow the server, and choose **Connect this browser**. A paused link shows **Resume this browser** next to Disconnect.

## If it does not work

- **Not found.** The extension is not loaded, or it has not been allowed on this server yet. Press its toolbar button on this page and allow the server; the row updates by itself.
- **The extension did not answer.** Turn the extension off and on in the browser's extension page. A private window never works.
- **Passkey not confirmed.** The passkey prompt was cancelled or failed. Nothing was linked; try again.
- **The server did not accept this browser.** Sign in again, then try again.
- **Too many linked browsers.** The account keeps 64. Disconnect one you no longer use.
