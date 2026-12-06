<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Role: how to try the browser extension unpacked, behind the "Steps to load it unpacked" link in Settings → You → Browser Extension (#580, J1879). Published at /docs/you/browser-extension/. -->
# Try the browser extension (unpacked)

The browser extension links one browser profile to your account, and until it is in a store you load it by hand.

## What you need

> [!FACTS]
> Chromium 148 or newer, or Firefox 140 or newer. One build for one server: the build names the server it may talk to. Private windows are refused.

- A checkout of the infraternal source and its dev shell (`nix develop`), because the build also builds the extension's signing code.
- The address of your server, for example `https://test.ssh.kayg.org`. It must be `https`.

## Build it for your server

```sh
cd apps/browser-extension
bun run build.ts https://test.ssh.kayg.org
```

This writes two folders: `dist/chromium` and `dist/firefox`. Each holds one unsigned build that may ask for access to that one server and nothing else.

> [!NOTE] No download yet
> The server does not hand out a ready-made zip, because every build is pinned to one server address. A zip that picks its server when you set it up is planned; the release builds for it exist (`bun run build.ts --release dist 0.1.1`).

## Chromium, Chrome, Edge, Brave

1. Open `chrome://extensions`.
2. Turn on **Developer mode**.
3. Choose **Load unpacked** and pick the `dist/chromium` folder.
4. Pin the infraternal button to the toolbar.

## Firefox

1. Open `about:debugging#/runtime/this-firefox`.
2. Choose **Load Temporary Add-on** and pick `dist/firefox/manifest.json`.
3. Pin the infraternal button to the toolbar.

Firefox forgets a temporary add-on when it closes. Load it again after a restart. The link to your account is kept only in the add-on's own storage, so it goes with it.

## Allow it on your server, once

1. Open any other tab and click the infraternal button.
2. Your browser asks whether the extension may read and change infraternal on your server. Allow it.
3. infraternal opens in a new tab.

Until you allow it, Settings shows **Not found**: the page cannot see an extension that has no access to it.

## Connect this browser

1. In infraternal, open **Settings**, then **You**, then **Browser Extension**.
2. Choose **Connect this browser**.
3. If your passkey was last used a while ago, your browser asks for it here. Touch your key. The window is the one under **Admin Window** in Settings.
4. The row says **Connected**, with the browser and the day.

To undo it, choose **Disconnect this browser**. You can connect again at once.

## If it does not work

- **Not found.** The extension is not loaded, or you have not allowed it on this server yet (see above). Load it, click its button on another tab, then choose the row to look again.
- **The extension did not answer.** Turn the extension off and on in the browser's extension page. A private window never works.
- **The server did not accept this browser.** Sign in again, then try again.
- **Too many linked browsers.** The account keeps 64. Disconnect one you no longer use.
