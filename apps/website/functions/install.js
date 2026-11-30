// SPDX-License-Identifier: AGPL-3.0-only
/** Pages entry point for the official installer URL. */

/** Serve /install as a shell entry point for curl and keep the browser's install page. */
export function onRequestGet({ request, next }) {
  const url = new URL(request.url);
  if (url.pathname === "/install/") return next();
  const accept = request.headers.get("Accept") ?? "";
  url.pathname = accept.includes("text/html") ? "/install/" : "/install.sh";
  return new Response(null, {
    status: 307,
    headers: { Location: url.href, Vary: "Accept", "Cache-Control": "no-store" },
  });
}
