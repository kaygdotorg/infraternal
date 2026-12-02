// SPDX-License-Identifier: AGPL-3.0-only
/** Renders transport observations in the Connection tab, without opening a probe. */
import { createKeyValueList } from "../../../../../packages/ui/src/kv-list";
import { ICON } from "../../canvas/views/icons";
import { lineIcon } from "../../canvas/views/icons";
import type { WindowRegistry } from "../registry";
import { suffixRoute } from "../route";

/** The last known state of the connection already in use by the signed-in app. */
export interface ConnectionSnapshot {
  readonly status: "connecting" | "connected" | "offline";
  readonly path?: string;
  readonly roundTrip?: number;
}

/** Reads and subscribes to observations from the existing transport lifetime. */
export interface ConnectionSource {
  read(): ConnectionSnapshot;
  subscribe(listener: () => void): () => void;
}

/** Registers the Connection tab. An unavailable path is omitted until the transport reports it. */
export function registerConnection(registry: WindowRegistry, source: ConnectionSource): void {
  registry.register({
    section: "settings", kind: "connection", title: "Connection", icon: lineIcon(ICON.offline),
    navigation: () => "",
    route: suffixRoute(["connection"]),
    mount({ body }) {
      const heading = document.createElement("h1");
      heading.className = "sh-h1";
      heading.textContent = "Connection";
      const list = createKeyValueList("Connection");
      body.append(heading, list.root);
      /** One update per delivered link event. */
      const draw = (): void => {
        const { status, path, roundTrip } = source.read();
        const rows = [{ key: "Status", value: { connecting: "Connecting", connected: "Connected", offline: "Offline" }[status] }];
        if (path) rows.push({ key: "Path", value: path });
        if (roundTrip !== undefined) rows.push({ key: "Round trip", value: `${Math.round(roundTrip)} ms` });
        list.set(rows);
      };
      draw();
      const off = source.subscribe(draw);
      return { dispose() { off(); list.dispose(); } };
    },
  });
}
