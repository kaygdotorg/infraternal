// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The preview build's Publish and Containers sources: invented records held in memory, so both sections can be seen and tried without a
 * server. Nothing here is real, and a production build never imports this file (`__CLUSTERS_PREVIEW__` is false there, so the import is cut).
 * Actions change memory only: a restart makes a container run, a stop makes it exit, an unpublish removes the address.
 */
import type { ContainerRecord, ContainerSource } from "./containers.on-demand";
import type { PublishedService, PublishSource } from "./publish.on-demand";
import type { RecordSource } from "./record-section";

/** A ready source over `initial`; `update` replaces the records and tells the listeners. */
function memorySource<T>(initial: readonly T[]): { base: RecordSource<T>; update(change: (all: readonly T[]) => readonly T[]): void } {
  let records = initial;
  const listeners = new Set<() => void>();
  return {
    update(change) { records = change(records); for (const listener of [...listeners]) listener(); },
    base: {
      status: () => "ready", records: () => records,
      onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
      retry() { /* the preview never fails */ },
    },
  };
}

/** The invented containers, grouped by machine in this order. */
const CONTAINERS: readonly ContainerRecord[] = [
  { id: "web-api", node: "build-01", image: "local/web:27", state: "running", cpu: "0.4%", memory: "84 MiB", port: "8080", started: "Today 09:14" },
  { id: "database", node: "build-01", image: "local/database:16", state: "running", cpu: "1.2%", memory: "412 MiB", port: "5432", started: "Nov 29 22:03" },
  { id: "cache", node: "build-01", image: "local/cache:7", state: "running", cpu: "0.1%", memory: "36 MiB", port: "6379", started: "Nov 29 22:03" },
  { id: "worker", node: "build-01", image: "local/worker:41", state: "restarting", cpu: "12.8%", memory: "190 MiB", port: "none", started: "Today 11:02" },
  { id: "proxy", node: "build-01", image: "local/proxy:3", state: "exited", cpu: "0%", memory: "0", port: "443", started: "Nov 28 17:40" },
  { id: "cache-sync", node: "nix-cache", image: "local/cache-sync:8", state: "running", cpu: "0.8%", memory: "52 MiB", port: "5000", started: "Today 06:00" },
  { id: "asset-index", node: "nix-cache", image: "local/asset-index:2", state: "exited", cpu: "0%", memory: "0", port: "none", started: "Nov 30 18:12" },
  { id: "metrics", node: "edge-arm", image: "local/metrics:3", state: "running", cpu: "1.1%", memory: "61 MiB", port: "9100", started: "Nov 21 08:30" },
  { id: "events", node: "edge-arm", image: "local/events:7", state: "restarting", cpu: "0.2%", memory: "18 MiB", port: "4222", started: "Today 10:48" },
];

/** The invented published services. */
const SERVICES: readonly PublishedService[] = [
  { id: "web", node: "build-01", port: "8080", url: "web.example.com", audience: "Public", status: "Ready" },
  { id: "registry", node: "build-01", port: "5001", url: "registry.mesh.example.com", audience: "Mesh only", status: "Unreachable" },
  { id: "docs", node: "nix-cache", port: "8000", url: "docs.mesh.example.com", audience: "Mesh only", status: "Ready" },
  { id: "grafana", node: "edge-arm", port: "3000", url: "grafana.example.com", audience: "Sign-in required", status: "Ready" },
];

/** A container source whose restart and stop change the container's state in memory. */
export function createPreviewContainerSource(): ContainerSource {
  const memory = memorySource(CONTAINERS);
  const set = (id: string, state: ContainerRecord["state"]): Promise<void> => {
    memory.update((all) => all.map((container) => container.id === id ? { ...container, state, cpu: state === "exited" ? "0%" : container.cpu } : container));
    return Promise.resolve();
  };
  return { ...memory.base, restart: (id) => set(id, "running"), stop: (id) => set(id, "exited") };
}

/** A publish source whose unpublish removes the address from memory. */
export function createPreviewPublishSource(): PublishSource {
  const memory = memorySource(SERVICES);
  return { ...memory.base, unpublish(id) { memory.update((all) => all.filter((service) => service.id !== id)); return Promise.resolve(); } };
}
