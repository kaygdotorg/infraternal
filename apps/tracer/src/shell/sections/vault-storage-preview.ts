// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The preview build's stand-in for which hosts store vaults (#830 S3, a D452 mockup): a host's "Store vaults on this host"
 * switch and how many vaults it keeps, held in memory and shared by the two mockups that read it, the host page's Roles card
 * and the "Store on" choice at New vault. Nothing here is real, and a production build never imports this file: every import
 * of it sits inside `if (__CLUSTERS_PREVIEW__) {}`.
 *
 * The mockup is off unless the address has `?storage=`, so every other preview page and spec is unchanged:
 * - `none`: no host stores vaults (New vault then says so and offers the hosts that could);
 * - `one`: build-01 stores 3 vaults;
 * - `two` (or any other value): build-01 stores 3 vaults and nix-cache stores none yet.
 * The host names are those of the test double's mesh (`seedMesh`), whose state (online, offline, the path) comes from the
 * real mesh source; only the storage switch and the count are invented here.
 *
 * What switching off does follows the host's real behaviour (jsec-node-host 5c8d33b3fa, `set_role` and `persist_role`):
 * the host stops serving at once, and the vault files stay on it, so the count stays and switching back on brings them back.
 */
import type { MeshSource } from "../../canvas/mesh/source";

/** One host's storage: whether its switch is on, and how many vaults are kept on it (on or off). */
export interface HostStorage { readonly on: boolean; readonly vaults: number }

/** The scenes `?storage=` picks. */
export type StorageScene = "none" | "one" | "two";

/** The shared stand-in. Hosts are named by their mesh name, as the agent knows them. */
export interface VaultStoragePreview {
  readonly scene: StorageScene;
  /** The live mesh, once the shell has one; the New vault choice reads host state from it. */
  readonly mesh: MeshSource | undefined;
  /** Hands over the shell's mesh source (product.on-demand.ts does, in the preview build only). */
  attachMesh(mesh: MeshSource): void;
  of(host: string): HostStorage;
  /** Turns a host's storage on or off. Its vaults stay either way, as they do on a real host. */
  set(host: string, on: boolean): void;
  /** One more vault kept on `host` (a vault made at New vault). */
  addVault(host: string): void;
  /** Tells the caller after any change (a switch, a new vault, the mesh arriving); returns the way to stop. */
  onChange(listener: () => void): () => void;
  /** Asks the next host page of `host` to point at its storage switch (New vault's "turn it on" rows). */
  pointAt(host: string): void;
  /** True once, for the host page that should point at its storage switch. */
  takePoint(host: string): boolean;
}

/** The scene named by the address, or undefined when the mockup is off. */
export function storageScene(search: string = typeof location === "undefined" ? "" : location.search): StorageScene | undefined {
  const value = new URLSearchParams(search).get("storage");
  if (value === null) return undefined;
  return value === "none" || value === "one" ? value : "two";
}

/** Where each scene starts. */
const seed = (scene: StorageScene): Map<string, HostStorage> => new Map(
  scene === "none" ? [] : scene === "one" ? [["build-01", { on: true, vaults: 3 }]]
    : [["build-01", { on: true, vaults: 3 }], ["nix-cache", { on: true, vaults: 0 }]],
);

/** The page's one stand-in, made by the first caller, so the host page and New vault see the same storage state. */
let shared: VaultStoragePreview | undefined;

/** The one stand-in of this page, made on first use; undefined when the address does not ask for the mockup. */
export function vaultStoragePreview(): VaultStoragePreview | undefined {
  if (shared) return shared;
  const scene = storageScene();
  if (!scene) return undefined;
  const hosts = seed(scene);
  const listeners = new Set<() => void>();
  const tell = (): void => { for (const listener of [...listeners]) listener(); };
  let mesh: MeshSource | undefined;
  let point = "";
  const of = (host: string): HostStorage => hosts.get(host) ?? { on: false, vaults: 0 };
  shared = {
    scene,
    get mesh() { return mesh; },
    attachMesh(next) {
      if (mesh === next) return;
      mesh = next;
      // The mesh tells its own listeners; the choice at New vault listens here, so pass its changes on.
      next.onChange(tell);
      tell();
    },
    of,
    set(host, on) { hosts.set(host, { ...of(host), on }); tell(); },
    addVault(host) { hosts.set(host, { ...of(host), vaults: of(host).vaults + 1 }); tell(); },
    onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    pointAt(host) { point = host; },
    takePoint(host) { if (point !== host) return false; point = ""; return true; },
  };
  return shared;
}
