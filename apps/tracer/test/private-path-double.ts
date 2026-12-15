/**
 * TEST DOUBLE: the private terminal path's server side, for the preview build (#893, D422, D491).
 *
 * After S7 every web terminal opens through the private path only. A browser must hold a trusted roster anchor, verify
 * the passkey-signed roster from it, take the device's key from that roster, lease a tunnel and check that the device
 * holds the key. This module gives `mock-server.ts` the server's part of that chain, using a real signed roster:
 *
 * - **The roster** (`POST /auth/roster`): the genesis and changes of `contracts/vectors/browser-roster/tab-roster-v1.json`,
 *   which `crates/infraternal-browser-peer/tests/roster_pin.rs` signs. The page verifies it in WASM with its real code.
 *   The vector's host B is the one device the roster lists. The double's own device is that device
 *   ({@link PRIVATE_PATH_DEVICE}).
 * - **The anchor** (`GET /__mock/private-path`): the vector's anchor as a pin code. The page's preview-only module
 *   (`src/mock-private-path.preview.ts`) adopts it through the same call a pin code typed from a trusted device uses.
 * - **The lease** (`POST /v1/mesh/browser-lease`): it names the device that was asked for and a relay address on this
 *   server. Each lease opens one relay connection.
 * - **The relay** (`/__mock/private-relay`): the fake device's end of the tunnel. It first states which device it is
 *   and which key it holds. The page compares both with what it pinned from the roster. After that, the same terminal
 *   wire the double already speaks on `/v1/ws` runs over the socket.
 *
 * What is faked, and why: the tunnel's cryptography. The real tunnel (post-quantum exchange, WireGuard, the relay's
 * pairing) needs the device side, which is Rust. This double runs in a plain bun process on machines that must not
 * build Rust. The device's proof is faked too: the vector holds only public keys, so the fake device cannot sign. It
 * states its key and the page compares the bytes. That keeps the pin's rule (the device must be the key the roster
 * lists) without the signature.
 *
 * `POST /__mock/private-path {anchor, roster, device}` breaks one link on purpose, for the refusal specs:
 * - `anchor: "none"`: no pin code to adopt, so the browser holds no anchor;
 * - `anchor: "foreign"`: a pin code for another roster;
 * - `roster: "forged"`: a change whose signature does not verify;
 * - `device: "impostor"`: the device states another key; `device: "swapped"`: the lease names another device.
 * `/__mock/reset` puts all three back to the working chain.
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

/** The signed roster vector, as `crates/infraternal-browser-peer/tests/roster_pin.rs` writes it (standard base64). */
interface RosterVector {
  anchor: string;
  genesis: string;
  changes: string[];
  forged_change: string;
  host_a: string;
  host_a_identity: string;
  host_b: string;
  host_b_identity: string;
}

/** The vector, read once when the double starts. */
const vector = JSON.parse(
  readFileSync(resolve(import.meta.dirname, "../../../contracts/vectors/browser-roster/tab-roster-v1.json"), "utf8"),
) as RosterVector;

/** Bytes of standard base64 `text`. */
const bytes = (text: string): Buffer => Buffer.from(text, "base64");

/** A 16-byte device ID as UUID text. */
function uuidText(id: Uint8Array): string {
  const hex = Buffer.from(id).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** The 16 bytes of UUID text, or `undefined` when it is not one. */
function uuidBytes(text: unknown): Buffer | undefined {
  if (typeof text !== "string") return undefined;
  const hex = text.replaceAll("-", "");
  return /^[0-9a-f]{32}$/i.test(hex) ? Buffer.from(hex, "hex") : undefined;
}

/**
 * The device the double's own terminals run on: host B of the vector, the device its roster lists at generation 3.
 * The page's preview module opens the server's own terminals on it, because in the product they have no private route.
 */
export const PRIVATE_PATH_DEVICE = uuidText(bytes(vector.host_b));

/** The working chain and the links a spec can break (see the module comment). */
interface PrivatePathConfig {
  anchor: "fixture" | "none" | "foreign";
  roster: "signed" | "forged";
  device: "pinned" | "impostor" | "swapped";
  /**
   * Whether the double also plays the server's own computer: `plays` lets the page fall back to the double's device
   * for a window with no device of its own (preview only); `none` turns that off, as in production, so a spec proves
   * the page itself chose the device (#901 G3).
   */
  ownDevice: "plays" | "none";
}

/** The working chain. */
const WORKING: PrivatePathConfig = { anchor: "fixture", roster: "signed", device: "pinned", ownDevice: "plays" };

/** What the double serves now. */
let config: PrivatePathConfig = { ...WORKING };

/** What the fake device states on one relay connection: its device ID and its key, both base64. */
interface DeviceStatement {
  host_id: string;
  identity: string;
}

/** Leases whose relay connection has not opened yet, by pair token; each opens once. */
const pending = new Map<string, DeviceStatement>();

/** Put the working chain back and forget unused leases (`/__mock/reset`). */
export function resetPrivatePath(): void {
  config = { ...WORKING };
  pending.clear();
}

/** The vector's anchor as a pin code: `irp1:` and unpadded base64url (the format of `encodeAnchorCode`). */
function pinCode(anchor: Uint8Array): string {
  return `irp1:${Buffer.from(anchor).toString("base64url")}`;
}

/** The pin code the page adopts, or `null` for none: the real anchor, or one for another roster (a genesis byte changed). */
function anchorCode(): string | null {
  if (config.anchor === "none") return null;
  const anchor = bytes(vector.anchor);
  if (config.anchor === "foreign") anchor[40] = anchor[40]! ^ 0xff;
  return pinCode(anchor);
}

/**
 * Answer `GET` or `POST /__mock/private-path`. `GET` is the page's probe: the device and the pin code. `POST` changes
 * the links named in `body` and answers the same; `links` echoes the chain in force. Returns the status and the JSON body.
 */
export function privatePathControl(method: string, body: Record<string, unknown> | undefined): { status: number; json: unknown } {
  if (method === "POST") {
    const next = { ...config, ...(body ?? {}) } as PrivatePathConfig;
    const valid = ["fixture", "none", "foreign"].includes(next.anchor) && ["signed", "forged"].includes(next.roster)
      && ["pinned", "impostor", "swapped"].includes(next.device) && ["plays", "none"].includes(next.ownDevice);
    if (!valid) return { status: 400, json: { error: "anchor, roster or device is not one the double knows" } };
    config = next;
  } else if (method !== "GET") {
    return { status: 405, json: { error: "GET or POST" } };
  }
  return { status: 200, json: { device: PRIVATE_PATH_DEVICE, anchor: anchorCode(), own_device: config.ownDevice === "plays", links: config } };
}

/**
 * The `roster` auth action: the signed genesis and the changes after `after`, as the real server pages them
 * (`RosterPage`; the vector has fewer changes than one page).
 */
export function privatePathRoster(body: Record<string, unknown>): unknown {
  const after = body.after;
  if (after !== undefined && (typeof after !== "number" || !Number.isInteger(after) || after < 0)) return { available: false };
  const changes = config.roster === "forged" ? [vector.forged_change, ...vector.changes.slice(1)] : vector.changes;
  return { available: true, genesis: after === undefined ? vector.genesis : null, changes: changes.slice(after ?? 0) };
}

/**
 * `POST /v1/mesh/browser-lease`: a lease for the asked device, with a relay address on this server.
 *
 * Only the roster's device has a fake end; any other answers `no_private_route`, as a device that cannot serve private
 * terminals. The lease carries no session: the page then opens or attaches over the terminal wire, as it did before S7,
 * and a session that ended is refused there (`Close` with the gone code). `device: "swapped"` names host A instead.
 */
export function privatePathLease(body: Record<string, unknown> | undefined): { status: number; json: unknown } {
  const target = uuidBytes(body?.target_host_id);
  if (!target) return { status: 400, json: { reason: "unavailable" } };
  if (uuidText(target) !== PRIVATE_PATH_DEVICE) return { status: 409, json: { reason: "no_private_route" } };
  const named = config.device === "swapped" ? bytes(vector.host_a) : target;
  const identity = config.device === "impostor" ? vector.host_a_identity : vector.host_b_identity;
  const pair = randomBytes(16).toString("hex");
  pending.set(pair, { host_id: named.toString("base64"), identity });
  return {
    status: 200,
    json: {
      lease: "",
      pair_token: Buffer.from(pair, "hex").toString("base64"),
      target_host_id: named.toString("base64"),
      server_wg_public_key: "",
      browser_ipv4: "",
      server_ipv4: "",
      relay_path: `/__mock/private-relay?pair=${pair}`,
      expires_at: Math.floor(Date.now() / 1000) + 60,
    },
  };
}

/**
 * The fake device's first message on a relay connection, as text, or `undefined` when `pair` names no open lease
 * (the caller then refuses the upgrade). A lease opens one connection only.
 */
export function privatePathRelay(pair: string | null): string | undefined {
  if (!pair) return undefined;
  const statement = pending.get(pair);
  pending.delete(pair);
  return statement ? JSON.stringify(statement) : undefined;
}
