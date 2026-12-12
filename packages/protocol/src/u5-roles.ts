/**
 * The U5 contract on the device side (contracts/u5-roles.md, #801): role tags, the statements a host signs, and the
 * two roster operations a device builds (set a host's tags, and a host's own key rotation).
 *
 * This mirrors `infraternal-roster`'s `roles` and `host_statement` modules byte for byte; the shared vectors in
 * contracts/vectors/u5 check both. Signing and signature checks are not here: they run in the composite signature
 * WASM, over the bytes these functions produce. A statement read here is unverified until that check passes against
 * the host's key from a verified roster.
 */

/** Role tags: the first 16 bytes of SHA-512("infraternal role tag v1" || 0x00 || name), as lowercase hex. */
export const ROLE_TAGS = {
  backup: "fd7670d6e0267a2b97572efba0cc76ee",
  "credential-proxy": "e5740e4a12d1a060149ad57f3cefae3a",
  logs: "c5c27930bc16fead3088f328bee87da2",
  publish: "c731c3a8ba52ce86c5b57e6c1072d804",
  relay: "359be377b1052d547262a7da56d1c95c",
  secrets: "045eef3748cffc4298de7c42ba000af7",
  ui: "5153496f1c1ef529fef833a2d5a28b75",
} as const;

/** A role a host can hold. The list is closed; any other tag is a plain label that grants nothing. */
export type HostRole = keyof typeof ROLE_TAGS;

/** Label hashed in front of a role name to make its tag. */
export const ROLE_TAG_DOMAIN = "infraternal role tag v1";

/** D434 signature contexts, one per signed thing. Fixed at the verifier. */
export const CONTEXTS = {
  capability: "infraternal/host/capability/v1",
  roleStatus: "infraternal/host/role-status/v1",
  saveReceipt: "infraternal/secrets/save-receipt/v1",
  hostChange: "infraternal/roster/change/host/v1",
  hostRotationPossession: "infraternal/roster/possession/host-rotation/v1",
} as const;

/** Wire tag of the set-host-tags roster operation. */
export const SET_HOST_TAGS_OP = 15;
/** Wire tag of a host's own key rotation. */
export const ROTATE_HOST_KEY_OP = 16;
/** Approver role byte of a host approving its own rotation, after admin (1) and person (2). */
export const HOST_APPROVER = 3;

/** Bytes of a composite (ML-DSA-65 + Ed25519) public key. */
export const COMPOSITE_KEY_BYTES = 1984;
/** Bytes of a composite signature, the tail of every signed statement. */
export const SIGNATURE_BYTES = 3373;

/** Why a host cannot hold, or did not take, a role, by wire code. `0` on the wire means no reason. */
export const REASONS = {
  1: "unknown-role",
  2: "not-built-in",
  3: "platform-unsupported",
  4: "user-install",
  5: "not-in-mesh",
  6: "no-durable-identity",
  7: "roster-not-verified",
  8: "low-disk",
  9: "local-policy",
} as const;

/** A refusal reason's name. */
export type Reason = (typeof REASONS)[keyof typeof REASONS];

/**
 * What the interface says for each reason, after "<host> can't hold <role>:". The words follow docs/design/COPY.md:
 * plain, and each says what would change the answer.
 */
export const REASON_WORDS: Record<Reason, string> = {
  "unknown-role": "its infraternal agent is too old to know this role. Update it, then try again.",
  "not-built-in": "its infraternal agent was built without this role.",
  "platform-unsupported": "this role doesn't run on its operating system.",
  "user-install": "it was set up for one user. This role needs the system-wide setup.",
  "not-in-mesh": "it isn't in the mesh yet.",
  "no-durable-identity": "it has no lasting host key yet. Update its infraternal agent.",
  "roster-not-verified": "it hasn't checked the signed host list yet. Wait a moment, then try again.",
  "low-disk": "it's low on disk space.",
  "local-policy": "its own settings don't allow this role.",
};

/** One line of a capability report: a role's tag, and why the host can't hold it (absent when it can). */
export interface Capability {
  role: string;
  refusal?: Reason;
}

/** What a host did with one role tag. */
export type RoleState = { state: "applied" } | { state: "refused"; reason: Reason } | { state: "released" };

/** The write a save receipt stands for. Digests and the vault ID are lowercase hex. */
export interface SaveReceipt {
  /** The vault, as `vault_<32 hex>`. */
  vault: string;
  expectedGeneration: bigint;
  generation: bigint;
  /** SHA-256 of the exact bytes the vault's write proof signs. */
  writeDigest: string;
  /** SHA-256 of the vault write key's raw 1,984 bytes. */
  writeKey: string;
  ciphertextSha256: string;
}

/** The kind-specific part of a statement. */
export type Body =
  | { kind: "capability"; lines: Capability[] }
  | ({ kind: "roleStatus"; role: string } & RoleState)
  | ({ kind: "saveReceipt" } & SaveReceipt);

/** One host statement, without its signature. Byte fields are lowercase hex. */
export interface Statement {
  deployment: string;
  host: string;
  rosterGeneration: string;
  issuedAt: bigint;
  body: Body;
}

/** The four-byte marker each statement kind starts with. */
const MARKERS = { capability: "IHC1", roleStatus: "IHS1", saveReceipt: "ISR1" } as const;
/** Most lines one capability report may carry; the role list has 7, the rest is room for newer hosts. */
const MAX_CAPABILITY_ENTRIES = 32;

/** The context a statement of this kind is signed under. */
export function statementContext(body: Body): string {
  return { capability: CONTEXTS.capability, roleStatus: CONTEXTS.roleStatus, saveReceipt: CONTEXTS.saveReceipt }[
    body.kind
  ];
}

/** The role a tag stands for, or undefined for a plain tag. */
export function roleOfTag(tag: string): HostRole | undefined {
  return (Object.keys(ROLE_TAGS) as HostRole[]).find((role) => ROLE_TAGS[role] === tag);
}

/** Lowercase hex of bytes. */
export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Bytes of exactly `length` bytes of lowercase hex; throws on anything else. */
export function fromHex(hex: string, length: number): Uint8Array {
  if (hex.length !== length * 2 || !/^[0-9a-f]*$/.test(hex)) throw new Error(`expected ${length} bytes of hex`);
  const out = new Uint8Array(length);
  for (let at = 0; at < length; at++) out[at] = parseInt(hex.slice(at * 2, at * 2 + 2), 16);
  return out;
}

/** The code of a reason name. */
function reasonCode(reason: Reason | undefined): number {
  if (reason === undefined) return 0;
  const entry = Object.entries(REASONS).find(([, name]) => name === reason);
  if (!entry) throw new Error("unknown reason");
  return Number(entry[0]);
}

/** A growing big-endian byte buffer. */
class Writer {
  private parts: number[] = [];
  /** Append raw bytes. */
  bytes(value: Uint8Array): void {
    for (const byte of value) this.parts.push(byte);
  }
  /** Append `length` bytes given as hex. */
  hex(value: string, length: number): void {
    this.bytes(fromHex(value, length));
  }
  /** Append one byte. */
  u8(value: number): void {
    this.parts.push(value & 0xff);
  }
  /** Append a big-endian 16-bit number. */
  u16(value: number): void {
    this.u8(value >> 8);
    this.u8(value);
  }
  /** Append a big-endian 64-bit number; refuses values outside u64. */
  u64(value: bigint): void {
    if (value < 0n || value > 0xffff_ffff_ffff_ffffn) throw new Error("u64 out of range");
    for (let shift = 56n; shift >= 0n; shift -= 8n) this.u8(Number((value >> shift) & 0xffn));
  }
  /** The bytes written so far. */
  done(): Uint8Array {
    return Uint8Array.from(this.parts);
  }
}

/** A strict reader that refuses short input. */
class Reader {
  private at = 0;
  /** Read from the start of `data`. */
  constructor(private readonly data: Uint8Array) {}
  /** The next `length` bytes; throws when the input ends first. */
  take(length: number): Uint8Array {
    if (this.at + length > this.data.length) throw new Error("statement ends early");
    const out = this.data.subarray(this.at, this.at + length);
    this.at += length;
    return out;
  }
  /** The next `length` bytes as hex. */
  hex(length: number): string {
    return toHex(this.take(length));
  }
  /** The next byte. */
  u8(): number {
    return this.take(1)[0] ?? 0;
  }
  /** The next big-endian 16-bit number. */
  u16(): number {
    const [high = 0, low = 0] = this.take(2);
    return (high << 8) | low;
  }
  /** The next big-endian 64-bit number. */
  u64(): bigint {
    let value = 0n;
    for (const byte of this.take(8)) value = (value << 8n) | BigInt(byte);
    return value;
  }
  /** The next reason code: undefined for `0`, throws for an unknown code. */
  reason(): Reason | undefined {
    const code = this.u16();
    if (code === 0) return undefined;
    const name = (REASONS as Record<number, Reason>)[code];
    if (!name) throw new Error("unknown reason");
    return name;
  }
  /** Throw when bytes remain after the statement. */
  finish(): void {
    if (this.at !== this.data.length) throw new Error("statement continues after its end");
  }
}

/** The vault ID's 16 raw bytes as hex, from `vault_<32 lowercase hex>`. */
function vaultHex(vault: string): string {
  const match = /^vault_([0-9a-f]{32})$/.exec(vault);
  if (!match?.[1]) throw new Error("invalid vault id");
  return match[1];
}

/** The canonical bytes a host signs for `statement`. */
export function encodeStatement(statement: Statement): Uint8Array {
  const w = new Writer();
  const { body } = statement;
  w.bytes(new TextEncoder().encode(MARKERS[body.kind]));
  w.hex(statement.deployment, 32);
  w.hex(statement.host, 16);
  w.hex(statement.rosterGeneration, 64);
  w.u64(statement.issuedAt);
  switch (body.kind) {
    case "capability":
      w.u16(body.lines.length);
      for (const line of body.lines) {
        w.hex(line.role, 16);
        w.u16(reasonCode(line.refusal));
      }
      break;
    case "roleStatus":
      w.hex(body.role, 16);
      w.u8({ applied: 1, refused: 2, released: 3 }[body.state]);
      w.u16(body.state === "refused" ? reasonCode(body.reason) : 0);
      break;
    case "saveReceipt":
      w.hex(vaultHex(body.vault), 16);
      w.u64(body.expectedGeneration);
      w.u64(body.generation);
      w.hex(body.writeDigest, 32);
      w.hex(body.writeKey, 32);
      w.hex(body.ciphertextSha256, 32);
      break;
  }
  return w.done();
}

/**
 * Read a statement from its canonical bytes (the signed form without its last {@link SIGNATURE_BYTES}). Refuses
 * exactly what the Rust reader refuses: unknown markers and reasons, unsorted reports, a refused status without a
 * reason or another status with one, a receipt that does not move forward, and trailing bytes.
 */
export function decodeStatement(bytes: Uint8Array): Statement {
  const r = new Reader(bytes);
  const marker = new TextDecoder().decode(r.take(4));
  const deployment = r.hex(32);
  const host = r.hex(16);
  const rosterGeneration = r.hex(64);
  const issuedAt = r.u64();
  let body: Body;
  if (marker === MARKERS.capability) {
    const count = r.u16();
    if (count > MAX_CAPABILITY_ENTRIES) throw new Error("too many capability entries");
    const lines: Capability[] = [];
    for (let index = 0; index < count; index++) {
      const role = r.hex(16);
      const refusal = r.reason();
      const previous = lines.at(-1);
      if (previous && previous.role >= role) throw new Error("capability entries are not sorted");
      lines.push(refusal === undefined ? { role } : { role, refusal });
    }
    body = { kind: "capability", lines };
  } else if (marker === MARKERS.roleStatus) {
    const role = r.hex(16);
    const state = r.u8();
    const reason = r.reason();
    if (state === 1 && reason === undefined) body = { kind: "roleStatus", role, state: "applied" };
    else if (state === 2 && reason !== undefined) body = { kind: "roleStatus", role, state: "refused", reason };
    else if (state === 3 && reason === undefined) body = { kind: "roleStatus", role, state: "released" };
    else throw new Error("invalid role state");
  } else if (marker === MARKERS.saveReceipt) {
    const vault = `vault_${r.hex(16)}`;
    const expectedGeneration = r.u64();
    const generation = r.u64();
    if (generation <= expectedGeneration) throw new Error("receipt does not move the vault forward");
    body = {
      kind: "saveReceipt",
      vault,
      expectedGeneration,
      generation,
      writeDigest: r.hex(32),
      writeKey: r.hex(32),
      ciphertextSha256: r.hex(32),
    };
  } else {
    throw new Error("not a host statement");
  }
  r.finish();
  return { deployment, host, rosterGeneration, issuedAt, body };
}

/** Encode a tag list: a count, then strictly ascending 16-byte tags. */
function writeTags(w: Writer, tags: string[]): void {
  const sorted = [...tags].sort();
  if (sorted.some((tag, index) => index > 0 && tag === sorted[index - 1])) throw new Error("duplicate tag");
  w.u16(sorted.length);
  for (const tag of sorted) w.hex(tag, 16);
}

/**
 * The payload of operation 15 (without its tag byte): replace every tag on one host. `capabilityReport` is the
 * SHA-256 of the signed report the approver looked at; it is required when a role tag is added.
 */
export function encodeSetHostTags(host: string, tags: string[], capabilityReport?: string): Uint8Array {
  const w = new Writer();
  w.hex(host, 16);
  writeTags(w, tags);
  if (capabilityReport === undefined) w.u8(0);
  else {
    w.u8(1);
    w.hex(capabilityReport, 32);
  }
  return w.done();
}

/** The payload of operation 16 (without its tag byte): a host's new keys, proposed at `acceptedAt`. */
export function encodeHostKeyRotation(
  host: string,
  identityKey: Uint8Array,
  wireguardKey: string | undefined,
  acceptedAt: bigint,
): Uint8Array {
  if (identityKey.length !== COMPOSITE_KEY_BYTES) throw new Error("identity key must be 1,984 bytes");
  const w = new Writer();
  w.hex(host, 16);
  w.bytes(identityKey);
  if (wireguardKey === undefined) w.u8(0);
  else {
    w.u8(1);
    w.hex(wireguardKey, 32);
  }
  w.u64(acceptedAt);
  return w.done();
}
