/** Implements the same-origin passkey ceremonies and browser-only key wrapping contract. */
import { onDemand } from "./on-demand";
import {
  collidesWithVaultInput, forgetSignerMarks, markRosterAnchorMissing, markSignerOnOtherPasskey, newSignerSalt, newSignerSeed,
  openSignerSeed, sealSignerSeed, SIGNER_KIND, signerPrfInput, signerSaltOf,
} from "./roster-signer";
import type { SetupCeremony, SetupOutcome, SetupResult, SetupRun } from "./roster-setup";
import { announceSignedInAgain, retractSignedInAgain, type SignedInAgain } from "./session-lifetime";

const KEY_CONTEXT = "infraternal/keywrap/v1";
const encoder = new TextEncoder();
const bufferByteLength = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength")?.get;

/** A registration or sign-in start: the ceremony id and the browser options to run it with. */
export interface AuthStart {
  ceremony: string;
  user_id?: string;
  recovery_words?: string | null;
  recovery_version?: number;
  options: { publicKey: Record<string, unknown> };
}

/** The signed-in browser identity and its optional layout-session binding. */
export interface AuthSession {
  session_incarnation?: string;
  user_id: string;
  username: string;
  display_name: string;
  /** Whether the server permits this person to manage People. */
  people_admin?: boolean;
  device: string;
  fresh: number;
  passkey_provider?: string | null;
  recovery_words_need_replacing?: boolean;
  recovery_pending?: { ready_at: number } | null;
  /**
   * Set while the server is moving to a new address and this person has no passkey for it yet (D478 M2). The page
   * makes that passkey before it shows anything else. `from` and `to` are the old and the new origin.
   */
  move_passkey?: { from: string; to: string };
}

/** What the server says about a move to a new address (D478), as part of the start-up status. */
export interface MoveStatus {
  /** `open` during the move window, `ended` after it, `cancelled` after a move back. */
  state: "open" | "ended" | "cancelled";
  /** The origin the server answers on now. */
  primary: string;
  /** The old origin while the window is open. */
  previous: string | null;
  /** Where this page is: the new address, the old one during the window, the old one after the end, or elsewhere. */
  here: "primary" | "previous" | "moved" | "other";
  /** After the end, on the old address: where the server went. */
  moved_to: string | null;
}

export interface Wrap {
  salt: string;
  nonce: string;
  ciphertext: string;
}

/** One stored key wrap of the signed-in account, as `/auth/wraps` returns it; the Secrets unlock reads the passkey ones too. */
export interface StoredWrap {
  kind: string;
  key_id: string;
  wrap: Wrap;
  prf_input?: string | null;
}

interface PrfOutputs extends Record<string, unknown> {
  enabled?: boolean;
  results?: { first?: unknown; second?: unknown };
}

interface CredentialOutputs extends Record<string, unknown> {
  prf?: PrfOutputs;
}

/** Plain guidance for known People responses. The server supplies a code only. */
const PEOPLE_ERROR_MESSAGES = {
  people_username_invalid: "That username is invalid or reserved by the system. Choose another username.",
  people_username_taken: "That username is already in use. Choose another username.",
  people_last_ca_admin: "Another admin must set up server unlock before you can make this change.",
  people_full: "All six places are taken. Remove someone or cancel an invite to free one.",
  invite_signed_in: "You're already signed in.",
  // The setup account of a setup that never finished (D26 amended 2026-12-12); `roster-setup.ts` SETUP_EXPIRED.
  setup_unfinished: "Setup didn't finish. Run the setup command again at the server's console.",
  // The roster genesis start's 503 while the server's own infraternal agent isn't answering (the K1 gate, #801):
  // still a retry, but `failedAttempt` reports it so the setup line can say so; `roster-setup.ts` SETUP_HOST_SILENT.
  server_host_silent: "The server's own device isn't answering yet.",
} as const;

/** Carries safe guidance, HTTP status, and a deadline or People code when available. */
export class AuthError extends Error {
  /** Capture the safe error details supplied by the auth adapter. */
  constructor(message: string, readonly status?: number, readonly retryAt?: number, readonly code?: keyof typeof PEOPLE_ERROR_MESSAGES | "server_agent") {
    super(message);
    this.name = "AuthError";
  }
}

/**
 * A request that got no HTTP answer at all: the network is down, the connection was refused, or it broke before a
 * reply. Start-up tells this apart from a server that answered with an error, so it can say which offline case applies
 * (#769 F1, `packages/ui/src/offline-reason.ts`). Everything else treats it as the {@link AuthError} it is.
 */
export class UnreachableError extends AuthError {
  /** Uses the one plain sentence every caller already shows for a failed request. */
  constructor() {
    super("Couldn't reach the infraternal server. Check your connection and try again.");
  }
}

/** True when `error` means the server could not be reached: no answer at all, or a proxy in front of it saying the server behind it is down
 * (502, 504). 503 is left out: the server sends it itself for its own temporary refusals. */
export function serverUnreachable(error: unknown): boolean {
  return error instanceof UnreachableError || (error instanceof AuthError && (error.status === 502 || error.status === 504));
}

/** Read Retry-After as seconds or a date, with a minute's pause for older or incomplete responses. */
function authRetryAt(header: string | null): number {
  const now = Date.now();
  const deadline = header && /^\d+$/.test(header) ? now + Number(header) * 1000 : Date.parse(header ?? "");
  return Number.isSafeInteger(deadline) ? Math.max(now + 1000, deadline) : now + 60_000;
}

/** Keep the cooldown text current and retry when the server's deadline passes. */
export function countDownToRetry(label: HTMLElement, retryAt: number, retry: () => void): void {
  const tick = (): void => {
    if (!label.isConnected) return;
    const remaining = retryAt - Date.now();
    if (remaining <= 0) {
      label.textContent = "Reconnecting…";
      retry();
      return;
    }
    const seconds = Math.ceil(remaining / 1000);
    label.textContent = seconds === 1 ? "Trying again in 1 second." : `Trying again in ${seconds} seconds.`;
    window.setTimeout(tick, remaining % 1000 || 1000);
  };
  tick();
}

/** Public first-run state and its matching local setup-token command. */
export interface AuthStatus {
  setupRequired: boolean;
  setupTokenCommand: string;
  /** Present when the server has moved or is moving to a new address (D478). */
  move?: MoveStatus;
}

/** The exact device identity and access requested by the CLI, before passkey approval. */
export interface DeviceApprovalReview {
  kind: "sign_in";
  device: string;
  scopes: string[];
  /** How long the approved key lasts; the tap approves this together with the scopes (D333). */
  lifetimeSeconds: number;
}

/** Bounds the server applies to a requested key lifetime: 1 hour up to the 365-day policy maximum. */
const MIN_KEY_LIFETIME_SECONDS = 3_600;
const MAX_KEY_LIFETIME_SECONDS = 365 * 86_400;

/**
 * A key lifetime as a person reads it: hours up to two days ("24 hours"), days after.
 * The tap approves what this says, and the requester picks the number, so it is exact: every
 * leftover minute and second is named ("1 hour, 59 minutes and 59 seconds"), never rounded down.
 */
export function keyLifetimeLabel(seconds: number): string {
  const days = seconds >= 2 * 86_400 ? Math.floor(seconds / 86_400) : 0;
  let rest = seconds - days * 86_400;
  const hours = Math.floor(rest / 3_600);
  rest -= hours * 3_600;
  const minutes = Math.floor(rest / 60);
  const parts = ([[days, "day"], [hours, "hour"], [minutes, "minute"], [rest - minutes * 60, "second"]] as const)
    .filter(([count]) => count > 0)
    .map(([count, unit]) => `${count} ${unit}${count === 1 ? "" : "s"}`);
  if (parts.length < 2) return parts[0] ?? "0 seconds";
  return `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`;
}

/**
 * The key scopes an approval page may show; a request naming any other is refused. The one list is
 * `SCOPES` and `ADDITIONAL_SCOPES` of the sign-in crate, which the server and the command also use; `approval-scopes.test.ts`
 * fails when this copy and that list differ in either direction.
 */
export const DEVICE_APPROVAL_SCOPES = new Set([
  "hosts:read",
  "hosts:write",
  "access:read",
  "sessions:read",
  "status:read",
  "terminal:connect",
  "actions:dry-run",
  "people:read",
  "people:write",
  "keys:read",
  "keys:write",
  "settings:read",
  "settings:write",
  "mesh:read",
  "mesh:write",
  "secrets:proxy",
  "security:admin-window",
  "logs:read",
  "device:approve",
]);

/**
 * A machine asking to join this server (`infraternal up`): its name, how it will run, and the fingerprint of the key it
 * will enroll with. The approval is bound to exactly this key and mode on the server.
 */
export interface JoinApprovalReview {
  kind: "join_machine";
  hostname: string;
  /** `device` is a phone or tablet: it joins the mesh and never runs the infraternal agent. */
  mode: "system" | "user" | "device";
  keyFingerprint: string;
  /** The account the phone or tablet would join; set for `device`. */
  account?: string;
  /**
   * A host's join-link start fields, exactly as the host sent them (contracts/join-link.md §5, §7 step 2). `null` is a
   * host request without them: it can't be approved, only scanned again from the host's screen (§7 "Downgrade is
   * closed"). Never set for `device`.
   */
  link?: JoinLinkFields | null;
  /** True only when the signed-in approver is the server owner: only they see the infraternal-agent-on-your-server choice (#901). */
  owner?: true;
}

/**
 * The bytes a host's join request carries for the approver (contracts/join-link.md §5). The server only stores and
 * returns them; nothing here is trusted until the page has checked `tagMachine` with the link's secret.
 */
export interface JoinLinkFields {
  /** The raw offer bytes the tags cover (58 to 221 bytes). */
  offer: Uint8Array;
  /** The host's 1,984-byte composite identity key. */
  identityKey: Uint8Array;
  /** `tag_machine`, 32 bytes. */
  tagMachine: Uint8Array;
}

/** Shortest and longest offer the server stores (`MIN_OFFER_BYTES`, `MAX_OFFER_BYTES` in crates/infraternal-sign-in). */
const LINK_OFFER_BYTES = [58, 221] as const;
/** The composite identity key's size (`COMPOSITE_KEY_BYTES` in crates/infraternal-roster). */
const LINK_IDENTITY_KEY_BYTES = 1984;
/** Every join-link tag is one HMAC-SHA-256 output. */
const LINK_TAG_BYTES = 32;

export type ApprovalReview = DeviceApprovalReview | JoinApprovalReview;


/** Server-generated user codes are 12 random bytes encoded as unpadded base64url. */
export function isDeviceUserCode(code: string): boolean {
  return /^[A-Za-z0-9_-]{16}$/.test(code);
}

/**
 * Whether `name` has the shape of what it claims to be: a user code, or (`listed`) an entry of the list of waiting
 * devices, which is a 32-byte digest in unpadded base64url.
 */
export function isApprovalName(name: string, listed = false): boolean {
  return listed ? /^[A-Za-z0-9_-]{43}$/.test(name) : isDeviceUserCode(name);
}

/** How a request body names its request: the server takes a code or a waiting-list entry, never both. */
function approvalName(name: string, listed: boolean): { code: string } | { request: string } {
  return listed ? { request: name } : { code: name };
}

/**
 * A name a person will read: non-empty, bounded, and free of control and format characters. Format characters (bidi
 * overrides and isolates, zero-width characters) can make one name read as another (#263, J134 P3-3).
 */
function isShownName(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 128 && !/[\p{Cc}\p{Cf}\u2028\u2029]/u.test(value);
}

/** A machine's host name: exactly the ASCII set `infraternal up` sends and the server accepts. */
function isHostName(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9._-]{1,128}$/.test(value);
}

/**
 * Reads what the code asks for; the browser session is required by the server. The link form decides which answer is
 * acceptable (`expected`): a sign-in link only opens a sign-in review and a join link only a join review, so a link
 * cannot dress one request up as the other. `listed` says `code` is a waiting-list entry (see {@link isApprovalName}),
 * which only ever opens a phone's or tablet's request.
 */
export async function inspectDeviceApproval(code: string, expected: "sign_in"): Promise<DeviceApprovalReview>;
/** A join review, named by a code or, with `listed`, by a waiting-list entry. */
export async function inspectDeviceApproval(code: string, expected: "join_machine", listed?: boolean): Promise<JoinApprovalReview>;
/** The implementation of the two overloads above: one inspection, checked against the kind the link expects. */
export async function inspectDeviceApproval(code: string, expected: ApprovalReview["kind"] = "sign_in", listed = false): Promise<ApprovalReview> {
  if (!isApprovalName(code, listed)) throw invalidDeviceApprovalLink(expected);
  let review: { kind?: unknown; device?: unknown; scopes?: unknown; lifetime_seconds?: unknown; hostname?: unknown; mode?: unknown; key_fingerprint?: unknown; account?: unknown; link?: unknown; owner?: unknown };
  try {
    review = await post("device-inspect", approvalName(code, listed));
  } catch (error: unknown) {
    throw deviceApprovalError(error, expected);
  }
  if (expected === "join_machine") {
    if (review?.kind === "join_machine"
      && isHostName(review.hostname)
      && (review.mode === "system" || review.mode === "user" || review.mode === "device")
      && (!listed || review.mode === "device")
      && typeof review.key_fingerprint === "string"
      && FINGERPRINT.test(review.key_fingerprint)
      && (review.owner === undefined || typeof review.owner === "boolean")) {
      const facts = { kind: "join_machine", hostname: review.hostname, mode: review.mode, keyFingerprint: review.key_fingerprint } as const;
      if (facts.mode !== "device") {
        // A host is approved only through its join link, so its review carries the link's start fields or says it
        // has none. Fields that are present but malformed are no review at all.
        const link = joinLinkFields(review.link);
        if (link !== undefined) return { ...facts, ...(review.owner === true ? { owner: true as const } : {}), link };
      } else if (isShownName(review.account)) {
        // A phone brings nothing to check who it is (Q-U5DEV (b), contracts/join-link.md §10): its review is its name
        // and the account it joins, and a review without the account is no review.
        return { ...facts, account: review.account };
      }
    }
    throw new AuthError("Couldn't review the request to add this device. Check that the server is up to date, then start the join again.");
  }
  const scopes = review?.scopes;
  if ((review?.kind !== undefined && review.kind !== "sign_in")
    || !isShownName(review?.device)
    || !Array.isArray(scopes)
    || scopes.length === 0
    || scopes.length > 32
    || new Set(scopes).size !== scopes.length
    || !scopes.every((scope) => typeof scope === "string" && DEVICE_APPROVAL_SCOPES.has(scope))
    || typeof review.lifetime_seconds !== "number"
    || !Number.isInteger(review.lifetime_seconds)
    || review.lifetime_seconds < MIN_KEY_LIFETIME_SECONDS
    || review.lifetime_seconds > MAX_KEY_LIFETIME_SECONDS) {
    throw new AuthError("Couldn't review the sign-in request. Check that the server is up to date, then ask for a new link.");
  }
  return { kind: "sign_in", device: review.device as string, scopes: [...scopes] as string[], lifetimeSeconds: review.lifetime_seconds };
}

/**
 * The join-link start fields of a host review: the bytes when all three are whole, `null` when the request has none (a
 * server that predates join links sends no field at all, which means the same), and `undefined` when they are malformed.
 */
function joinLinkFields(value: unknown): JoinLinkFields | null | undefined {
  if (value === undefined || value === null) return null;
  if (typeof value !== "object") return undefined;
  const { offer, identity_key: identityKey, tag_machine: tagMachine } = value as Record<string, unknown>;
  const bytes = (text: unknown, min: number, max = min): Uint8Array | undefined => {
    if (typeof text !== "string") return undefined;
    try {
      const decoded = decodeBase64url(text);
      return decoded.length >= min && decoded.length <= max && base64url(decoded) === text ? decoded : undefined;
    } catch {
      return undefined;
    }
  };
  const fields = {
    offer: bytes(offer, LINK_OFFER_BYTES[0], LINK_OFFER_BYTES[1]),
    identityKey: bytes(identityKey, LINK_IDENTITY_KEY_BYTES),
    tagMachine: bytes(tagMachine, LINK_TAG_BYTES),
  };
  return fields.offer && fields.identityKey && fields.tagMachine
    ? { offer: fields.offer, identityKey: fields.identityKey, tagMachine: fields.tagMachine }
    : undefined;
}

/** `SHA256:` and the 43 unpadded base64 characters of a SHA-256 digest. */
const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;

/**
 * Approves from a user action with a passkey tap for this request alone: the server binds the ceremony to this code
 * and this session, so no earlier login can approve a CLI sign-in or a machine join (#263, J134 P3-2, J145 P3-3).
 */
export async function approveDeviceApproval(code: string, kind: ApprovalReview["kind"] = "sign_in", listed = false): Promise<void> {
  if (!isApprovalName(code, listed)) throw invalidDeviceApprovalLink(kind);
  try {
    const start = await post<AuthStart>("device-approve-start", approvalName(code, listed));
    const assertion = await navigator.credentials.get({ publicKey: requestOptions(start.options.publicKey) });
    if (!(assertion instanceof PublicKeyCredential)) throw new AuthError("Passkey approval was cancelled.");
    await post("device-approve-finish", {
      ...approvalName(code, listed),
      ceremony: requiredString(start.ceremony, "approval ceremony"),
      proof: credentialProof(assertion),
    });
  } catch (error: unknown) {
    throw deviceApprovalError(error, kind);
  }
}

/** What the page says when the passkey tapped holds no copy of the person's signing key, or isn't one of theirs. */
export const JOIN_NO_SIGNER = "This passkey can't approve devices. Use the passkey you set up infraternal with.";

/**
 * The Approve tap for a device's join link (contracts/join-link.md §7 step 3, D533): one passkey tap that both binds
 * this person to request `code` (`device-approve-*`, as any approval) and answers the passkey's roster signer input
 * (`prf.evalByCredential`, `roster-signer.ts`). Approving a device is one of the ceremonies that may open the seed
 * (D504); a routine sign-in never asks for this input.
 *
 * The seed is opened before the finish is posted, so a passkey that holds no wrap binds nothing and the person can
 * tap again with another. The proof posted carries no PRF output ({@link credentialProof} strips it). Resolves with the
 * 64-byte seed; the caller makes its signer from it and wipes it at once.
 *
 * @throws {AuthError} with {@link JOIN_NO_SIGNER} when the passkey tapped has no signer wrap or gave no output, or the
 *   approval errors of {@link approveDeviceApproval}.
 */
export async function approveJoinLinkTap(code: string, signal: AbortSignal | undefined, deadline: number, ownDevice = false): Promise<Uint8Array> {
  if (!isApprovalName(code, false)) throw invalidDeviceApprovalLink("join_machine");
  let prf: Uint8Array | undefined;
  let seed: Uint8Array | undefined;
  // The join link's deadline (a `Date.now()` time), checked before each request, before the passkey prompt and after it:
  // a prompt or a request that outlived it (a frozen page runs no timer) starts and finishes nothing. Past it, the request is
  // over, said as the server says an expired one (401) (#801).
  const due = (): void => {
    if (Date.now() >= deadline) throw new AuthError("This join link's time ran out.", 401);
  };
  try {
    due();
    const session = await checkSession();
    if (!session) throw new AuthError("Sign in again, then open the link again.", 401);
    const userId = canonicalUuid(session.user_id, "session user id");
    due();
    // Only passkeys that hold a wrap can open the seed; each is asked with its own wrap's input.
    const plan = (await signerPlan(userId, (await serverWraps(signal)) ?? [])).filter((entry) => entry.sealed);
    due();
    if (plan.length === 0) throw new AuthError(JOIN_NO_SIGNER);
    const start = await post<AuthStart>("device-approve-start", approvalName(code, false), {}, signal);
    due();
    const publicKey = requestOptions(start.options.publicKey);
    const extensions = publicKey.extensions as (AuthenticationExtensionsClientInputs & { prf?: Record<string, unknown> }) | undefined;
    const evalByCredential = Object.fromEntries(plan.map((entry) => [entry.keyId, { first: toArrayBuffer(entry.input) }]));
    const assertion = await navigator.credentials.get({
      publicKey: { ...publicKey, extensions: { ...extensions, prf: { ...extensions?.prf, evalByCredential } } as AuthenticationExtensionsClientInputs },
      ...(signal ? { signal } : {}),
    });
    if (!(assertion instanceof PublicKeyCredential)) throw new AuthError("Passkey approval was cancelled.");
    due();
    const keyId = base64url(copyBytes(assertion.rawId, "rawId"));
    const entry = plan.find((candidate) => candidate.keyId === keyId);
    prf = prfFrom(assertion);
    if (!entry?.sealed || !prf) throw new AuthError(JOIN_NO_SIGNER);
    try {
      seed = await openSignerSeed(prf, entry.sealed, userId, keyId);
    } catch {
      throw new AuthError(JOIN_NO_SIGNER);
    }
    due();
    await post("device-approve-finish", {
      ...approvalName(code, false),
      ceremony: requiredString(start.ceremony, "approval ceremony"),
      proof: credentialProof(assertion),
      ...(ownDevice ? { own_device: true } : {}),
    }, {}, signal);
    const opened = seed;
    seed = undefined;
    return opened;
  } catch (error: unknown) {
    throw deviceApprovalError(error, "join_machine");
  } finally {
    prf?.fill(0);
    seed?.fill(0);
  }
}

/** What a page shows for a host request that came without a join link, in place of any Approve control (§7). */
export const JOIN_LINK_REQUIRED = "Scan the code on the device's screen to approve.";

/** What the approver reads when a machine join is refused because device connections are locked (#799). */
export const JOIN_CA_LOCKED = "Not approved: device connections are locked, so the server can't add this device yet. Unlock device connections, then approve again. This link still works.";

/** The sentence for a link whose code or entry is not whole, which never reaches the server. */
function invalidDeviceApprovalLink(kind: ApprovalReview["kind"]): AuthError {
  return new AuthError(kind === "join_machine"
    ? "This link is incomplete. Run infraternal up again on the device, or tap Join device again on the phone."
    : "This sign-in link is incomplete. Ask the person who started it to run infraternal sign-in again.");
}

/** Put a refused or unknown request into words about the kind of link that was opened. */
function deviceApprovalError(error: unknown, kind: ApprovalReview["kind"]): unknown {
  const join = kind === "join_machine";
  if (error instanceof AuthError && error.status === 401) {
    return new AuthError(join
      ? "This request expired or was already used. Run infraternal up again on the device, or tap Join device again on the phone."
      : "This sign-in request expired or was already used. Ask the person who started it to run infraternal sign-in again.", 401);
  }
  // 423: device connections are locked, so the server could not sign the machine's certificate. The join was not
  // approved, and the link stays open: unlocking and approving again is enough (#799).
  if (join && error instanceof AuthError && error.status === 423) {
    return new AuthError(JOIN_CA_LOCKED, 423);
  }
  // 409: a host request that carries no join link; only the code on the host's screen can approve it (§7).
  if (join && error instanceof AuthError && error.status === 409) {
    return new AuthError(JOIN_LINK_REQUIRED, 409);
  }
  if (error instanceof AuthError && error.status === 404) {
    return new AuthError(join
      ? "This server cannot add devices this way yet. Upgrade the server, then run infraternal up again."
      : "This server does not support device sign-in yet. Upgrade the server, then ask for a new link.", 404);
  }
  return error;
}

/** Matches one absolute path emitted by the server's POSIX shell argument formatter. */
const setupPath = String.raw`(?:/[A-Za-z0-9_./-]*|'/[^']*(?:'\\''[^']*)*')`;

/** Allow only the setup CLI: plain, with sudo for a system service, or run from the data directory. */
const setupCommand = new RegExp(
  String.raw`^(?:infraternal server setup-token|sudo infraternal server setup-token|cd ${setupPath} && infraternal server setup-token --data \.)$`,
  "u",
);

/** Reads the public first-run state before choosing an access screen. */
export async function checkStatus(): Promise<AuthStatus> {
  const status = await post<{ setup_required: unknown; setup_token_command?: unknown; move?: unknown }>("status", {});
  if (typeof status.setup_required !== "boolean") throw new AuthError("Received an invalid response from the server. Reload the page or update the server.");
  const setupTokenCommand = status.setup_token_command ?? "infraternal server setup-token";
  if (typeof setupTokenCommand !== "string" || !setupCommand.test(setupTokenCommand)) {
    throw new AuthError("Received an invalid setup command from the server. Reload the page or update the server.");
  }
  const move = moveStatusFrom(status.move);
  return { setupRequired: status.setup_required, setupTokenCommand, ...(move ? { move } : {}) };
}

/** An https origin with no path, as the server sends it; anything else is dropped. */
function originOrNull(value: unknown): string | null {
  if (typeof value !== "string") return null;
  try { return new URL(value).origin === value && value.startsWith("https://") ? value : null; }
  catch { return null; }
}

/** Reads the move part of the start-up status; a malformed one is ignored, as if there were no move. */
function moveStatusFrom(value: unknown): MoveStatus | undefined {
  if (!value || typeof value !== "object") return undefined;
  const move = value as Record<string, unknown>;
  const primary = originOrNull(move.primary);
  if (!primary || (move.state !== "open" && move.state !== "ended" && move.state !== "cancelled")) return undefined;
  if (move.here !== "primary" && move.here !== "previous" && move.here !== "moved" && move.here !== "other") return undefined;
  return { state: move.state, primary, previous: originOrNull(move.previous), here: move.here, moved_to: originOrNull(move.moved_to) };
}

/** Validates first-run authority without starting or consuming owner enrollment. */
export async function checkSetupToken(token: string): Promise<void> {
  await post<void>("setup-check", { token });
}

/** How long an API key may go unused before it stops working, in days. Owner only: anyone else gets `undefined`. */
export function readKeyLifetime(): Promise<number | undefined> {
  return readSecuritySetting("api_key_lifetime_days");
}

/** Read the live owner setting for the Settings source. */
export function readAdminWindow(): Promise<number | undefined> {
  return readSecuritySetting("admin_window_minutes");
}

/** A person without owner rights gets no server setting control. */
async function readSecuritySetting(field: "api_key_lifetime_days" | "admin_window_minutes"): Promise<number | undefined> {
  try {
    const value = (await post<Partial<Record<typeof field, unknown>>>("security-settings", {}))[field];
    return typeof value === "number" ? value : undefined;
  } catch (error: unknown) {
    if (error instanceof AuthError && (error.status === 401 || error.status === 403)) return undefined;
    throw error;
  }
}

/** Set the key lifetime after a tap for the exact number of days. */
export async function writeKeyLifetime(days: number, device: string): Promise<void> {
  const body = { api_key_lifetime_days: days };
  try {
    await post("security-settings-update", body);
  } catch (error: unknown) {
    if (!(error instanceof AuthError) || (error.status !== 401 && error.status !== 403)) throw error;
    await loginWithPasskey(device, { kind: "security.settings", api_key_lifetime_days: days });
    await post("security-settings-update", body);
  }
}

/** Set the browser admin window after a tap for the exact number of minutes. */
export async function writeAdminWindow(minutes: number, device: string): Promise<void> {
  await loginWithPasskey(device, { kind: "security.admin-window", admin_window_minutes: minutes });
  try {
    await post("security-settings-update", { admin_window_minutes: minutes });
  } catch (error: unknown) {
    if (await readAdminWindow().catch(() => undefined) !== minutes) throw error;
  }
}

/** Checks the secure cookie when the app starts or returns to the foreground. */
export async function checkSession(): Promise<AuthSession | undefined> {
  try {
    return await post<AuthSession>("session", {});
  } catch (error: unknown) {
    if (error instanceof AuthError && error.status === 401) return undefined;
    throw error;
  }
}

/** The account role and setup facts. The summary does not include recovery verification history. */
export interface AccountSummary {
  user_id: string;
  session_incarnation: string;
  role: import("./canvas/people/model").Role;
  passkeys: number;
  recovery_set_up: boolean;
}

/** Reads the signed-in account's role, passkey count and recovery setup state from the server. */
export async function readAccountSummary(): Promise<AccountSummary> {
  const summary = await post<AccountSummary>("account-summary", {});
  if (typeof summary.user_id !== "string" || typeof summary.session_incarnation !== "string"
    || (summary.role !== "owner" && summary.role !== "admin" && summary.role !== "member")
    || !Number.isSafeInteger(summary.passkeys) || summary.passkeys < 0 || typeof summary.recovery_set_up !== "boolean") {
    throw new AuthError("Couldn't load your account summary. Reload the page and try again.");
  }
  return summary;
}

/**
 * Ends this device's session on the server, which also drops its sockets. A session the server no longer knows (401) is
 * already signed out, so it counts as done; any other failure is thrown, because the cookie would still be valid and
 * a reload would sign the person straight back in.
 */
export async function logout(): Promise<void> {
  try {
    const result = await post<{ extension_profile_ids: readonly string[] } | undefined>("logout", {});
    await forgetRosterKey();
    if (Array.isArray(result?.extension_profile_ids) && result.extension_profile_ids.length > 0) {
      // The server already ended the session. Its IDs let any tab clear the matching local key.
      await onDemand(() => import("./browser-extension.on-demand"))
        .then(({ revokeSignedOutBrowserProfiles }) => revokeSignedOutBrowserProfiles(result.extension_profile_ids))
        .catch(() => {});
    }
  } catch (error: unknown) {
    if (error instanceof AuthError && error.status === 401) { await forgetRosterKey(); return; }
    throw error;
  }
}

/**
 * Drop the roster pin's sealing key at sign-out, so it never seals for the next account signed in
 * on this browser (#580 JPIN review P2.5). Chained on {@link rosterSignInSettled}, so a sign-in
 * hand-over still running finishes first and cannot store the key again afterwards. Runs on
 * every sign-out: every browser's terminals use the roster now (#893), so any browser may hold a
 * key. Never rejects; sign-out waits for it so a reload right after cannot cut the delete short.
 */
function forgetRosterKey(): Promise<void> {
  // The session's signer marks go too (no seed outlives its ceremony, #926 P2-1), and so does an
  // unfinished setup, whose window's seed is wiped (loaded only when a setup line could be up, so a
  // plain sign-out fetches nothing).
  forgetSignerMarks();
  setupLoaded?.then((setup) => { setup.endRosterSetup(); }).catch(() => undefined);
  rosterSignIn = rosterSignIn
    .then(() => onDemand(() => import("./roster-anchor.on-demand")))
    .then((roster) => roster.forgetRosterKey())
    .catch(() => undefined);
  return rosterSignIn;
}

/** Creates the owner, pauses for recovery-key acknowledgement, then commits both wraps. */
export async function registerOwner(
  token: string,
  username: string,
  displayName: string,
  showRecoveryWords: (words: string, finishRegistration: () => Promise<void>) => Promise<void>,
): Promise<string> {
  const start = await post<AuthStart>("setup-start", { token, username, display_name: displayName });
  return registerNewAccount(start, showRecoveryWords, true);
}

/** The account details a person can read by opening an unspent invite. */
export interface InvitePreview {
  username: string;
  inviter: string;
  admin: boolean;
}

/** Read an invite without consuming it or asking for a passkey. */
export function previewInvite(token: string): Promise<InvitePreview> {
  return post("people-invite-preview", { token });
}

/** Create an invited account with the same browser-made keys as first-run setup. */
export async function registerInvitedPerson(
  token: string,
  displayName: string,
  showRecoveryWords: (words: string, finishRegistration: () => Promise<void>) => Promise<void>,
): Promise<string> {
  const start = await post<AuthStart>("people-invite-start", { token, display_name: displayName });
  // Only an owner setup ceremony signs a roster genesis; an invited admin never does (review P2-3, narrowed).
  return registerNewAccount(start, showRecoveryWords, false);
}

/** Register a new passkey and recovery key. Both secrets stay inside the browser. */
async function registerNewAccount(
  start: AuthStart,
  showRecoveryWords: (words: string, finishRegistration: () => Promise<void>) => Promise<void>,
  /** Whether the new account is the server's owner: only its setup ceremony makes the roster genesis. */
  owner: boolean,
): Promise<string> {
  const userId = canonicalUuid(start.user_id, "new account id");
  const recoveryWords = await generateRecoveryWords();
  const publicKey = creationOptions(start.options.publicKey);
  const prfInput = prfInputFrom(publicKey);
  let prf: Uint8Array | undefined;
  let dek: Uint8Array | undefined;
  let signer: CeremonySigner | undefined;

  try {
    const created = await navigator.credentials.create({ publicKey });
    if (!(created instanceof PublicKeyCredential)) throw new AuthError("Passkey registration was cancelled.");
    const creationOutputs = credentialOutputs(created);
    if (creationOutputs.prf?.enabled !== true) {
      throw new AuthError("This passkey cannot be used here. Choose another passkey.");
    }

    prf = prfFrom(created);
    if (!prf) {
      prf = await credentialPrf(created, publicKey.rp.id, prfInput);
    }
    const keyId = base64url(copyBytes(created.rawId, "rawId"));
    const vaultInput = base64url(prfInput);
    // The owner's account is made in a setup ceremony (orch Q1), so its roster signer seed is made
    // here: the new passkey is asked once more, for the signer input bound to its credential ID
    // (#926 P2-1), and the seed is wrapped under that answer. An invited account makes its seed at
    // its first ceremony that needs one, so it is never asked twice here. A browser that wants a fresh
    // press for that prompt gets "Continue" on the setup line once the account exists (r4 review P3-2).
    let needsPress = false;
    if (owner) {
      const made = await newSignerForPasskey(userId, keyId, publicKey.rp.id, [prfInput]);
      if (made === NEEDS_PRESS) needsPress = true;
      else signer = made;
    }

    // The recovery phrase is parsed before display so invalid server output cannot be wrapped.
    const recovery = await recoverySecrets(recoveryWords);
    try {

      dek = crypto.getRandomValues(new Uint8Array(32));
      const passkeyWrap = await wrapDek(prf, dek, userId, "passkey");
      const rosterBase = owner ? await rosterKeyBase(dek) : undefined;
      const recoveryWrap = await wrapDek(recovery.wrap, dek, userId, "recovery");
      let finishPromise: Promise<void> | undefined;
      // Seconds the setup token has left when the server kept the owner pending (D26 amended 2026-12-12).
      let setupLife: number | undefined;
      await showRecoveryWords(recoveryWords, () => {
        // Keep a single ceremony response if the confirmation button is activated twice.
        if (!finishPromise) {
          finishPromise = post("registration-finish", {
            ceremony: requiredString(start.ceremony, "registration ceremony"),
            proof: credentialProof(created),
            passkey_wrap: passkeyWrap,
            recovery_wrap: recoveryWrap,
            recovery_verifier: recovery.verifier,
          }).then((answer) => { setupLife = setupTokenLife(answer); }).catch((error: unknown) => {
            // A transient rejection can be retried with the same ceremony proof.
            finishPromise = undefined;
            throw error;
          });
        }
        return finishPromise;
      });
      // The account and its session exist once the finish went through; the new owner's setup
      // ceremony then makes the server's roster genesis (G6: no screen) with the seed made above,
      // held only while its window runs.
      // The new signer wrap is not listed here: only the server's confirmation of its save puts it in
      // the ceremony's plan (startOwnerSetup; r4 review P2-1).
      if (owner && finishPromise) {
        const stored: StoredWrap[] = [{ kind: "passkey", key_id: keyId, wrap: {} as Wrap, prf_input: vaultInput }];
        const result = startOwnerSetup(userId, signer, { base: rosterBase, rpId: publicKey.rp.id, stored }, needsPress, setupLife);
        signer = undefined;
        // A pending owner reaches nothing but the setup routes until the genesis finishes and the server spends the
        // token (D26 amended 2026-12-12), so the setup card waits here, showing the setup line, and the app opens
        // only once the setup is done. A token that ran out first leaves no account behind.
        if (setupLife !== undefined && await result !== "done") {
          throw new AuthError(PEOPLE_ERROR_MESSAGES.setup_unfinished, 409, undefined, "setup_unfinished");
        }
      }
      return userId;
    } finally {
      recovery.wrap.fill(0);
    }
  } finally {
    prf?.fill(0);
    dek?.fill(0);
    prfInput.fill(0);
    signer?.seed.fill(0);
  }
}

/**
 * The one change a passkey tap is for (D336). The server binds the tap to exactly this action and
 * these parameters, once, for two minutes; a sign-in without one authorizes none of these changes.
 * Key approval is not listed: its tap is its own ceremony (`approveDeviceApproval`), bound to its code.
 */
export type TapAction =
  | { kind: "passkey.add" }
  | { kind: "recovery.rotate" }
  | { kind: "security.settings"; api_key_lifetime_days: number }
  | { kind: "security.admin-window"; admin_window_minutes: number }
  | { kind: "people.invite"; username: string; role: "admin" | "member" }
  | { kind: "people.invite.rotate" | "people.invite.cancel"; id: string }
  | { kind: "people.remove"; id: string }
  | { kind: "people.command"; request: string }
  | { kind: "native.sign-in"; challenge: string }
  | { kind: "people.role"; id: string; role: "admin" | "member" }
  | { kind: "server.move.start"; address: string }
  | { kind: "server.move.end"; keep: "new" | "old" };

/** A new link and the QR modules that encode it. The server returns these once. */
export interface PeopleLink {
  id: string;
  expires: number;
  link: string;
  qr: string[];
}

/** The account and invite rows visible to administrators. */
export interface PeopleRoster {
  caller: string;
  can_remove?: boolean;
  people: { id: string; username: string; display_name: string; owner: boolean; admin: boolean; ca_pending?: boolean }[];
  invites: { id: string; username: string; admin: boolean; expires: number }[];
  max: number;
}

/** Read People only with a live administrator session. */
export function readPeople(): Promise<PeopleRoster> {
  return post("people-list", {});
}

/** Tap with the current person's passkey before attempting the exact People change. */
export async function changePeople<T>(user: string, device: string, action: Extract<TapAction, { kind: `people.${string}` }>): Promise<T> {
  const { kind, ...body } = action;
  const endpoint = kind.replaceAll(".", "-");
  let result!: T;
  await unlockWithPasskey(device, user, async () => { result = await post<T>(endpoint, body); }, action);
  return result;
}

/** The immutable action and observed context supplied by the approval route. */
export interface ActionApprovalReview {
  request: string;
  user_id: string;
  requester: string;
  device: string;
  reported_surface: string;
  observed_source: string | null;
  user_code: string;
  expires: number;
  action: {
    kind: "invite" | "role" | "cancel" | "remove" | "remote.host.remove" | "remote.host.promote" | "mesh.node.delete" | "security.admin-window.update";
    username?: string;
    role?: "admin" | "member";
    host?: string;
    host_id?: string;
    uninstall?: boolean;
    admin_window_minutes?: number;
    target?: string | { kind: "manual"; value: string };
    effect?: string;
  };
}

/** The account's push notification kinds (#770): approvals default on, finished commands default off. */
export interface PushPreferences { approvals: boolean; commands: boolean }
/** What a Settings row needs: the server's VAPID public key, whether this browser is subscribed, and the kinds. */
export interface PushStatus { public_key: string; subscribed: boolean; preferences: PushPreferences }
/** Where a tapped notification leads; answered only to the account it was sent to. */
export type PushTarget = { open: "approval"; fragment: string } | { open: "inbox" } | { open: "window"; session: string };

/** Read the push status for this browser and account. */
export function pushStatus(): Promise<PushStatus> {
  return post("push-status", {});
}

/** Register this browser's push subscription for this sign-in. */
export function pushSubscribe(subscription: { endpoint: string; p256dh: string; auth: string }): Promise<{ subscribed: boolean }> {
  return post("push-subscribe", subscription);
}

/** Forget this browser's push subscription. */
export function pushUnsubscribe(): Promise<{ subscribed: boolean }> {
  return post("push-unsubscribe", {});
}

/** Change which kinds the account gets; omitted kinds keep their value. */
export function pushPreferences(change: Partial<PushPreferences>): Promise<{ preferences: PushPreferences }> {
  return post("push-preferences", change);
}

/** Resolve a notification's tap id. */
export function pushOpen(id: string): Promise<PushTarget> {
  return post("push-open", { id });
}

/** Read the exact server review using the signed-in browser identity. */
export function reviewActionApproval(token: string): Promise<ActionApprovalReview> {
  return post("action-approval-review", { token });
}

/** Prepare the one passkey request before the user presses Approve. */
export function startActionApproval(token: string): Promise<AuthStart> {
  return post("action-approve-start", { token });
}

/** Start WebAuthn directly from the click and spend only this request's ceremony. */
export async function finishActionApproval<T>(token: string, start: AuthStart): Promise<T> {
  let assertion: Credential | null;
  try {
    assertion = await navigator.credentials.get({ publicKey: requestOptions(start.options.publicKey) });
  } catch (error) {
    if (error instanceof DOMException && error.name === "NotAllowedError") {
      return cancelActionApproval(token);
    }
    throw error;
  }
  if (!(assertion instanceof PublicKeyCredential)) return cancelActionApproval(token);
  return post<T>("action-approve-finish", { token, ceremony: start.ceremony, proof: credentialProof(assertion) });
}

/** The platform ended the prompt and the server released the untouched approval. */
export class ActionApprovalCancelled extends AuthError {}

/** Refuse before submitting a proof. A failed finish reply can still refer to a committed action. */
async function cancelActionApproval(token: string): Promise<never> {
  await refuseActionApproval(token);
  throw new ActionApprovalCancelled("Passkey confirmation was cancelled or timed out.");
}

/** End the pending request without spending a passkey or running its action. */
export function refuseActionApproval(token: string): Promise<{ state: "refused" }> {
  return post("action-approval-refuse", { token });
}

/** Wait for the safe receipt of a managed removal started by this browser session. */
export function readHostApprovalReceipt(token: string): Promise<{
  state: string;
  action: string;
  target: string;
  audit_id: number;
}> {
  return post("action-approval-result", { token, wait: true });
}

/** Completes a UV-required passkey login and verifies its DEK envelope locally. */
export async function loginWithPasskey(device: string, action?: TapAction): Promise<string> {
  return unlockWithPasskey(device, undefined, undefined, action);
}

/** Runs the same passkey and local key unwrap, then returns only a one-use code to the calling app. */
export async function nativeSignIn(challenge: string): Promise<string> {
  let code: string | undefined;
  await unlockWithPasskey("Native app", undefined, undefined, { kind: "native.sign-in", challenge }, async (transaction) => {
    const result = await post<{ code: string }>("native-authorize", { pending_transaction: transaction, challenge });
    code = requiredString(result?.code, "app sign-in code");
    if (!/^[A-Za-z0-9_-]{43}$/.test(code)) throw new AuthError("The server returned an invalid sign-in code.");
  });
  return `org.infraternal.auth://sign-in?state=${challenge}&code=${code}`;
}

/** Adding a key needs the same authenticated local unwrap, without retaining a DEK in the screen. */
export async function addSecondPasskey(userId: string): Promise<void> {
  await addPasskeyAfterTap(userId, false);
}

/**
 * Makes this person's passkey for the server's new address (D478 M2). The tap that unlocks the account key is the old
 * passkey, signing in on the new address through Related Origin Requests; the second tap creates the new passkey. The
 * browser keeps no account key between sign-ins, so the old passkey's tap cannot be skipped.
 * @param userId when known (a signed-in page), the person the passkey is for; absent on the sign-in card
 * @param device the device label of the sign-in the old passkey's tap makes
 */
export async function addMovePasskey(userId?: string, device = "Browser"): Promise<string> {
  return addPasskeyAfterTap(userId, true, device);
}

/**
 * The shared add-passkey flow: a `passkey.add` tap that unwraps the account key, then the new passkey wrapped with it.
 * Adding a passkey is a ceremony that opens the roster signer seed (D504, #926 P2-1): the old passkey's tap also answers
 * its signer input when this page is signed in (planned before the tap from the account's wraps), and the new passkey
 * is asked once more for its own, which is bound to its new credential ID.
 */
async function addPasskeyAfterTap(expectedUser: string | undefined, previous: boolean, device = "Browser"): Promise<string> {
  const plan = expectedUser && !previous
    ? await post<StoredWrap[]>("wraps", {}).then((stored) => signerPlan(expectedUser, Array.isArray(stored) ? stored : [])).catch(() => [])
    : [];
  return unlockWithPasskey(device, expectedUser, async (dek, signerSeed) => {
    const start = await post<AuthStart>("add-start", {});
    const startedFor = canonicalUuid(start.user_id, "passkey user id");
    if (expectedUser && startedFor !== expectedUser) throw new AuthError("Your signed-in account changed. Reload and try again.");
    const publicKey = creationOptions(start.options.publicKey);
    const input = prfInputFrom(publicKey);
    let prf: Uint8Array | undefined;
    try {
      const created = await navigator.credentials.create({ publicKey });
      if (!(created instanceof PublicKeyCredential)) throw new AuthError("Passkey registration was cancelled.");
      if (credentialOutputs(created).prf?.enabled !== true) throw new AuthError("This passkey cannot be used here. Choose another passkey.");
      prf = prfFrom(created) ?? await credentialPrf(created, publicKey.rp.id, input);
      const wrap = await wrapDek(prf, dek, startedFor, "passkey");
      await post("registration-finish", { ceremony: requiredString(start.ceremony, "registration ceremony"), proof: credentialProof(created), passkey_wrap: wrap });
      // The new passkey wraps the same roster signer seed under its own signer input. The passkey is already added, so a
      // failure here only costs this passkey its wrap.
      if (signerSeed) {
        await wrapSeedForPasskey(signerSeed, startedFor, base64url(copyBytes(created.rawId, "rawId")), publicKey.rp.id, [input])
          .catch(() => console.warn("ROSTER_SIGNER_REWRAP_FAILED"));
      }
    } finally { prf?.fill(0); input.fill(0); }
  }, { kind: "passkey.add" }, finishUnlock, previous, plan);
}

/** Runs passkey sign-in and unwraps the account data-encryption key for the browser session or a bound action. */
async function unlockWithPasskey(
  device: string,
  expectedUser?: string,
  /** Runs after activation with the account key and, in a `passkey.add` ceremony, a copy of the roster signer seed. */
  useKey?: (key: Uint8Array, signerSeed?: Uint8Array) => Promise<void>,
  action?: TapAction,
  completeUnlock = finishUnlock,
  /** Use a passkey made for the server's old address, through Related Origin Requests (D478). */
  previous = false,
  /** A `passkey.add` ceremony's signer inputs, planned before the tap ({@link signerPlan}). */
  plan: readonly SignerPlanEntry[] = [],
): Promise<string> {
  const start = await post<AuthStart>("login-start", {
    ...(expectedUser ? { user_id: expectedUser } : {}),
    ...(action ? { action } : {}),
    ...(previous ? { previous: true } : {}),
  });
  const publicKey = requestOptions(start.options.publicKey);
  // Adding a passkey is a ceremony that opens the roster signer seed (D504, #926 P2-1). Every other sign-in asks the
  // passkey only for the account key's input, so it can never open the seed.
  const ceremony = action?.kind === "passkey.add";
  const asked = ceremony ? askSignerInputs(publicKey, plan) : { options: publicKey, sent: [] };
  let prf: Uint8Array | undefined;
  let signerPrf: Uint8Array | undefined;
  let userId: string;
  let unlockedKey: Uint8Array | undefined;
  let roster: { base: CryptoKey | undefined; sealed: string | undefined } | undefined;
  let signer: CeremonySigner | undefined;
  let stored: StoredWrap[] = [];
  let admin = false;
  let accountSealed: string | undefined;

  try {
    const assertion = await navigator.credentials.get({ publicKey: asked.options });
    if (!(assertion instanceof PublicKeyCredential)) throw new AuthError("Passkey login was cancelled.");
    prf = prfFrom(assertion);
    if (ceremony) signerPrf = signerPrfFrom(assertion);
    const pending = await post<{ pending_transaction: string }>("login-finish", {
      ceremony: requiredString(start.ceremony, "login ceremony"),
      proof: credentialProof(assertion),
      device: device.slice(0, 128),
    });

    // Keep completion in this page call; shared cookies cannot identify which tab unwrapped.
    const transaction = requiredString(pending?.pending_transaction, "pending login transaction");
    let announced: SignedInAgain | undefined;
    try {
      const session = await post<AuthSession>("unlock-session", { pending_transaction: transaction });
      userId = canonicalUuid(session?.user_id, "session user id");
      admin = session.people_admin === true;
      if (expectedUser && userId !== expectedUser) throw new AuthError("Choose a passkey for the account you are adding to.");
      // Told before the new session is switched on, so a reconnect that lands in between already belongs to it (#706).
      if (session.session_incarnation) announceSignedInAgain(announced = { userId, incarnation: session.session_incarnation });
      stored = await post<StoredWrap[]>("wraps", {});
      const keyId = base64url(copyBytes(assertion.rawId, "rawId"));
      const entry = stored.find((entry) => entry.kind === "passkey" && entry.key_id === keyId);
      const envelope = entry?.wrap;
      if (!envelope) throw new AuthError("Could not load your account. Try again.");
      const first = decodeBase64url(requiredString(entry?.prf_input, "passkey input"));
      const requested = publicKey.extensions && (publicKey.extensions as CredentialOutputs).prf;
      const sent = requested ? prfInputFrom(publicKey) : undefined;
      try {
        // A server that asks this passkey for its signer input at sign-in would get the output that opens the seed:
        // refuse the sign-in when the input sent, or the one stored, is this passkey's signer salt or input (#926 r3).
        if (await signerInputAskedAtSignIn(stored, userId, keyId, [first, ...(sent ? [sent] : [])])) {
          throw new AuthError("Couldn't open your account. Try your passkey again.");
        }
        // Stored v1/v2 envelopes keep their input and require the local fallback.
        const matches = sent !== undefined && base64url(sent) === entry?.prf_input;
        if (!prf || !matches) {
          prf?.fill(0);
          prf = await credentialPrf(assertion, publicKey.rpId, first);
        }
      } finally { first.fill(0); sent?.fill(0); }
      unlockedKey = await unwrapDek(prf, envelope, userId, "passkey");
      if (unlockedKey.byteLength !== 32) throw new AuthError("Couldn't open your account. Try your passkey again.");
      // Only the HKDF base leaves the unwrapped key, here; it is used after activation succeeds, below.
      // Every browser's terminals check device keys against the roster (#893), so every sign-in hands its key over.
      roster = { base: await rosterKeyBase(unlockedKey), sealed: sealedRosterAnchor(stored) };
      if (ceremony) {
        signer = await ceremonySignerAtTap(userId, keyId, stored, plan, asked.sent, signerPrf, publicKey.rpId);
        signerPrf = undefined;
      }
      accountSealed = roster.sealed;
      if (!useKey) { unlockedKey.fill(0); unlockedKey = undefined; }
    } catch (error: unknown) {
      // Local unwrap failed before activation, so this page can retract immediately.
      if (announced) retractSignedInAgain(announced);
      try { await post("logout", { pending_transaction: transaction }); }
      catch { throw new AuthError("Sign-in didn't finish. Sign in again; this session can't open the terminal."); }
      throw error;
    }
    try {
      await completeUnlock(transaction);
    } catch (error) {
      // An unresolved reply can still be followed by a Welcome for this exact
      // incarnation. Keep the label until the connection sees the actual session.
      if (definiteUnlockRefusal(error)) {
        if (announced) retractSignedInAgain(announced);
        await post("logout", { pending_transaction: transaction }).catch(() => undefined);
      }
      throw error;
    }
    // The session is active now, so the roster pin may save to it; a sign-in that failed above kept nothing.
    if (roster?.base) keepRosterKey(roster.base, userId, roster.sealed);
    // A new seed's wrap can be saved only now; the ceremony's seed goes to `useKey` and is wiped right after.
    const ceremonySeed = signer ? await savedSigner(signer) : undefined;
    signer = undefined;
    checkRosterAnchor(userId, admin, accountSealed);
    try {
      if (useKey && unlockedKey) await useKey(unlockedKey, ceremonySeed);
    } finally { ceremonySeed?.fill(0); }
    return userId;
  } finally {
    prf?.fill(0);
    signerPrf?.fill(0);
    unlockedKey?.fill(0);
    signer?.seed.fill(0);
  }
}

/**
 * A roster signer seed a ceremony holds (#801 U5, Q5 (c)): opened from a passkey's wrap, or new,
 * with the wrap to save, when the account has none yet.
 */
interface CeremonySigner {
  /** The 64-byte seed; whoever takes this object wipes it. */
  seed: Uint8Array;
  /** The new seed's wrap for `roster-signer-save`; absent for a seed opened from a saved wrap. */
  wrap?: SignerWrap;
}

/**
 * One passkey a ceremony may ask for its signer PRF output (`roster-signer.ts`): its credential ID, the salt and
 * derived input, and its sealed wrap when it has one (none: the ceremony makes the account's first seed under it).
 */
interface SignerPlanEntry {
  keyId: string;
  salt: Uint8Array;
  input: Uint8Array;
  sealed?: Uint8Array;
}

/** The account-key ("vault") PRF inputs `stored` keeps for passkey `keyId`: what a signer input must never equal. */
function vaultInputsOf(stored: readonly StoredWrap[], keyId: string): Uint8Array[] {
  const input = stored.find((entry) => entry.kind === "passkey" && entry.key_id === keyId)?.prf_input;
  try { return typeof input === "string" ? [decodeBase64url(input)] : []; } catch { return []; }
}

/** The sealed bytes of one stored signer wrap, or `undefined` when it is malformed. */
function sealedSignerOf(entry: StoredWrap): Uint8Array | undefined {
  const sealed = (entry.wrap as { sealed?: unknown } | undefined)?.sealed;
  try { return typeof sealed === "string" ? decodeBase64url(sealed) : undefined; } catch { return undefined; }
}

/**
 * Which of `userId`'s passkeys a ceremony may ask, and with which signer input, from the account's `stored` wraps.
 * With saved signer wraps, only their passkeys, each with its wrap's salt; a wrap whose salt or input equals that
 * passkey's vault input is refused and left out (#926 r3). With none yet, every passkey, each with a fresh salt drawn
 * here: whichever the person picks makes the account's first seed. Public values only; never throws.
 */
async function signerPlan(userId: string, stored: readonly StoredWrap[]): Promise<SignerPlanEntry[]> {
  const wraps = stored.filter((entry) => entry.kind === SIGNER_KIND);
  const candidates = wraps.length > 0
    ? wraps.map((entry) => ({ keyId: entry.key_id, sealed: sealedSignerOf(entry) }))
    : stored.filter((entry) => entry.kind === "passkey").map((entry) => ({ keyId: entry.key_id, sealed: undefined }));
  const plan: SignerPlanEntry[] = [];
  for (const candidate of candidates) {
    try {
      if (wraps.length > 0 && !candidate.sealed) continue;
      const salt = candidate.sealed ? signerSaltOf(candidate.sealed) : newSignerSalt();
      const input = await signerPrfInput(salt, userId, candidate.keyId);
      if (collidesWithVaultInput(salt, input, vaultInputsOf(stored, candidate.keyId))) {
        console.warn("ROSTER_SIGNER_WRAP_REFUSED");
        continue;
      }
      plan.push({ keyId: candidate.keyId, salt, input, ...(candidate.sealed ? { sealed: candidate.sealed } : {}) });
    } catch { /* A malformed wrap or credential ID is left out. */ }
  }
  return plan;
}

/**
 * Whether a sign-in's account-key input (`vaultInputs`: the one sent and the one stored) is passkey `keyId`'s signer
 * salt or signer input: a server swapping them would get the seed's PRF output at a routine sign-in (#926 r3).
 */
async function signerInputAskedAtSignIn(stored: readonly StoredWrap[], userId: string, keyId: string, vaultInputs: readonly Uint8Array[]): Promise<boolean> {
  const wrap = stored.find((entry) => entry.kind === SIGNER_KIND && entry.key_id === keyId);
  const sealed = wrap ? sealedSignerOf(wrap) : undefined;
  if (!sealed) return false;
  try {
    const salt = signerSaltOf(sealed);
    return collidesWithVaultInput(salt, await signerPrfInput(salt, userId, keyId), vaultInputs);
  } catch { return false; }
}

/**
 * `options` for a `passkey.add` tap with each planned passkey's signer input added beside the account key's input
 * (`prf.evalByCredential`, `first` the server's input, `second` the signer's), for the planned passkeys the server
 * allows. `sent` names the plan entries asked. Unchanged when the server asked for no PRF or allows none of them.
 */
function askSignerInputs(options: PublicKeyCredentialRequestOptions, plan: readonly SignerPlanEntry[]): { options: PublicKeyCredentialRequestOptions; sent: readonly SignerPlanEntry[] } {
  const extensions = options.extensions as (AuthenticationExtensionsClientInputs & { prf?: { eval?: { first?: BufferSource } } }) | undefined;
  const first = extensions?.prf?.eval?.first;
  const allowed = new Set((options.allowCredentials ?? []).map((credential) => base64url(copyBytes(credential.id, "credential id"))));
  const sent = plan.filter((entry) => allowed.has(entry.keyId));
  if (!extensions || !first || sent.length === 0) return { options, sent: [] };
  const evalByCredential = Object.fromEntries(sent.map((entry) => [entry.keyId, { first, second: toArrayBuffer(entry.input) }]));
  return { options: { ...options, extensions: { ...extensions, prf: { ...extensions.prf, evalByCredential } } as AuthenticationExtensionsClientInputs }, sent };
}

/**
 * A `passkey.add` tap's signer seed, once the account's wraps are known: the planned input is used when it still
 * matches what the account holds for this passkey; otherwise the passkey is asked once more. `undefined` when another
 * passkey holds the seed and this one has no wrap (marked for the "use your other passkey" message), or when it fails.
 * Takes and wipes `signerPrf`. Saves nothing: a new seed's wrap is saved after activation. Never throws.
 */
async function ceremonySignerAtTap(
  userId: string, keyId: string, stored: readonly StoredWrap[], planned: readonly SignerPlanEntry[],
  sent: readonly SignerPlanEntry[], signerPrf: Uint8Array | undefined, rpId: string | undefined,
): Promise<CeremonySigner | undefined> {
  let prf = signerPrf;
  try {
    const hasWraps = stored.some((entry) => entry.kind === SIGNER_KIND);
    const mine = stored.some((entry) => entry.kind === SIGNER_KIND && entry.key_id === keyId);
    if (hasWraps && !mine) { markSignerOnOtherPasskey(userId); return undefined; }
    const now = (await signerPlan(userId, stored)).find((entry) => entry.keyId === keyId);
    if (!now) return undefined;
    // The tap answered the planned input; it counts only when the plan still names this wrap (or still no wrap at all).
    const asked = sent.find((entry) => entry.keyId === keyId && (planned.includes(entry)));
    const stillSame = asked !== undefined && (asked.sealed && now.sealed ? base64url(asked.sealed) === base64url(now.sealed) : !asked.sealed && !now.sealed);
    let entry = now;
    if (prf && asked && stillSame) entry = asked;
    else {
      prf?.fill(0);
      prf = (await askPlannedPrf([now], rpId))?.prf;
    }
    return prf ? await openOrMakeSigner(userId, entry, prf) : undefined;
  } catch {
    console.warn("ROSTER_SIGNER_UNAVAILABLE");
    return undefined;
  } finally {
    prf?.fill(0);
  }
}

/**
 * Ask the person to authenticate with one of the `plan`'s passkeys, for its signer PRF output (`evalByCredential`).
 * Calls the passkey before any await, so a click's activation reaches the prompt. Resolves with the passkey picked and
 * its output (the caller wipes it), or `undefined` when cancelled, unplanned or without an output.
 */
function askPlannedPrf(
  plan: readonly Pick<SignerPlanEntry, "keyId" | "input">[], rpId: string | undefined, signal?: AbortSignal, timeout?: number,
): Promise<{ keyId: string; prf: Uint8Array } | undefined> {
  if (plan.length === 0) return Promise.resolve(undefined);
  return navigator.credentials.get({
    ...(signal ? { signal } : {}),
    publicKey: {
      ...(timeout ? { timeout } : {}),
      challenge: toArrayBuffer(crypto.getRandomValues(new Uint8Array(32))),
      ...(rpId ? { rpId } : {}),
      allowCredentials: plan.map((entry) => ({ type: "public-key" as const, id: toArrayBuffer(decodeBase64url(entry.keyId)) })),
      userVerification: "required",
      extensions: { prf: { evalByCredential: Object.fromEntries(plan.map((entry) => [entry.keyId, { first: toArrayBuffer(entry.input) }])) } } as AuthenticationExtensionsClientInputs,
    },
  }).then((result) => {
    if (!(result instanceof PublicKeyCredential)) return undefined;
    const keyId = base64url(copyBytes(result.rawId, "rawId"));
    const prf = prfFrom(result);
    if (!prf) return undefined;
    if (!plan.some((entry) => entry.keyId === keyId)) { prf.fill(0); return undefined; }
    return { keyId, prf };
  });
}

/**
 * How long the passkey prompt right after making a passkey may take to settle before the page asks for one more press
 * instead, in milliseconds: 10 s. A browser that wants a fresh press for a prompt so soon after the last one may leave
 * it hanging rather than refuse it (iOS; orch 2026-12-12, r4 review P3-2). A person who sees the prompt answers it well
 * within this; one who never saw it gets "Continue" instead of a page that waits for good.
 */
export const RIGHT_AFTER_CREATE_LIMIT_MS = 10_000;

/** What {@link askRightAfterCreate} answers when the prompt needs a fresh press: refused, or still open at the limit. */
const NEEDS_PRESS = "needs-press";

/**
 * {@link askPlannedPrf} right after a passkey was made, with no fresh press of its own. The prompt is the first try; it
 * comes to {@link NEEDS_PRESS} when the browser refuses it (`NotAllowedError`) or it has not settled
 * {@link RIGHT_AFTER_CREATE_LIMIT_MS} after it started, which aborts it. An answer that arrives after that is wiped
 * unread, so the press that follows is the only one that opens anything. Any other failure is `undefined`.
 */
function askRightAfterCreate(
  plan: readonly Pick<SignerPlanEntry, "keyId" | "input">[], rpId: string | undefined,
): Promise<{ keyId: string; prf: Uint8Array } | undefined | typeof NEEDS_PRESS> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const hung = new Promise<typeof NEEDS_PRESS>((done) => {
    timer = setTimeout(() => { controller.abort(); done(NEEDS_PRESS); }, RIGHT_AFTER_CREATE_LIMIT_MS);
  });
  const asked = askPlannedPrf(plan, rpId, controller.signal).catch((error: unknown) =>
    error instanceof Error && error.name === "NotAllowedError" && !controller.signal.aborted ? NEEDS_PRESS : undefined);
  return Promise.race([asked, hung]).then((result) => {
    // Too late: the person is offered the press instead, so this answer opens nothing.
    if (result === NEEDS_PRESS) void asked.then((late) => { if (late && late !== NEEDS_PRESS) late.prf.fill(0); });
    return result;
  }).finally(() => { clearTimeout(timer); });
}

/**
 * A new signer wrap as `roster-signer-save` takes it: the passkey, the sealed seed, and the seed's public key
 * (base64url). The server refuses a wrap whose key differs from the account's stored one (JSIGNER r6 review P3-E).
 */
interface SignerWrap {
  key_id: string;
  sealed: string;
  signer_public: string;
}

/** The seed's public key, from the signer WASM; tests swap in a stand-in ({@link useSignerPublicKey}). */
let publicKeyOf = async (seed: Uint8Array): Promise<Uint8Array> =>
  (await onDemand(() => import("./roster-genesis.on-demand"))).signerPublicKey(seed);

/** Tests only (the unit suite has no signer WASM): derive the public key with `derive`; without one, the WASM again. */
export function useSignerPublicKey(derive?: (seed: Uint8Array) => Promise<Uint8Array>): void {
  publicKeyOf = derive ?? (async (seed) => (await onDemand(() => import("./roster-genesis.on-demand"))).signerPublicKey(seed));
}

/** Seal `seed` for passkey `keyId` under `prf` and return the wrap to save, with the seed's public key. */
async function signerWrapFor(prf: Uint8Array, seed: Uint8Array, userId: string, keyId: string, salt: Uint8Array): Promise<SignerWrap> {
  const sealed = base64url(await sealSignerSeed(prf, seed, userId, keyId, salt));
  return { key_id: keyId, sealed, signer_public: base64url(await publicKeyOf(seed)) };
}

/** Open `entry`'s wrap with its signer PRF output `prf`, or make the account's first seed under it. Never throws. */
async function openOrMakeSigner(userId: string, entry: SignerPlanEntry, prf: Uint8Array): Promise<CeremonySigner | undefined> {
  try {
    if (entry.sealed) return { seed: await openSignerSeed(prf, entry.sealed, userId, entry.keyId) };
    const seed = newSignerSeed();
    try {
      return { seed, wrap: await signerWrapFor(prf, seed, userId, entry.keyId, entry.salt) };
    } catch (error: unknown) {
      seed.fill(0);
      throw error;
    }
  } catch {
    console.warn("ROSTER_SIGNER_UNAVAILABLE");
    return undefined;
  }
}

/**
 * The seed of `signer` once its new wrap, if any, is saved; `undefined` (and wiped) when the save failed or another
 * device saved this passkey's wrap first (that seed is the person's, not this one). Needs an active session. Never throws.
 */
async function savedSigner(signer: CeremonySigner): Promise<Uint8Array | undefined> {
  if (!signer.wrap) return signer.seed;
  let saved = false;
  try {
    saved = (await post<{ saved?: unknown }>("roster-signer-save", signer.wrap))?.saved === true;
  } catch {
    console.warn("ROSTER_SIGNER_UNAVAILABLE");
  }
  if (saved) return signer.seed;
  signer.seed.fill(0);
  return undefined;
}

/**
 * Wrap `seed` for `userId`'s new passkey `keyId` under its own signer input, asking it once (its input is bound to its
 * credential ID, so it cannot be asked before it exists), and save the wrap. Rejects when it could not.
 */
async function wrapSeedForPasskey(seed: Uint8Array, userId: string, keyId: string, rpId: string | undefined, vaultInputs: readonly Uint8Array[]): Promise<void> {
  const salt = newSignerSalt();
  const input = await signerPrfInput(salt, userId, keyId);
  if (collidesWithVaultInput(salt, input, vaultInputs)) throw new Error("signer input collides");
  const answer = await askRightAfterCreate([{ keyId, input }], rpId);
  if (answer === NEEDS_PRESS) {
    // The browser wants a fresh press (r4 review P3-2): a copy of the seed waits for "Continue", at most
    // SETUP_CONTINUE_HOLD_MS, and is wiped however that ends; the caller wipes its own copy as before.
    const held = seed.slice();
    const setup = await rosterSetup();
    setup.offerContinueStep(
      (signal) => askPlannedPrf([{ keyId, input }], rpId, signal, setup.SETUP_CONTINUE_PROMPT_MS).then(async (pressed) => {
        if (!pressed) return;
        // A step aborted meanwhile (time up, sign-out, page hide) has had `held` wiped: never seal it, and never post
        // a save that could land under another session (r5 re-check P3-C).
        if (signal.aborted) { pressed.prf.fill(0); return; }
        await sealAndSaveSigner(held, pressed.prf, userId, keyId, salt, signal);
      }),
      () => { held.fill(0); },
    );
    return;
  }
  if (!answer) throw new Error("no signer output");
  await sealAndSaveSigner(seed, answer.prf, userId, keyId, salt);
}

/**
 * Seal `seed` for passkey `keyId` under its signer PRF output `prf` (wiped here) and save the wrap. Rejects when it
 * could not, or when `signal` aborted before the save left.
 */
async function sealAndSaveSigner(seed: Uint8Array, prf: Uint8Array, userId: string, keyId: string, salt: Uint8Array, signal?: AbortSignal): Promise<void> {
  try {
    const wrap = await signerWrapFor(prf, seed, userId, keyId, salt);
    // Checked again after the sealing await: a step aborted meanwhile saves nothing.
    signal?.throwIfAborted();
    await post("roster-signer-save", wrap, {}, signal);
  } finally {
    prf.fill(0);
  }
}

/**
 * Make the account's first seed in the owner's setup ceremony, wrapped for its new passkey `keyId` under that
 * passkey's signer input (asked once; bound to its credential ID, so not askable before it exists). The wrap is
 * saved later, once the account exists. `undefined` when the passkey gave no signer output; {@link NEEDS_PRESS} when
 * the browser wants a fresh press for the prompt (the setup line then offers "Continue"). Never throws.
 */
async function newSignerForPasskey(
  userId: string, keyId: string, rpId: string | undefined, vaultInputs: readonly Uint8Array[],
): Promise<CeremonySigner | undefined | typeof NEEDS_PRESS> {
  try {
    const salt = newSignerSalt();
    const input = await signerPrfInput(salt, userId, keyId);
    if (collidesWithVaultInput(salt, input, vaultInputs)) return undefined;
    const answer = await askRightAfterCreate([{ keyId, input }], rpId);
    if (answer === NEEDS_PRESS || !answer) return answer;
    try {
      return await openOrMakeSigner(userId, { keyId, salt, input }, answer.prf);
    } finally {
      answer.prf.fill(0);
    }
  } catch {
    console.warn("ROSTER_SIGNER_UNAVAILABLE");
    return undefined;
  }
}

/** What an owner setup ceremony needs to ask again later (orch Q1, Q2): the account's wraps, its RP ID and anchor key. */
interface OwnerSetup {
  /** The HKDF base of the account key, so the new anchor can be sealed for the account. */
  base: CryptoKey | undefined;
  /** The RP ID the passkeys belong to; absent for the page's own. */
  rpId: string | undefined;
  /**
   * The account's wraps, for the plan of passkeys and signer inputs. Only wraps the server holds: fetched from it
   * (`wraps`) or confirmed by its answer to `roster-signer-save`. A wrap made on this page whose save failed is never
   * listed, so no ceremony opens a seed the server does not store and signs a genesis with it (r4 review P2-1).
   */
  stored: readonly StoredWrap[];
  /**
   * Whether `stored` was just fetched from the server (`wraps`). When it was not and lists no signer wrap (the owner's
   * new account, whose first save failed or whose prompt needed a press), the ceremony asks the server first: a save
   * the server kept but whose answer was lost is then opened, not replaced (r5 re-check P3-A).
   */
  fromServer?: boolean;
}

/**
 * The account's wraps as the server holds them now, or `undefined` when it could not say. Needs a session: a session the
 * server no longer accepts (401) or a caller it refuses (403) is not "could not say", so those reject with their
 * {@link AuthError}, and the caller ends on them instead of reading an empty plan (#801).
 */
async function serverWraps(signal?: AbortSignal): Promise<StoredWrap[] | undefined> {
  try {
    const stored = await post<unknown>("wraps", {}, {}, signal);
    return Array.isArray(stored) ? stored as StoredWrap[] : undefined;
  } catch (error: unknown) {
    if (error instanceof AuthError && (error.status === 401 || error.status === 403)) throw error;
    return undefined;
  }
}

/** `wrap` as the account's stored signer wrap, once the server confirmed saving it. */
function confirmedSignerWrap(wrap: SignerWrap): StoredWrap {
  return { kind: SIGNER_KIND, key_id: wrap.key_id, wrap: { sealed: wrap.sealed, signer_public: wrap.signer_public } as unknown as Wrap };
}

/**
 * Build the owner's setup ceremony (orch Q1, Q2; `roster-setup.ts`): its passkeys and signer inputs are planned now,
 * so the ceremony asks the passkey straight from the click. The ceremony opens the seed (or makes the first one and
 * saves its wrap), and returns the signing window, which holds the seed until the window ends. A new seed signs only
 * once the server confirmed its wrap (`savedSigner`); the confirmed wrap then replaces the plan, so a later "Finish
 * setup" opens that seed instead of making another (r4 review P2-1).
 *
 * The account has one seed, whichever passkey made it (r5 re-check P3-A, P3-B). A save the server kept but whose answer
 * was lost would otherwise leave the plan stale: every press would make a seed the server refuses (one passkey), or a
 * press with another passkey would save a second seed and bind the genesis to it (two). So the plan is drawn from the
 * server's own `wraps` whenever it may be stale: when the ceremony is built from wraps the server was not just asked
 * for, before a press makes a new seed, and after any save that did not go through. A press that finds the server now
 * holds a signer wrap makes nothing; the plan then names that wrap, and the next press opens it. The prompt answers only
 * the input planned before the press, so the stored wrap cannot be opened in the same press.
 */
async function setupCeremony(userId: string, owner: OwnerSetup): Promise<SetupCeremony> {
  const setup = await rosterSetup();
  let stored = owner.stored;
  const hasSignerWrap = (wraps: readonly StoredWrap[]) => wraps.some((wrap) => wrap.kind === SIGNER_KIND);
  if (!owner.fromServer && !hasSignerWrap(stored)) stored = (await serverWraps()) ?? stored;
  let plan = await signerPlan(userId, stored);
  /** Draw the plan again from the server's wraps; keeps the old plan when the server cannot say. */
  const replan = async (): Promise<readonly StoredWrap[] | undefined> => {
    const fresh = await serverWraps();
    if (fresh) { stored = fresh; plan = await signerPlan(userId, stored); }
    return fresh;
  };
  return () => askPlannedPrf(plan, owner.rpId).then(async (answer) => {
    if (!answer) return undefined;
    try {
      const entry = plan.find((planned) => planned.keyId === answer.keyId);
      if (entry && !entry.sealed) {
        // About to make the account's seed: only when the server confirms it holds none yet.
        const fresh = await replan();
        // Each cause is said on the line and logged on its own line, with the reason only (r6 P3-F).
        if (!fresh) {
          console.info("ROSTER_SETUP_WRAPS_UNREACHABLE");
          setup.noteSetupPress(setup.SETUP_UNREACHABLE);
          return undefined;
        }
        if (hasSignerWrap(fresh)) {
          console.info("ROSTER_SETUP_SEED_ALREADY_SAVED");
          setup.noteSetupPress(setup.SETUP_PRESS_AGAIN);
          return undefined;
        }
      }
      const signer = entry ? await openOrMakeSigner(userId, entry, answer.prf) : undefined;
      const made = signer?.wrap;
      const seed = signer ? await savedSigner(signer) : undefined;
      if (!seed) {
        // The save failed or was refused: the server may hold a wrap after all; the next press plans from what it holds.
        if (made) await replan();
        return undefined;
      }
      if (made) {
        stored = [...stored, confirmedSignerWrap(made)];
        plan = await signerPlan(userId, stored);
      }
      return genesisRun(userId, seed, owner.base, setup.genesisOutcome);
    } finally {
      answer.prf.fill(0);
    }
  }).catch(() => {
    console.warn("ROSTER_SETUP_CEREMONY_FAILED");
    return undefined;
  });
}

/**
 * One setup window's signing (`roster-setup.ts` `SetupRun`): each attempt signs the genesis with a fresh copy of
 * `opened` and wipes the copy; `release` wipes `opened` itself, after which every attempt answers `stop`. Takes
 * ownership of `opened`.
 */
function genesisRun(userId: string, opened: Uint8Array, base: CryptoKey | undefined, outcome: (result: string) => SetupOutcome): SetupRun {
  let seed: Uint8Array | undefined = opened;
  return {
    async attempt(signal: AbortSignal): Promise<SetupOutcome> {
      if (!seed) return "stop";
      const copy = seed.slice();
      // The window ending aborts the attempt; its copy goes at once, not when the attempt's requests settle (r4 P3-1).
      const wipe = (): void => { copy.fill(0); };
      signal.addEventListener("abort", wipe, { once: true });
      try {
        const genesis = await onDemand(() => import("./roster-genesis.on-demand"));
        const result = await genesis.makeRosterGenesis({ userId, seed: copy, base, ordered: orderedWithSignIn, signal });
        console.info("ROSTER_GENESIS", result);
        return outcome(result);
      } catch (error: unknown) {
        return failedAttempt(userId, error);
      } finally {
        signal.removeEventListener("abort", wipe);
        copy.fill(0);
      }
    },
    release(): void {
      seed?.fill(0);
      seed = undefined;
    },
  };
}

/**
 * What a failed genesis attempt comes to (review P3-3). Only what a later attempt can get past is retried: the
 * server or network unreachable (including a module or WebAssembly fetch that failed, a `TypeError`), a 5xx (the
 * server or its host still starting, K1) and 429. The K1 gate's own 503 (`server_host_silent`: the server's own
 * infraternal agent isn't answering yet) is retried too, as `silent`, so the setup line can say what it waits for
 * after a few of them in a row (`roster-setup.ts` SETUP_HOST_SILENT). A server that finished another roster than the
 * one signed is a security answer, not a hiccup: it flags the D498 question for the session and stops. Anything else
 * (signed out, refused, an offer the signer refuses) stops too. Exported for its unit test.
 */
export function failedAttempt(userId: string, error: unknown): SetupOutcome {
  if (error instanceof Error && error.name === "RosterMismatchError") {
    console.warn("ROSTER_GENESIS_MISMATCH");
    markRosterAnchorMissing(userId);
    return "stop";
  }
  const status = error instanceof AuthError ? error.status : undefined;
  console.warn("ROSTER_GENESIS_FAILED", status ?? "");
  if (error instanceof UnreachableError || error instanceof TypeError) return "retry";
  if (status !== undefined && status >= 500 && error instanceof AuthError && error.code === "server_host_silent") return "silent";
  if (status !== undefined && (status >= 500 || status === 429)) return "retry";
  return "stop";
}

/**
 * Run `step` in order with the roster hand-over and resolve with its result: a roster check that
 * starts later waits for it. The genesis orders only its final adoption of the anchor this way,
 * so the hand-over never waits on a server round trip, a retry wait or WebAssembly (review P2-5).
 */
function orderedWithSignIn<T>(step: () => Promise<T>): Promise<T> {
  const run = rosterSignIn.then(step);
  rosterSignIn = run.then(() => undefined, () => undefined);
  return run;
}

/** The owner's setup started on this page ({@link startOwnerSetup}); settled when there is none. */
let ownerGenesis: Promise<void> = Promise.resolve();

/** Settles once the owner's setup started on this page has finished, given up or failed (tests wait on it). */
export function ownerGenesisSettled(): Promise<void> {
  return ownerGenesis;
}

/**
 * The owner's new account page: save the seed made in this setup ceremony and start the setup window with it
 * (`roster-setup.ts`: capped backoff, the line on screen, "Finish setup" once it gives up; orch Q1). Only an owner
 * setup ceremony signs a genesis (review P2-3, narrowed; D501 18:41 amendment). Without a seed (the passkey gave no
 * signer output, or its wrap was not saved), the line offers "Finish setup" at once; when the prompt for it needed a
 * fresh press (`needsPress`), "Continue" (r4 review P3-2). Takes ownership of `signer`.
 *
 * `tokenLife` is the seconds the setup token had left when the server kept the owner pending (D26 amended 2026-12-12):
 * the window is then bound to the token (`bindSetupToken`) and the result says how the setup ended, `done` or
 * `expired`. Without it (no pending setup) the result is `undefined` at once. Never rejects; a setup module that could
 * not load counts as `expired`, since nothing could finish the setup.
 */
function startOwnerSetup(
  userId: string,
  signer: CeremonySigner | undefined,
  owner: OwnerSetup,
  needsPress = false,
  tokenLife?: number,
): Promise<SetupResult | undefined> {
  // The result travels boxed: a bare promise would be adopted, holding the hand-over chain until the setup ends, while
  // the genesis orders its own adoption behind that chain (orderedWithSignIn).
  const bound = rosterSignIn.then(async (): Promise<{ result?: Promise<SetupResult> }> => {
    const made = signer?.wrap;
    let seed = signer ? await savedSigner(signer) : undefined;
    // The ceremony's plan lists the new wrap only once the server confirmed it (r4 review P2-1): after a failed save,
    // "Finish setup" makes and saves a fresh seed before it signs anything.
    const confirmed: OwnerSetup = seed && made ? { ...owner, stored: [...owner.stored, confirmedSignerWrap(made)] } : owner;
    try {
      const setup = await rosterSetup();
      // The page's deadline starts here, a save round trip after the server's, so it ends a little late; a press in that
      // gap is refused by the server (Denied ends the setup as expired), so it fails closed (JSETUP review P3-4).
      const result = tokenLife === undefined ? undefined : setup.bindSetupToken(tokenLife * 1000);
      ownerGenesis = (async () => {
        try {
          const ceremony = await setupCeremony(userId, confirmed);
          if (!seed && needsPress) { setup.offerSetupContinue(ceremony); return; }
          if (!seed) { setup.offerSetupFinish(ceremony); return; }
          const run = genesisRun(userId, seed, owner.base, setup.genesisOutcome);
          seed = undefined;
          await setup.finishRosterSetup(run, ceremony);
        } finally {
          seed?.fill(0);
        }
      })().catch(() => undefined);
      return result ? { result } : {};
    } catch (error: unknown) {
      seed?.fill(0);
      throw error;
    }
  });
  rosterSignIn = bound.then(() => undefined, () => undefined);
  const unbound = tokenLife === undefined ? undefined : "expired";
  return bound.then(({ result }) => result ?? unbound, () => unbound);
}

/**
 * The seconds the setup token has left, from the registration's answer, when the server kept the new owner pending
 * (`setup_pending`; D26 amended 2026-12-12); `undefined` when the setup was not left pending. Exported for its unit test.
 */
export function setupTokenLife(answer: unknown): number | undefined {
  if (typeof answer !== "object" || answer === null) return undefined;
  const { setup_pending: pending, setup_expires_in: left } = answer as Record<string, unknown>;
  if (pending !== true) return undefined;
  return typeof left === "number" && Number.isFinite(left) && left > 0 ? left : 0;
}

/**
 * The unfinished-setup state (`roster-setup.ts`), loaded on first use: only the owner's new account
 * page and a sign-in that finds no anchor need it, so it stays out of the sign-in path.
 */
let setupLoaded: Promise<typeof import("./roster-setup")> | undefined;

/** The setup module once loaded, so a click can run its ceremony without an await first ({@link pressOwnerSetup}). */
let setupModule: typeof import("./roster-setup") | undefined;

/** Load {@link setupLoaded} once. */
function rosterSetup(): Promise<typeof import("./roster-setup")> {
  return setupLoaded ??= onDemand(() => import("./roster-setup")).then((loaded) => { setupModule = loaded; return loaded; });
}

/**
 * Follow the owner's setup line from the setup card while it waits for the genesis (D26 amended 2026-12-12): `listener`
 * gets the line's words and its action label (`undefined` for no line) now and on every change. Returns the call that
 * stops it. The card draws the line in place of the toast, since the signed-in page cannot open before the setup ends.
 */
export async function watchOwnerSetup(listener: (line: { message: string; action?: string } | undefined) => void): Promise<() => void> {
  const setup = await rosterSetup();
  return setup.watchRosterSetup((phase) => { listener(setup.setupLine(phase)); });
}

/**
 * The setup card's press of the line's action ("Finish setup" or "Continue"). Runs the ceremony from the click itself,
 * so its passkey prompt keeps the person's activation; does nothing until the setup module has loaded (it has, once a
 * line with an action is on screen).
 */
export function pressOwnerSetup(): void {
  void setupModule?.runSetupCeremony();
}

/** Whether the server has a roster at all: one roster page answers `available` (read only). */
async function serverHasRoster(): Promise<boolean> {
  const page = await post<{ available?: unknown }>("roster", {});
  return page?.available === true;
}

/**
 * After an active sign-in, once the account's sealed anchor is handed over: settle a genesis this
 * browser signed but never heard back about (beside the hand-over; its adoption is ordered), or,
 * for an admin whose browser and account trust no roster at all, flag the D498 question. A resume
 * that drops its pending anchor leaves the same admin with no anchor, so it flags too (review
 * P3-F). Signs nothing and never starts a genesis: only the setup ceremony signs one (orch ruling
 * 2026-12-12). Never rejects.
 */
function checkRosterAnchor(userId: string, admin: boolean, sealed: string | undefined): void {
  rosterSignIn = rosterSignIn
    .then(async () => {
      const roster = await onDemand(() => import("./roster-anchor.on-demand"));
      if (await roster.localAnchor()) return;
      if (await roster.pendingGenesis()) {
        void onDemand(() => import("./roster-genesis.on-demand"))
          .then((genesis) => genesis.resumePendingGenesis({ ordered: orderedWithSignIn }))
          .then((result) => {
            console.info("ROSTER_GENESIS_RESUMED", result);
            if (result === "dropped" && admin && !sealed) anchorMissing(userId);
          })
          .catch(() => { console.warn("ROSTER_GENESIS_RESUME_FAILED"); });
        return;
      }
      if (admin && !sealed) anchorMissing(userId);
    })
    .catch(() => undefined);
}

/**
 * Flag the D498 question for `userId`'s session (`markRosterAnchorMissing`) and, when the server
 * has no roster at all, show the unfinished-setup line (`roster-setup.ts`). A setup now finishes
 * only with its genesis (D26 amended 2026-12-12), so this is a server whose roster was reset. This
 * sign-in signs nothing, and the line offers no action, the owner's included: only the setup
 * ceremony signs a genesis (orch ruling 2026-12-12).
 */
function anchorMissing(userId: string): void {
  markRosterAnchorMissing(userId);
  void (async () => {
    const setup = await rosterSetup();
    await setup.noteUnfinishedSetup(serverHasRoster);
  })().catch(() => undefined);
}

/**
 * The last sign-in's hand-over to the roster pin, settled once its anchor is in place (never
 * rejects). The roster check waits for it, so a mesh open right after sign-in sees the account's
 * anchor instead of racing it.
 */
let rosterSignIn: Promise<void> = Promise.resolve();

/** Settles when the last sign-in (or sign-out) finished updating the roster pin's keys and anchor. */
export function rosterSignInSettled(): Promise<void> {
  return rosterSignIn;
}

/**
 * A non-extractable HKDF base from the unwrapped account key, for the roster pin's sealing key
 * (D449, #580 JPIN). The account key itself never leaves sign-in: the caller zeroes it right
 * after. `undefined` when HKDF is unavailable; the roster pin then keeps this browser's saved copy.
 */
async function rosterKeyBase(accountKey: Uint8Array): Promise<CryptoKey | undefined> {
  try {
    return await crypto.subtle.importKey("raw", toArrayBuffer(accountKey), "HKDF", false, ["deriveKey"]);
  } catch {
    return undefined;
  }
}

/** The account's sealed roster anchor from the `wraps` answer (`roster_anchor`), if it has one. */
function sealedRosterAnchor(stored: StoredWrap[]): string | undefined {
  const sealed = (stored.find((entry) => entry.kind === "roster_anchor")?.wrap as { sealed?: unknown } | undefined)?.sealed;
  return typeof sealed === "string" ? sealed : undefined;
}

/**
 * Hand the roster pin its sealing key once sign-in has succeeded (#580 JPIN review P1.2). Runs
 * only after the session is active, so the pin's save to the account is never refused as coming
 * from a pending session, and a failed sign-in stores nothing. It does not delay sign-in; the
 * roster check waits for it through {@link rosterSignInSettled}.
 */
function keepRosterKey(base: CryptoKey, userId: string, sealed: string | undefined): void {
  rosterSignIn = rosterSignIn
    .then(() => onDemand(() => import("./roster-anchor.on-demand")))
    .then((roster) => roster.rememberRosterKey(base, userId, sealed))
    .catch(() => undefined);
}

/** Resolve a lost reply by completing the same cookie-bound transaction once more. */
async function finishUnlock(transaction: string): Promise<void> {
  const payload = { pending_transaction: transaction };
  try {
    await post("unlock-finish", payload);
  } catch (error) {
    if (definiteUnlockRefusal(error)) throw error;
    await post("unlock-finish", payload);
  }
}

/** A rejected request had an HTTP reply that rules out activation by that request. */
function definiteUnlockRefusal(error: unknown): boolean {
  return error instanceof AuthError && error.status !== undefined && error.status < 500 && error.status !== 429;
}

declare global {
  interface Window {
    /** One-shot `/auth/status` and `/auth/session` fetches started by `index.html` while `main.js` downloads (#573). */
    __earlyAuth?: { status?: Promise<Response>; session?: Promise<Response> };
  }
}

/**
 * Claims an early auth fetch started by `index.html` for `/auth/status` or `/auth/session`, if one is waiting.
 * Deletes the slot immediately so retries, refreshes and foreground session checks always make a fresh request.
 * @param action the `/auth/<action>` endpoint name
 * @param body the JSON request payload; only empty `{}` requests match the early fetch
 * @param headers extra request headers; any custom header bypasses the early fetch
 */
function takeEarlyAuth(action: string, body: unknown, headers: Readonly<Record<string, string>>): Promise<Response> | undefined {
  if (typeof window === "undefined" || !window.__earlyAuth) return undefined;
  if (action !== "status" && action !== "session") return undefined;
  if (Object.keys(headers).length > 0 || typeof body !== "object" || body === null || Object.keys(body).length > 0) return undefined;
  const early = window.__earlyAuth[action];
  delete window.__earlyAuth[action];
  return early;
}

/**
 * The approval calls, which never follow a redirect (#801): the auth API answers on this origin and has no
 * reason to send one, and a redirect would carry the request's code and the approval's ceremony somewhere the page did
 * not choose. A redirect fails the call as unreachable instead.
 */
const NO_REDIRECT_ACTIONS: ReadonlySet<string> = new Set([
  "device-inspect", "device-approve-start", "device-approve-finish", "link-propose", "link-status", "roster", "wraps",
]);

/**
 * The server's plain reason when someone tries to remove or forget the infraternal agent on your server (#901). A
 * removal approval that was already open when the device was marked answers its passkey tap with this, not a sign-in
 * error; the device list's removal steps say the same sentence.
 */
export const SERVER_AGENT_REMOVAL = "This is the infraternal agent on your server, so it can't be removed.";

/** Sends a same-origin JSON POST to `/auth/<action>`, reusing an early startup fetch when available. */
export async function post<Result = unknown>(action: string, body: unknown, headers: Readonly<Record<string, string>> = {}, signal?: AbortSignal): Promise<Result> {
  let response: Response;
  try {
    response = await (takeEarlyAuth(action, body, headers) ?? fetch(`/auth/${action}`, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
      ...(NO_REDIRECT_ACTIONS.has(action) ? { redirect: "error" as const } : {}),
      ...(signal ? { signal } : {}),
    }));
  } catch {
    throw new UnreachableError();
  }
  if (!response.ok) {
    if (action.startsWith("people-") || action === "registration-finish" || action === "login-start" || action === "login-finish"
      || action === "roster-genesis-start") {
      const answer = await response.json().catch(() => undefined) as { code?: unknown } | undefined;
      if (typeof answer?.code === "string" && Object.hasOwn(PEOPLE_ERROR_MESSAGES, answer.code)) {
        const code = answer.code as keyof typeof PEOPLE_ERROR_MESSAGES;
        throw new AuthError(PEOPLE_ERROR_MESSAGES[code], response.status, undefined, code);
      }
    }
    if (action === "action-approve-finish" && response.status === 409) {
      const answer = await response.json().catch(() => undefined) as { code?: unknown } | undefined;
      if (answer?.code === "server_agent") throw new AuthError(SERVER_AGENT_REMOVAL, 409, undefined, "server_agent");
    }
    const message = response.status >= 500 ? "Server error while completing sign-in. Wait a moment and try again."
      : response.status === 429 ? "Too many attempts. Wait a minute and try again."
      : action === "setup-check" && response.status === 401 ? "That token doesn't match. Run the command shown on the setup screen."
      : action === "setup-start" && response.status === 401 ? "The setup token is invalid or expired. Get the current token from the server."
      : action === "setup-start" && response.status === 409 ? "That username is already in use. Choose another username."
      : action === "setup-start" && response.status === 400 ? "Choose a username that is not reserved by the system."
      : action === "login-finish" ? "This passkey didn't match your account. Try your registered passkey."
      : "Couldn't complete sign-in. Check your passkey or reload the page.";
    throw new AuthError(message, response.status,
      response.status === 429 ? authRetryAt(response.headers.get("Retry-After")) : undefined);
  }
  if (response.status === 204) return undefined as Result;
  try {
    return (await response.json()) as Result;
  } catch {
    throw new AuthError("Received an invalid response from the server. Reload the page or update the server.");
  }
}

function creationOptions(value: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const options = normalizePublicKey(value, true);
  const extensions = record(options.extensions, "registration extensions");
  options.extensions = { ...extensions, credProps: true };
  return options as unknown as PublicKeyCredentialCreationOptions;
}

/** Decodes server-issued options for a browser passkey assertion. */
export function requestOptions(value: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  return normalizePublicKey(value, false) as unknown as PublicKeyCredentialRequestOptions;
}

function normalizePublicKey(value: Record<string, unknown>, isRegistration: boolean): Record<string, unknown> {
  const options = structuredClone(value);
  options.challenge = decodeBase64url(requiredString(options.challenge, "WebAuthn challenge"));
  if (isRegistration) {
    const user = record(options.user, "WebAuthn user");
    user.id = decodeBase64url(requiredString(user.id, "WebAuthn user id"));
  }
  for (const field of ["allowCredentials", "excludeCredentials"]) {
    const credentials = options[field];
    if (Array.isArray(credentials)) {
      options[field] = credentials.map((credential) => {
        const item = record(credential, "WebAuthn credential");
        return { ...item, id: decodeBase64url(requiredString(item.id, "WebAuthn credential id")) };
      });
    }
  }
  if (!options.extensions || !record(options.extensions, "WebAuthn extensions").prf) return options;
  const extensions = record(options.extensions, "WebAuthn extensions");
  const prf = record(extensions.prf, "WebAuthn PRF extension");
  const evaluation = record(prf.eval, "WebAuthn PRF input");
  evaluation.first = decodeBase64url(requiredString(evaluation.first, "WebAuthn PRF input"));
  options.extensions = { ...extensions, prf: { ...prf, eval: evaluation } };
  return options;
}

/** The PRF input the server put in a passkey request, as bytes. Throws a sign-in error when there is none, because the account cannot be opened without it. */
function prfInputFrom(options: PublicKeyCredentialCreationOptions | PublicKeyCredentialRequestOptions): Uint8Array {
  const extensions = options.extensions as (AuthenticationExtensionsClientInputs & {
    prf?: { eval?: { first?: BufferSource } };
  }) | undefined;
  const first = extensions?.prf?.eval?.first;
  if (!first) throw new AuthError("Could not finish signing in. Try again.");
  return first instanceof ArrayBuffer
    ? new Uint8Array(first)
    : new Uint8Array(first.buffer, first.byteOffset, first.byteLength);
}

/** Asks one passkey a second time for its PRF output on `first`, for when the first prompt gave none: some authenticators answer PRF only on a sign-in, not at creation, and a sign-in may not have asked this credential. Throws a person-facing error when it still gives none. */
async function credentialPrf(
  credential: PublicKeyCredential,
  rpId: string | undefined,
  first: Uint8Array,
): Promise<Uint8Array> {
  const result = await navigator.credentials.get({
    publicKey: {
      challenge: toArrayBuffer(crypto.getRandomValues(new Uint8Array(32))),
      ...(rpId ? { rpId } : {}),
      allowCredentials: [{ type: "public-key", id: toArrayBuffer(copyBytes(credential.rawId, "rawId")) }],
      userVerification: "required",
      extensions: { prf: { eval: { first: toArrayBuffer(first) } } } as AuthenticationExtensionsClientInputs,
    },
  });
  if (!(result instanceof PublicKeyCredential)) throw new AuthError("The passkey prompt was cancelled.");
  const prf = prfFrom(result);
  if (!prf) {
    binaryDiagnostic(undefined, "prf.first");
    throw new AuthError("This passkey could not open your account. Try again or choose another passkey.");
  }
  return prf;
}

/** The client extension results of a passkey answer (its PRF outputs among them). */
function credentialOutputs(credential: PublicKeyCredential): CredentialOutputs {
  return credential.getClientExtensionResults() as CredentialOutputs;
}

/**
 * The 32-byte signer PRF output (`results.second`) of a `passkey.add` tap that asked for it, or `undefined`. A
 * wrong-length output is wiped and counts as none; the bytes are never logged. Callers zero it.
 */
function signerPrfFrom(credential: PublicKeyCredential): Uint8Array | undefined {
  const second = credentialOutputs(credential).prf?.results?.second;
  if (second === undefined) return undefined;
  let bytes: Uint8Array;
  try { bytes = copyBytes(second, "prf.second"); } catch { binaryDiagnostic(second, "prf.second"); return undefined; }
  if (bytes.byteLength === 32) return bytes;
  bytes.fill(0);
  binaryDiagnostic(second, "prf.second");
  return undefined;
}

/** The 32-byte PRF output of a passkey answer, or `undefined` when it gave none. A wrong-length output is zeroed and reported as a sign-in error; the bytes are never logged. Callers zero it. */
export function prfFrom(credential: PublicKeyCredential): Uint8Array | undefined {
  const outputs = credentialOutputs(credential).prf?.results;
  const first = outputs?.first;
  let result: Uint8Array | undefined;
  try {
    const second = outputs?.second;
    if (second !== undefined) {
      const bytes = copyBytes(second, "prf.second");
      const length = bytes.byteLength;
      bytes.fill(0);
      if (length !== 32) {
        binaryDiagnostic(second, "prf.second");
        throw new AuthError("Your passkey could not open your account. Try again.");
      }
    }
    if (first === undefined) return undefined;
    result = copyBytes(first, "prf.first");
    if (result.byteLength !== 32) throw new Error("invalid PRF length");
    return result;
  } catch (error: unknown) {
    result?.fill(0);
    if (!(error instanceof AuthError)) binaryDiagnostic(first, "prf.first");
    throw new AuthError("Your passkey could not open your account. Try again.");
  }
}

/** Serializes a browser credential for the auth endpoint that issued its challenge. */
export function credentialProof(credential: PublicKeyCredential): Record<string, unknown> {
  const response = credential.response;
  const fields: Record<string, string | string[] | null> = {
    clientDataJSON: base64url(copyBytes(response.clientDataJSON, "clientDataJSON")),
  };
  if (response instanceof AuthenticatorAttestationResponse) {
    fields.attestationObject = base64url(copyBytes(response.attestationObject, "attestationObject"));
    fields.transports = response.getTransports();
  } else if (response instanceof AuthenticatorAssertionResponse) {
    fields.authenticatorData = base64url(copyBytes(response.authenticatorData, "authenticatorData"));
    fields.signature = base64url(copyBytes(response.signature, "signature"));
    fields.userHandle = response.userHandle === null ? null : base64url(copyBytes(response.userHandle, "userHandle"));
  } else {
    throw new AuthError("This browser could not use your passkey. Try another browser.");
  }

  // PRF output is local key material. Remove the whole extension before serialization.
  const extensions = { ...credentialOutputs(credential) };
  delete extensions.prf;
  return {
    id: credential.id,
    rawId: base64url(copyBytes(credential.rawId, "rawId")),
    type: credential.type,
    response: fields,
    extensions,
  };
}

/** Creates recovery words locally; neither entropy nor the mnemonic reaches enrollment. */
async function generateRecoveryWords(): Promise<string> {
  const { entropyToMnemonic, wordlist } = await onDemand(() => import("./bip39.on-demand"));
  const entropy = crypto.getRandomValues(new Uint8Array(32));
  try { return entropyToMnemonic(entropy, wordlist); }
  finally { entropy.fill(0); }
}

/** Independent HKDF siblings: only verifier is transmitted; wrap always stays local [D151]. */
async function recoverySecrets(words: string): Promise<{ verifier: string; wrap: Uint8Array }> {
  const { mnemonicToEntropy, wordlist } = await onDemand(() => import("./bip39.on-demand"));
  const entropy = mnemonicToEntropy(words, wordlist);
  let authBytes: Uint8Array | undefined;
  try {
    if (entropy.byteLength !== 32) throw new AuthError("Enter all 24 recovery words.");
    const material = await crypto.subtle.importKey("raw", toArrayBuffer(entropy), "HKDF", false, ["deriveBits"]);
    const derive = async (kind: string): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.deriveBits({
      name: "HKDF", hash: "SHA-256", salt: new ArrayBuffer(0), info: toArrayBuffer(encoder.encode(`infraternal/recovery/${kind}/v2`)),
    }, material, 256));
    authBytes = await derive("auth");
    const wrap = await derive("wrap");
    return { verifier: base64url(authBytes), wrap };
  } finally { entropy.fill(0); authBytes?.fill(0); }
}

/** Stored metadata determines derivation; old envelopes are never silently relabeled. */
async function unwrapRecoveryDek(words: string, wrap: Wrap, userId: string, version: number): Promise<Uint8Array> {
  if (version !== 1 && version !== 2) throw new AuthError("This recovery key was made by a newer version of infraternal. Update this app and try again.");
  const material = version === 1
    ? await onDemand(() => import("./bip39.on-demand")).then(({ mnemonicToEntropy, wordlist }) => mnemonicToEntropy(words, wordlist))
    : (await recoverySecrets(words)).wrap;
  try { return await unwrapDek(material, wrap, userId, "recovery"); }
  finally { material.fill(0); }
}

async function wrapDek(ikm: Uint8Array, dek: Uint8Array, userId: string, kind: "passkey" | "recovery"): Promise<Wrap> {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aad = encoder.encode(`${KEY_CONTEXT}|${userId}|${kind}`);
  const key = await deriveWrappingKey(ikm, salt, aad);
  const ciphertext = await crypto.subtle.encrypt({
    name: "AES-GCM",
    iv: toArrayBuffer(nonce),
    additionalData: toArrayBuffer(aad),
    tagLength: 128,
  }, key, toArrayBuffer(dek));
  return { salt: base64url(salt), nonce: base64url(nonce), ciphertext: base64url(new Uint8Array(ciphertext)) };
}

/** Opens the account's data key from one stored wrap with the key material of a passkey or the recovery words. The wrap is bound to the user and the kind, so a wrap cannot be used for another account or route. A failure becomes one person-facing error with no detail about why. */
async function unwrapDek(ikm: Uint8Array, wrap: Wrap, userId: string, kind: "passkey" | "recovery"): Promise<Uint8Array> {
  const salt = decodeBase64url(wrap.salt);
  const nonce = decodeBase64url(wrap.nonce);
  const ciphertext = decodeBase64url(wrap.ciphertext);
  if (salt.byteLength !== 32 || nonce.byteLength !== 12 || ciphertext.byteLength !== 48) {
    throw new AuthError("Could not open your account. Try again.");
  }
  const aad = encoder.encode(`${KEY_CONTEXT}|${userId}|${kind}`);
  const key = await deriveWrappingKey(ikm, salt, aad);
  try {
    return new Uint8Array(await crypto.subtle.decrypt({
      name: "AES-GCM",
      iv: toArrayBuffer(nonce),
      additionalData: toArrayBuffer(aad),
      tagLength: 128,
    }, key, toArrayBuffer(ciphertext)));
  } catch {
    throw new AuthError(kind === "recovery" ? "Your recovery key could not open your account. Check the words and try again." : "This passkey could not open your account.");
  }
}

async function deriveWrappingKey(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", toArrayBuffer(ikm), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: toArrayBuffer(salt), info: toArrayBuffer(info) },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Copy at the WebAuthn boundary so views preserve offsets and extension arrays cannot coerce bytes. */
export function copyBytes(input: unknown, field: string): Uint8Array {
  try {
    if (ArrayBuffer.isView(input)) {
      return new Uint8Array(new Uint8Array(input.buffer, input.byteOffset, input.byteLength));
    }
    if (input instanceof ArrayBuffer) return new Uint8Array(new Uint8Array(input));
    if (Object.prototype.toString.call(input) === "[object ArrayBuffer]") {
      // The intrinsic getter also rejects objects spoofing Symbol.toStringTag.
      const length = bufferByteLength?.call(input) as number;
      const source = new Uint8Array(input as ArrayBuffer);
      if (source.byteLength !== length) throw new Error("invalid buffer");
      return new Uint8Array(source);
    }
    if (Array.isArray(input)) {
      // Visit every index: Array.every skips holes, which must be rejected.
      for (let index = 0; index < input.length; index += 1) {
        const value: unknown = input[index];
        if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 255) throw new Error("invalid byte");
      }
      return Uint8Array.from(input as number[]);
    }
  } catch {
    binaryDiagnostic(input, field);
    throw new AuthError("Couldn't read passkey data from this browser. Try another browser.");
  }
  binaryDiagnostic(input, field);
  throw new AuthError("Couldn't read passkey data from this browser. Try another browser.");
}

/** Log only fixed shape codes and sizes; never values, credential IDs or arbitrary object tags. */
function binaryDiagnostic(input: unknown, field: string): void {
  let shape = "unsupported";
  let length: number | null = null;
  try {
    if (Array.isArray(input)) { shape = "array"; length = input.length; }
    else if (ArrayBuffer.isView(input)) { shape = "view"; length = input.byteLength; }
    else if (Object.prototype.toString.call(input) === "[object ArrayBuffer]") {
      shape = "array-buffer";
      length = bufferByteLength?.call(input) as number;
    }
  } catch { /* A malformed object's getters must not escape into error messages or logs. */ }
  console.warn("AUTH_BINARY_INVALID", { field, shape, length });
}

/** A fresh ArrayBuffer holding a copy of `bytes`, for WebAuthn inputs. */
export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

/** Unpadded base64url of `bytes`. */
export function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (let index = 0; index < bytes.byteLength; index += 1) binary += String.fromCharCode(bytes[index] ?? 0);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

/** Decodes an unpadded base64url string into bytes, rejecting malformed or non-canonical encodings. */
export function decodeBase64url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) throw new AuthError("Received an invalid response from the server. Reload the page or update the server.");
  const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  if (base64url(bytes) !== value) throw new AuthError("Received an invalid response from the server. Reload the page or update the server.");
  return bytes;
}

/** Validates that a JSON value from the server is a non-null plain object. */
function record(value: unknown, name: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new AuthError("Received an invalid response from the server. Reload the page or update the server.");
  return value as Record<string, unknown>;
}

function requiredString(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0) throw new AuthError("The server's answer was incomplete. Try again.");
  return value;
}

/** Validates that a JSON field is a lowercase canonical UUID string. */
function canonicalUuid(value: unknown, name: string): string {
  const result = requiredString(value, name);
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(result)) {
    throw new AuthError("Received an invalid response from the server. Reload the page or update the server.");
  }
  return result;
}

/** Shares existing ceremony and crypto implementations with account-key workflows; binary handling stays here. */
export const recoveryAuth = {
  post, creationOptions, requestOptions, copyBytes, base64url, decodeBase64url, toArrayBuffer, prfInputFrom, credentialOutputs, prfFrom, credentialPrf,
  credentialProof, wrapDek, unwrapDek, requiredString, canonicalUuid,
  generateRecoveryWords, recoverySecrets, unwrapRecoveryDek,
};
