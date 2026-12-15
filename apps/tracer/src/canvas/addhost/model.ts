// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The add-host wizard's pure rules: nothing here touches the DOM or the network, so specs can pin them.
 *
 * - `stagesOf` turns a target's folded provisioning events into the five stages the person sees
 *   (detect, connect, install, enrol, first session). Stage status comes only from events; nothing is
 *   guessed from time.
 * - `guideFor` turns a failure into what happened, what to do next and which action fixes it. The server's
 *   diagnostic text stays in Details and never determines the failure category (contracts/ssh-bootstrap.md).
 * - `parseTarget` and `parseSshConfig` read what the person types or pastes into the host field.
 */
import { shortcutLabel } from "../../../../../packages/ui/src/platform";
import { awaitingFresh, awaitingKey } from "../../provisioning-client";
import type { AuthenticationInfo, FailureDetail, FailureKind, NetworkProvider, TargetView } from "../../provisioning-client";

export type StageId = "detect" | "connect" | "install" | "enrol" | "session";
export type StageState = "pending" | "running" | "done" | "failed";

export const STAGES: ReadonlyArray<{ id: StageId; label: string }> = [
  { id: "detect", label: "Find a way to sign in" },
  { id: "connect", label: "Connect and check the device" },
  { id: "install", label: "Install the infraternal agent" },
  { id: "enrol", label: "Connect the device to this server" },
  { id: "session", label: "Open a terminal on the device" },
];

/** What is happening in each stage, in the words the person sees. The server's own text is never the headline. */
export const RUNNING_TEXT: Record<StageId, string> = {
  detect: "Finding a way to sign in",
  connect: "Checking the device",
  install: "Installing on the device",
  enrol: "Waiting for the device to join",
  session: "Opening a terminal on the device",
};

/** These host statuses report a failed Take over, including terminal or service-manager operations (#433). */
function takeoverStopped(failure: FailureDetail): boolean {
  return failure.exit_status === 73 || failure.exit_status === 74 || failure.exit_status === 75
    || failure.exit_status === 79 || failure.exit_status === 80 || failure.exit_status === 81;
}

/** One plain sentence for a failure. An unknown or missing failure gets the generic one; the raw text stays in the details. */
export function failureLine(failure: FailureDetail | undefined): string {
  if (failure?.ssh_server === "netbird") return "This address uses NetBird SSH";
  if (failure?.join_locally === "macos") return "Add this Mac from the Mac itself";
  switch (failure?.kind) {
    case "unreachable": return "Couldn't reach this device";
    case "mesh-policy": return "This server can't connect to this device";
    case "host-key": return "Verify this device's key";
    case "auth": return "Couldn't sign in to this device";
    case "unsupported": return "This device can't run the infraternal agent yet";
    case "stale_previous_attempt": return "Leftovers from an earlier setup";
    case "setup_running": return "Setup is already running on this device";
    case "retire_previous_install": return "Earlier infraternal installation";
    case "unrecognized_install": return takeoverStopped(failure) ? "Take over didn't finish" : "Already set up elsewhere";
    case "unproven_files": return "Setup found files it didn't create";
    case "no_account": return "Couldn't find that account on this device";
    case "authority_locked": return "Device connections are locked";
    case "install":
      // Manager failures use the old generic kind so cached clients remain truthful (#433).
      if (failure.exit_status === 80 || failure.exit_status === 81) return "Take over didn't finish";
      if (failure.failed_step === "get-arm64-binary" || failure.failed_step === "get-x86-64-binary") {
        return `Download infraternal (${failure.failed_step === "get-arm64-binary" ? "arm64" : "x86_64"}): ${failure.message}`;
      }
      if (failure.already_added) return failure.message;
      if (failure.missing_binary) return `The ${failure.missing_binary.architecture} static infraternal binary is unavailable. Put it at ${failure.missing_binary.path} on the server, then try again.`;
      // One short line: it heads the progress row and its failed stage, so a paragraph wrapped there in red
      // (#394). The server's full sentence is on the failure page and its Details.
      return failure.failed_step ? SHORT_STEP_LINE[failure.failed_step] : "Setting up this device didn't finish";
    default: return "Setup didn't finish. Open Details or try again.";
  }
}

/**
 * The failure page's sentence for an install failure: the server's text plus its public diagnostics. Boundary
 * notes ("the remote command returned a failure status") say nothing to act on and stay in Details.
 */
function installSentence(failure: FailureDetail): string {
  if (failure.missing_binary || failure.failed_step === "get-arm64-binary" || failure.failed_step === "get-x86-64-binary") return failureLine(failure);
  if (failure.failed_step === "connect") return "Connecting to the device failed.";
  return [failure.message, ...failure.log_tail.filter((line) => !BOUNDARY_NOTES.some((note) => line.startsWith(note)))].join(" ");
}
/** Details lines that only mark where a command stopped; the page never repeats them. */
const BOUNDARY_NOTES = ["Remote command returned", "The remote setup command returned", "The command on the host could not finish", "The SSH command did not finish", "The SSH connection could not be made"];

/** The progress row's line for an install failure, by the step that stopped. */
const SHORT_STEP_LINE: Record<NonNullable<FailureDetail["failed_step"]>, string> = {
  "get-arm64-binary": "Getting the arm64 binary didn't finish",
  "get-x86-64-binary": "Getting the x86_64 binary didn't finish",
  connect: "Connecting to the device failed.",
  upload: "Copying to the device didn't finish",
  install: "Installing on the device didn't finish",
  join: "Joining this server didn't finish",
  start: "The infraternal agent didn't start",
  readiness: "The terminal wasn't ready yet",
};

/**
 * What confirming a stuck-install replacement does to its open terminals; empty when the server
 * did not say. A Replace hands them to the new infraternal agent; a Re-enroll (another server,
 * `enrolled_with` set) ends them (#305, D13, D337).
 */
function sessionsLine(lock: NonNullable<FailureDetail["setup_lock"]>): string {
  if (lock.sessions === undefined) return "";
  if (lock.sessions === 0) return "No terminal sessions are open on it.";
  const fate = lock.enrolled_with === undefined ? "will carry over" : "will end";
  return lock.sessions === 1 ? `1 open terminal session ${fate}.` : `${lock.sessions} open terminal sessions ${fate}.`;
}

/** Turn the validated host lease coordinates into the message shown in the flow. */
function setupLockLine(lock: NonNullable<FailureDetail["setup_lock"]>, active: boolean): string {
  const process = lock.pid === undefined ? "an unidentified process" : `process ${lock.pid}`;
  const owner = lock.attempt ? `setup attempt ${lock.attempt} (${process})` : process;
  return active
    ? `${owner[0]?.toUpperCase()}${owner.slice(1)} on ${lock.machine} has held the setup lock since ${lock.since}.`
    : `The failed install on ${lock.machine} was last held by ${owner} since ${lock.since}.`;
}

export interface StageView { id: StageId; label: string; state: StageState; detail: string }

const NETWORK_NAMES: Record<NetworkProvider, string> = { netbird: "NetBird", tailscale: "Tailscale", twingate: "Twingate", other: "your network" };

/** The words for how the server signed in, e.g. "network access (NetBird)". */
export function authLabel(info: AuthenticationInfo): string {
  if (info.method === "network") return info.network && info.network !== "other" ? `network access (${NETWORK_NAMES[info.network]})` : "network access";
  if (info.method === "server-key") return "this server's key";
  if (info.method === "user-key") return "your key";
  return "your password";
}

/** The failure kinds that stop before any login succeeded. */
const BEFORE_LOGIN: readonly FailureKind[] = ["unreachable", "mesh-policy", "host-key", "auth"];

/**
 * Index of the stage a target is in. Contract steps are check, install, facts, connect; the sign-in report
 * splits `check` in two: until the server reports how it signed in the host is still being detected.
 */
export function currentStage(view: TargetView): number {
  const failedBeforeLogin = view.state === "failed" && !view.authentication && !!view.failure && BEFORE_LOGIN.includes(view.failure.kind);
  if (view.phase === 0) return view.authentication && !failedBeforeLogin ? 1 : 0;
  // `unsupported` is reported by the system check, which runs after sign-in.
  return view.phase + 1;
}

export function stagesOf(view: TargetView): StageView[] {
  const at = currentStage(view);
  return STAGES.map((stage, index): StageView => {
    let state: StageState = "pending";
    if (view.state === "done") state = "done";
    else if (view.state !== "pending") {
      if (index < at) state = "done";
      // A pause on leftovers waits for the person; it is not a spinner.
      else if (index === at) state = (view.state === "failed" && !awaitingKey(view)) || awaitingFresh(view) ? "failed" : "running";
    }
    let detail = "";
    if (stage.id === "detect" && view.authentication && state === "done") detail = `Signed in with ${authLabel(view.authentication)}`;
    // A running stage's text is the server's latest message, which the host's header line already shows;
    // repeating it under the stage name would say everything twice.
    else if (index === at && awaitingKey(view)) detail = "Waiting for you to check the key";
    else if (index === at && (view.state === "failed" || awaitingFresh(view))) detail = failureLine(view.failure);
    return { id: stage.id, label: stage.label, state, detail };
  });
}

/** What fixes a failure; the wizard shows the matching page or button. */
export type FixAction = "choose-method" | "host-key" | "retry" | "start-fresh" | "replace-stuck-install" | "take-over" | "retire-install" | "unlock" | "none";

/** What the Add hosts page already knows when it points at the web install wizard. */
export interface WizardHints {
  /** The release channel this server follows, so the new host installs a release that exists and matches (#799). */
  channel?: "stable" | "edge" | undefined;
  /** The platform of the host the person tried, when the server found out (a Mac answers SSH but joins from itself). */
  platform?: "linux" | "macos" | undefined;
}

/**
 * Builds the public web install wizard URL for Way 3 (`infraternal.com/install/`), pre-filling
 * `server` only when `origin` is a valid `https://` origin (#720). `hints` pre-select the channel
 * and platform: without the channel the wizard starts on stable, which has no release while a
 * server follows edge, and its command then fails on the Mac (#799).
 */
export function webInstallWizardUrl(origin: string, hints: WizardHints = {}): string {
  const params = new URLSearchParams({ mode: "join" });
  if (hints.platform) params.set("platform", hints.platform);
  if (hints.channel) params.set("channel", hints.channel);
  const trimmed = origin.trim();
  if (/^https:\/\/[^\s/]+$/.test(trimmed)) params.set("server", trimmed);
  return `https://infraternal.com/install/?${params.toString()}`;
}

/**
 * `tone` is the news, not the severity: "info" for a host that needs a decision or a wait (leftovers, a setup still
 * running), "danger" for a real failure. The icon follows it (TASTE: the icon matches the news).
 */
export interface Guide { title: string; happened: string; next: string; fix: FixAction; tone: "info" | "danger" }

/** What to do after an install failure, by the step that stopped. Without a step nothing more is known. */
export const STEP_ADVICE: Record<NonNullable<FailureDetail["failed_step"]>, string> = {
  "get-arm64-binary": "Check this server's release channel and signed arm64 binary, then try again.",
  "get-x86-64-binary": "Check this server's release channel and signed x86_64 binary, then try again.",
  connect: "Check SSH access and the device service, then try again.",
  upload: "Copying the infraternal agent to the device didn't finish. Try again.",
  install: "Installing the infraternal agent stopped partway. Try again, or open the details to see where.",
  join: "The device couldn't join this server. Try again in a moment.",
  start: "The infraternal agent was installed but didn't start. Try again, or open the details to see why.",
  readiness: "The device joined, but its terminal wasn't ready yet. Try again in a moment.",
};
const GENERIC_ADVICE = "Try again, or open the details to see where it stopped.";

/** Plain-language account of a failed host. `name` is the host the person typed or picked; `user`, the login name they gave. */
export function guideFor(name: string, failure: FailureDetail | undefined, canOpen = false, user?: string): Guide {
  // Without a button to open its terminal (an older server sends no host id; the page may not list the host) the
  // copy carries the route itself, so the page is never a dead end. Keys follow the platform (⌘ only on Apple keyboards).
  if (failure?.already_added) return { title: `${name} is already added`, happened: "It's already in Console.", next: canOpen ? "" : `Find its terminal with ${shortcutLabel({ mac: "⌘K", other: "Ctrl K" })}.`, fix: "none", tone: "info" };
  if (failure?.ssh_server === "netbird") return {
    title: `Couldn't add ${name} over SSH`,
    happened: "This address answers with NetBird's SSH server, which only accepts NetBird sign-ins.",
    next: "Use the device's own SSH (on macOS: Remote Login) at its LAN address, or run the app or CLI on that device.",
    fix: "none", tone: "danger",
  };
  if (failure?.join_locally === "macos") return {
    title: `Add ${name} from the Mac`,
    happened: "This server doesn't set up Macs over SSH yet.",
    next: `Open the Infraternal app or run the CLI on ${name} to sign in and approve it with your passkey.`,
    fix: "none", tone: "info",
  };
  switch (failure?.kind) {
    case "unreachable": return {
      title: `${name} isn't answering`,
      happened: `We couldn't reach ${name} to sign in.`,
      next: "Check that it is turned on and on the network, then try again.",
      fix: "retry", tone: "danger",
    };
    case "mesh-policy": return {
      title: `This server can't connect to ${name}`,
      happened: `${name} is on your network, but this server can't open a connection to it. A network access rule may be blocking it.`,
      next: "Ask whoever manages your network to let this server connect to it, then try again.",
      fix: "retry", tone: "danger",
    };
    case "host-key": return {
      title: `Verify ${name}'s host key`,
      happened: `${name} showed a security key this server hasn't seen before.`,
      next: "Compare the fingerprint with the one on the device before you trust it.",
      fix: failure.fingerprints?.length ? "host-key" : "retry", tone: failure.host_key_changed || !failure.fingerprints?.length ? "danger" : "info",
    };
    case "auth": return failure.choose_method ? {
      title: `Couldn't sign in to ${name}`,
      happened: "The sign-in methods tried so far didn't get in.",
      next: "Choose another way to sign in, or give this server's key to the device.",
      fix: "choose-method", tone: "danger",
    } : {
      title: `${name} turned the sign-in down`,
      happened: `${name} answered but wouldn't accept how this server signed in.`,
      next: "Try again, or choose another way to sign in.",
      fix: "choose-method", tone: "danger",
    };
    case "unsupported": return {
      title: `${name} can't run the infraternal agent yet`,
      happened: "This device is missing something the infraternal agent needs.",
      next: "Use a Linux device that can run the infraternal agent as a background service, then try again.",
      fix: "none",
      tone: "danger",
    };
    case "stale_previous_attempt":
      if (failure.setup_lock?.active === false) {
        const lock = failure.setup_lock;
        // #305: an earlier add-host set the install aside and could not put it back.
        if (lock.set_aside) return {
          title: `${name}'s infraternal agent was set aside`,
          happened: "An earlier add-host set it aside and could not put it back. Nothing was deleted.",
          next: "Put it back as it was found, then add the device again to continue.",
          fix: "replace-stuck-install",
          tone: "info",
        };
        // D337: running with open terminals, it may be in use by its server. The host
        // cannot see the connection, so it is refused until ownership can be proven.
        if (lock.in_use) {
          const server = lock.enrolled_with || "the server that enrolled it";
          const open = lock.sessions === 1 ? "1 open terminal" : `${lock.sessions ?? 0} open terminals`;
          return {
            title: `${name} is in use by another server`,
            happened: `Its infraternal agent is running with ${open} and may still be connected to ${server}.`,
            next: `Prove you own ${server} to take it over. That isn't available yet.`,
            fix: "none",
            tone: "info",
          };
        }
        // D335: another server enrolled this machine; it can join this one as a new host.
        // An unnamed server: the identity could not be read, so nothing shows another server enrolled it.
        // A live agent may be connected to its server right now; joining here disconnects it (#305).
        if (lock.enrolled_with !== undefined) return {
          title: lock.enrolled_with ? `${name} is enrolled with another server` : `${name} has an install this server did not enroll`,
          happened: lock.live
            ? `Its infraternal agent is running and may be connected to ${lock.enrolled_with || "the server that enrolled it"} now. Joining it here disconnects it from that server; remove it there afterwards. It joins this server as a new device with a new key, and its old infraternal agent and key are deleted once it has joined.`
            : `${lock.enrolled_with ? `It belongs to ${lock.enrolled_with}. ` : ""}Join it to this server as a new device with a new key. Its old infraternal agent is stopped, and deleted with its key once the device has joined.`,
          next: sessionsLine(lock),
          fix: "replace-stuck-install",
          tone: "info",
        };
        return {
          title: "A stuck infraternal agent was found on " + name,
          happened: setupLockLine(lock, false),
          next: sessionsLine(lock),
          fix: "replace-stuck-install",
          tone: "info",
        };
      }
      return {
        title: "This device has leftovers from an earlier setup",
        happened: "infraternal didn't finish setting up here before. Start fresh to remove what it left behind and continue.",
        next: "",
        fix: "start-fresh",
        tone: "info",
      };
    case "setup_running": return {
      title: failure.setup_lock ? "Setup is running on " + failure.setup_lock.machine : "Setup is already running on this device",
      happened: failure.setup_lock ? setupLockLine(failure.setup_lock, true) : failure.message,
      next: failure.setup_lock ? "Wait for it to finish, then try again. A setup that stopped releases the lock within 4 minutes." : "Another setup for this device hasn't finished. Wait for it, or try again in a moment.",
      fix: "retry",
      tone: "info",
    };
    case "retire_previous_install": return {
      title: failure.retirement && !failure.retirement.install ? `Check for an earlier installation on ${name}?` : `Retire the earlier installation on ${name}?`,
      happened: failure.retirement && !failure.retirement.install
        ? "Administrator access is needed to check the system installation. If it belongs to you, you can review its files before deciding."
        : failure.retirement?.different_scope
          ? "Once the new installation connects, infraternal will stop and disable the earlier service and remove the paths below."
          : "Infraternal will stop and disable the earlier service. The files are kept until the new installation connects.",
      next: "",
      fix: failure.retirement ? "retire-install" : "none",
      tone: "info",
    };
    // #394: a finished install for a host id this server doesn't know, or files at the setup location that
    // a staging step can't prove are its own. Nothing was changed; the server's sentence says which, and the
    // location is in Details. Retry is right once the other server has removed it.
    // D359: in root mode the server offers to take a finished install of another server over. The page offers
    // Take over, which opens a confirmation that names the old install; nothing changes until then.
    case "unrecognized_install": return {
      title: takeoverStopped(failure) ? `Take over on ${name} didn't finish` : `${name} is set up elsewhere`,
      happened: failure.message,
      next: "",
      fix: failure.takeover ? "take-over" : "retry", tone: "info",
    };
    // #394, J314 P2-1: a staging step met files it can't prove are infraternal's. Each check the host named has its
    // own title; none of them is "set up elsewhere", and trying again would only meet the same files, so there is no
    // retry. The server's sentence says what was found; the location is in Details.
    case "unproven_files": return {
      title: failure.refusal === "cache" ? `${name} has a download cache that setup didn't create`
        : failure.refusal === "prepared" ? `An earlier copy of the infraternal agent is in the way on ${name}`
        : failure.refusal === "foreign" ? `${name}'s setup folder has files setup didn't create`
        : `Setup found files on ${name} that it didn't create`,
      happened: failure.message,
      next: "",
      fix: "none", tone: "info",
    };
    // #394: the login name is no account on the host (kayg on a Proxmox host). No sign-in method can help.
    // `user` is the login name the person gave; without one the server chose it. The SSH server's answer also
    // covers a directory lookup that failed, so the title says what the host couldn't do (J314 P2-2).
    case "no_account": return {
      title: user ? `${name} couldn't find an account named ${user}` : `${name} couldn't find the account used to sign in`,
      happened: "Use an account that exists there, or add it as root.",
      next: "",
      fix: "none", tone: "danger",
    };
    // The server's certificate authority is locked (it restarted while this card was open). Nothing was changed on the
    // host. The card offers the same passkey unlock as the device-connections toast, then tries again.
    case "authority_locked": return {
      title: "Device connections are locked",
      happened: "This server needs an administrator passkey to connect new devices again.",
      next: `Unlock them to carry on with ${name}.`,
      fix: "unlock", tone: "info",
    };
    case "install":
      // Current clients retain the specific Take over copy; older clients show a generic setup failure.
      if (failure.exit_status === 80 || failure.exit_status === 81) return {
        title: `Take over on ${name} didn't finish`,
        happened: failure.message,
        next: "",
        fix: "retry", tone: "info",
      };
      return {
        title: `Setting up ${name} didn't finish`,
        happened: failure.failed_step ? installSentence(failure) : "Setup stopped before this device was ready.",
        next: failure.missing_binary ? "Add the file on the server, then try again." : failure.failed_step ? STEP_ADVICE[failure.failed_step] : GENERIC_ADVICE,
        fix: "retry", tone: "danger",
      };
    default: return {
      title: `Couldn't finish setting up ${name}`,
      happened: `Setup stopped before ${name} was ready.`,
      next: "Open Details to see what stopped, or try again.",
      fix: "retry", tone: "danger",
    };
  }
}

export interface ParsedTarget { user: string | undefined; host: string; port: number | undefined }

/**
 * Parses `user@host[:port]`; undefined for text that cannot name a host. A pasted `ssh://user@host:port` address or
 * `ssh [-p port] [-l user] [user@]host` command is normalised into the same fields. Only those two options are
 * read: any other option (`-o…`, `-J`, `-i`) or trailing remote command is refused rather than guessed at.
 */
export function parseTarget(raw: string): ParsedTarget | undefined {
  const text = raw.trim();
  if (/^ssh:\/\//i.test(text)) return parseDestination(text.slice(6).replace(/\/$/, ""));
  if (!/^ssh\s/i.test(text)) return parseDestination(text);
  let port: string | undefined;
  let login: string | undefined;
  const rest: string[] = [];
  const words = text.split(/\s+/).slice(1);
  for (let i = 0; i < words.length; i++) {
    const word = words[i]!;
    const flag = /^-([pl])(.*)$/.exec(word);
    if (flag) {
      const value = flag[2] || words[++i];
      if (value === undefined) return undefined;
      if (flag[1] === "p") port = value; else login = value;
    } else if (word.startsWith("-")) return undefined;
    else rest.push(word);
  }
  if (rest.length !== 1) return undefined;
  const target = parseDestination(rest[0]!);
  if (!target) return undefined;
  if (port !== undefined) {
    if (target.port !== undefined || !/^\d{1,5}$/.test(port)) return undefined;
    target.port = Number(port);
    if (target.port < 1 || target.port > 65535) return undefined;
  }
  if (login !== undefined) {
    if (target.user !== undefined || !parseDestination(`${login}@x`)) return undefined;
    target.user = login;
  }
  return target;
}

function parseDestination(raw: string): ParsedTarget | undefined {
  const match = /^(?:([a-z_][a-z0-9_.-]*)@)?([a-z0-9][a-z0-9.-]*|\[[0-9a-f:]+\])(?::(\d{1,5}))?$/i.exec(raw);
  if (!match) return undefined;
  const port = match[3] ? Number(match[3]) : undefined;
  if (port !== undefined && (port < 1 || port > 65535)) return undefined;
  const host = match[2]!.toLowerCase();
  if (host.startsWith("[")) {
    // Validate the complete IPv6 address using the browser's URL parser. A
    // hexadecimal-looking bracketed string alone is insufficient proof.
    try { new URL(`http://${host}/`); } catch { return undefined; }
  }
  return { user: match[1], host, port };
}

/**
 * How a typed target relates to the listed hosts. `named` is the listed host it names (by id or address). `prefixed`
 * is true when other hosts' names start with the same text: while the person is still typing, such a token waits
 * for a delimiter instead of chipping at the first match.
 */
export function matchListed<T extends { id: string; address: string }>(target: ParsedTarget, hosts: readonly T[]): { named: T | undefined; prefixed: boolean } {
  const named = hosts.find((host) => host.id === target.host || host.address === target.host);
  return { named, prefixed: hosts.some((host) => host !== named && host.id.startsWith(target.host)) };
}

/**
 * Reads hosts out of pasted `ssh_config` text and returns them as `user@host[:port]` strings. Wildcard and
 * negated patterns are skipped, `Match` blocks are ignored, and only HostName, User and Port are read:
 * the server's own OpenSSH applies the rest of the person's configuration when it connects.
 */
export function parseSshConfig(text: string): string[] {
  const hosts: string[] = [];
  let aliases: string[] = [];
  let hostName: string | undefined;
  let user: string | undefined;
  let port: string | undefined;
  const flush = (): void => {
    for (const alias of aliases) {
      const target = `${user ? `${user}@` : ""}${hostName ?? alias}${port ? `:${port}` : ""}`;
      if (parseTarget(target)) hosts.push(target);
    }
    aliases = []; hostName = undefined; user = undefined; port = undefined;
  };
  for (const line of text.split(/\r?\n/)) {
    const match = /^\s*([A-Za-z]+)(?:\s*=\s*|\s+)(.+?)\s*$/.exec(line);
    if (!match || line.trimStart().startsWith("#")) continue;
    const key = match[1]!.toLowerCase();
    const value = match[2]!.replace(/\s+#.*$/, "").replace(/^"(.*)"$/, "$1");
    if (key === "host") { flush(); aliases = value.split(/\s+/).filter((item) => item && !/[*?!]/.test(item)); }
    else if (key === "match") { flush(); }
    else if (!aliases.length) continue;
    else if (key === "hostname") hostName = value;
    else if (key === "user") user = value;
    else if (key === "port") port = /^\d{1,5}$/.test(value) ? value : undefined;
  }
  flush();
  return [...new Set(hosts)];
}

/** True when the text looks like ssh_config rather than a host name. */
export const looksLikeSshConfig = (text: string): boolean => /^\s*Host\s+\S/im.test(text);

/**
 * Text for comparing the page's own sentences with the server's. The page says "device" (D469 as amended, #955) while the
 * server's setup messages still say "host", so a server sentence that repeats the page differs only in that word; both
 * words compare alike here so the repeat is still dropped. Never shown.
 */
function sameWords(text: string): string {
  return text.replace(/\bhost(s?)\b/g, "device$1");
}

/** Details retain diagnostic evidence once, excluding sentences already displayed in the failure card. */
export function failureDiagnostics(failure: FailureDetail | undefined, guide: Guide): string[] {
  // The server's sentence for a duplicate says what the page already says; there is nothing more to show.
  if (!failure || failure.already_added) return [];
  const visible = sameWords(`${guide.happened} ${guide.next}`);
  const evidence = [failure.kind !== "stale_previous_attempt" ? failure.message : "", ...failure.log_tail];
  return [...new Set(evidence.filter((line) => line && !visible.includes(sameWords(line)) && !BOUNDARY_NOTES.some((note) => line.startsWith(note))))];
}

/** Reuse the opening-time formatter across the terminal list without charging every row its own setup. */
let takeoverDateFormat: Intl.DateTimeFormat | undefined;

/**
 * One terminal row reviewed before Take over (D368): account, foreground program, its `pts/<n>`, how
 * many other programs close with it, and when it opened, to the minute, so rows of the same account and
 * program can be told apart (#433 P3-1, P3-2). For example "root, bash on pts/3 and 2 other programs,
 * since 9 Nov 2026, 14:05".
 */
export function takeoverTerminalLabel(terminal: { account: string; program: string; since: number; tty?: string; others?: number }): string {
  takeoverDateFormat ??= new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  const date = takeoverDateFormat.format(new Date(terminal.since * 1000));
  const tty = terminal.tty ? ` on ${terminal.tty}` : "";
  const others = terminal.others ? ` and ${terminal.others} other program${terminal.others === 1 ? "" : "s"}` : "";
  return `${terminal.account}, ${terminal.program}${tty}${others}, since ${date}`;
}

/** Explain the irreversible terminal close separately from restoring the install on failure (D368). */
export function takeoverTerminalSummary(count: number): string {
  return count === 1 ? "1 open terminal. Take over closes it." : `${count} open terminals. Take over closes them.`;
}
