/**
 * The signed-in session host: it opens the one WebSocket, the live terminal sessions, the host list, the mesh feed, the
 * account rows and the settings source, then hands them to the app shell (`../shell/product.on-demand.ts`), which draws
 * every window (#691). The server owns the saved look and layout; each tab holds only unconfirmed edits (D312).
 *
 * Only real things are offered: the shell shows a section when the server answers for it (D187). The Mesh section, for
 * one, appears when the first snapshot arrives and goes if access is withdrawn.
 * This module is a lazy chunk, loaded after sign-in and never on the sign-in path.
 */
import { mountToast } from "../../../../packages/ui/src/toast";
import { ICON_INFO, ICON_PAUSE } from "../../../../packages/ui/src/icons";
import type { StatusActionPref } from "../../../../packages/ui/src/settings-panels";
import type { SettingsSource } from "./views/settings-body.on-demand";
import { onDemand, whenIdle } from "../on-demand";
import { ensureHostMarks, hostPlatformFromOs, type HostPlatform } from "../../../../packages/ui/src/host-icons";
import { setLinkRoundTrip } from "../../../../packages/ui/src/window-card";
import { MuxConnection } from "../connection";
import { isCanonicalUuid } from "../identifiers";
import type { CoreScreen } from "../core-screen";
import type { TerminalClient, TerminalHooks } from "../terminal";
import { createAuthorityControl } from "./addhost/authority-unlock";
import type { ProvisioningService } from "./addhost/service";
import { ServerCanvasStore, type RevokedWork } from "./model/server-store";
import { lookBridge } from "./themes/controller";
import { createLazyMeshApi } from "./mesh/lazy";
import { connectionTransport } from "./mesh/transport";
import { createLiveSessions, type LiveSessions } from "./sessions/live";
import { createAppWindowsAdapter } from "./appwin/adapter";
import { createStartupHints } from "./sessions/startup-hints";
import { createLiveInventory } from "./sessions/live-inventory";
import { createProductRows } from "./settings-rows/product-source";

import type { CanvasStore } from "./model/store";
import { FORMAT, VERSION, type CanvasDocument } from "./model/schema";
import type { ConnectionSnapshot } from "../shell/sections/connection";
import type { HostSetupHandoffs } from "../shell/sections/add-host.on-demand";
import type { LiveVaultSource } from "../shell/sections/secrets-vault-source";

/** Set by the build: the vault module's files when this build carries one, else null (apps/tracer/secrets-assets.ts). */
declare const __SECRETS_MODULE__: unknown;
import type { EncryptedWorkspaceBinding } from "../shell/workspaces";
import { watchPendingNotice } from "./pending-notice";
import { mountStartupNotice, startupProblem, watchStartup } from "./startup-notice";
import { TAKEOVER_COPY, watchTakeover } from "./takeover-notice";
import { watchSetupNotice } from "./setup-notice";
import { recheckRosterSetup } from "../roster-setup";
import { registerExtensionConfirm } from "../browser-extension-confirm";
import { ownDeviceChoice } from "./sessions/own-device-choice";

/** Startup options for {@link mountProductShell}: host identity, account scope, hooks and deferred-style guard. */
export interface ProductShellOptions {
  /** Optional workspace binding derived by the authenticated account lifetime. */
  workspace?: EncryptedWorkspaceBinding;
  /** Isolated preview documents never use the production transport. */
  previewStore?: CanvasStore;
  /**
   * The vaults the Secrets section shows, when the caller has its own (the preview's invented ones). Without it, a build that
   * carries the vault module uses the real source over this connection (#830); any other build has no Secrets section.
   */
  secrets?: import("../shell/sections/secrets-source").VaultSource;
  /** Published services and containers: same rule as `secrets`, preview only until the machines report them. */
  publish?: import("../shell/sections/publish.on-demand").PublishSource;
  containers?: import("../shell/sections/containers.on-demand").ContainerSource;
  /** The embedded host's name and the person's login. */
  host: { name: string; user?: string };
  /** Layouts are kept per account. */
  accountId: string;
  /** Administrator permission reported by the server for this browser session. */
  peopleAdmin?: boolean;
  sessionIncarnation?: string;
  predictiveEcho?: boolean;
  /** Terminal hooks for the first window (the latency probe). */
  firstHooks?: TerminalHooks;
  onFirstClient?: (client: TerminalClient) => void;
  isCurrent?: () => boolean;
  onSessionCheck?: () => void;
  /** Ends the old account screen when its authenticated lifetime changes; `work` says what happened to queued layout edits. */
  onSessionRevoked?: (work: RevokedWork) => void;
  onRecoveryPending?: (readyAt: number | undefined) => void;
  onRecoveryCompleted?: (message: string) => void;
  /** The signed-in person: the sidebar's person pill opens their card (D283). Absent, the pill keeps its small menu. */
  person?: { name: string; username: string };
}

/** The active signed-in surface, its live services and its teardown. */
export interface ProductShell {
  readonly sessions: LiveSessions;
  readonly connection: MuxConnection;
  dispose(): void;
}

/** Starts the live sessions and mounts the app shell on the signed-in page; returns the handle that tears it all down. */
export async function mountProductShell(core: CoreScreen, options: ProductShellOptions): Promise<ProductShell> {
  // The shell's code and sheets are fetched while the connection and the saved layout load, not after them: each was one
  // more round trip before the first window could open (#580). A failure is reported where the module is awaited below.
  const shellModule = onDemand(() => import("../shell/product.on-demand"));
  // Prefetching is skipped once this account screen is no longer current (sign-out or an account switch while the chunk
  // was in flight), so the sign-in page is not handed ~35 requests and unused preloads. `.catch` also absorbs a throw from
  // `prefetchShell()` itself, which a two-argument `then` would leave unhandled.
  void shellModule
    .then((module) => {
      if (options.isCurrent?.() !== false) module.prefetchShell();
    })
    .catch(() => undefined);
  // The embedded host's system names the mark in its windows' pills. It is asked once, after the first welcome, with the
  // light read (no live figures); until it answers the pill shows the machine glyph.
  // Its account is the one the shell really runs as, not the signed-in person's name: the server does not send a login
  // name, so only root (execution uid 0) can be named; any other account shows the host alone until the server says it.
  const embedded: { name: string; user?: string; os?: HostPlatform } = { name: options.host.name };
  let osAsked = false;
  let shellLink: ConnectionSnapshot = { status: "connecting" };
  const linkListeners = new Set<() => void>();
  /** Only live transport observations are reported to the Connection page. */
  const updateShellLink = (snapshot: ConnectionSnapshot): void => {
    shellLink = snapshot;
    for (const listener of linkListeners) listener();
  };
  // Until the layout arrives the page shows only the core screen's placeholder pane; if the first connection cannot be
  // made, this says why in that pane instead of leaving it blank (#523). It ends on the first welcome.
  const startup = watchStartup(mountStartupNotice(core.panes.querySelector<HTMLElement>(".pane-card") ?? core.panes, () => connection.connectNow()));
  // Set by a close that refused this socket for the account's connection limit, or that gave it to a newer tab, and read
  // once by the link-lost check that follows it. The server checked the session before either, so that close needs no
  // session check. Each refused retry would otherwise spend one, and a few pages over the limit used up the account's
  // sign-in request budget: every load then failed with "Too many attempts" (#523 spec).
  let sessionKnownValid = false;
  // After the first welcome: what the page says when a newer tab took its connection, or the account is full (#523,
  // option B). One persistent toast; its action asks the connection to try now.
  let takeoverToast: string | undefined;
  const takeover = watchTakeover({
    show: (problem) => {
      const copy = TAKEOVER_COPY[problem];
      takeoverToast = core.toast.show({
        key: "connection-takeover", message: copy.message, duration: 0,
        ...(problem === "paused" ? { icon: ICON_PAUSE } : { tone: "error" as const }),
        action: { label: copy.action, onSelect: () => connection.connectNow() },
        onClose: () => takeover.gone(problem),
      });
    },
    // Only our own toast: a bare `dismiss()` would clear every other notice too.
    hide: () => { if (takeoverToast !== undefined) core.toast.dismiss(takeoverToast); takeoverToast = undefined; },
  }, () => document.hidden === true);
  let startupOver = false;
  const onTakeoverVisibility = (): void => takeover.visibility();
  document.addEventListener("visibilitychange", onTakeoverVisibility);
  // While the server's setup is unfinished (no roster yet), one persistent line says so (#801 U5, D498, review P2-B).
  const offSetupNotice = watchSetupNotice(core.toast, () => { void recheckRosterSetup(); });
  const connection: MuxConnection = new MuxConnection({
    onUnwelcomedClose: (reason) => {
      sessionKnownValid = startupProblem(reason) === "limit";
      // Before the canvas exists the placeholder pane says it; afterwards the toast does. Never both.
      if (startupOver) takeover.refused(reason); else startup.closed(reason);
    },
    onPausedChange: (paused) => {
      if (paused) sessionKnownValid = true;
      takeover.paused(paused);
    },
    ...(options.sessionIncarnation ? { sessionIncarnation: options.sessionIncarnation } : {}),
    ...(options.onRecoveryPending ? { onRecoveryPending: options.onRecoveryPending } : {}),
    ...(options.onRecoveryCompleted ? { onRecoveryCompleted: options.onRecoveryCompleted } : {}),
    onConnectionChange: (connected) => {
      core.setConnection(connected);
      updateShellLink({ status: connected ? "connected" : "offline", ...(connected ? { path: "Via coordinator" } : {}) });
      const skipSessionCheck = sessionKnownValid;
      sessionKnownValid = false;
      if (!connected && !skipSessionCheck) options.onSessionCheck?.();
      if (!connected || osAsked) return;
      osAsked = true;
      connection.call("host.facts.read", { includeLive: false }).then((facts) => {
        if (typeof facts.os !== "string" || facts.os.length > 256) return;
        embedded.os = hostPlatformFromOs(facts.os);
        if (facts.executionUid === 0) embedded.user = "root";
        // The mark's artwork loads on first sight; the pill shows the machine glyph until it can draw the real one.
        void ensureHostMarks([embedded.os]);
      }, () => undefined);
    },
  });
  // The details source is loaded on a pill press, so keep the last sample for its first read.
  const offRoundTrip = connection.onRoundTrip((ms) => {
    core.setRoundTrip(ms);
    setLinkRoundTrip(ms);
    const { status, path } = shellLink;
    updateShellLink({ status, ...(path ? { path } : {}), ...(ms !== undefined ? { roundTrip: ms } : {}) });
  });
  const inventory = createLiveInventory({
    accountId: options.accountId,
    host: options.host.name,
    async requestEnd(id) { await connection.call("terminal.end", { session_id: id }); },
    onEndError() { core.toast.show({ message: "Couldn't end the session. Check the device connection and try again.", tone: "error" }); },
  });
  let disposed = false, hostsStarted = false;
  let startHosts = (): void => {};
  let offHosts: (() => void) | undefined;
  const startupHints = createStartupHints(connection, core.toast);
  const sessions = createLiveSessions({
    core, connection, host: embedded,
    ownDeviceChoice: ownDeviceChoice(options.accountId),
    onStartupSession: (session, hostId, name) => { void startupHints.inspect(session, hostId, name); },
    ...(options.predictiveEcho ? { predictiveEcho: true } : {}),
    ...(options.firstHooks ? { firstHooks: options.firstHooks } : {}),
    ...(options.onFirstClient ? { onFirstClient: options.onFirstClient } : {}),
    onFirstTerminalSettled: () => { startHosts(); },
    onSessionGone: inventory.gone,
    isEndingSession: inventory.isEnding,
    getEndedSession: (host, id) => {
      const session = inventory.get(host, id);
      return session?.gone ? (session.exit ? { status: session.exit.code } : {}) : undefined;
    },
  });
  // Setup owns a shell before the account inventory admits its host; snapshots must not detach that window.
  const setupPendingHostIds = new Set<string>();
  const offSessionInventory = connection.subscribe({ topic: "terminal.sessions" }, (event) => {
    if (event.type === "terminal.sessions.unavailable") {
      inventory.unavailable(options.host.name);
    } else if (event.type === "terminal.sessions.snapshot" && Array.isArray(event.session_ids)) {
      const ids = event.session_ids.filter(isCanonicalUuid);
      const ended = Array.isArray(event.ended_sessions) ? event.ended_sessions.flatMap((value) => {
        if (!value || typeof value !== "object") return [];
        const row = value as { session_id?: unknown; status?: unknown };
        return isCanonicalUuid(row.session_id) && Number.isSafeInteger(row.status)
          && Number(row.status) >= -2147483648 && Number(row.status) <= 2147483647
          ? [{ id: row.session_id, status: Number(row.status) }]
          : [];
      }) : [];
      for (const row of inventory.reconcile(options.host.name, ids, ended)) {
        sessions.markGone(options.host.name, row.id, row.status);
      }
    }
  });
  const store: CanvasStore = options.previewStore ?? new ServerCanvasStore(connection, options.accountId, (definitive, _delayed, capacity) => {
    if (disposed) return;
    if (capacity) core.toast.show({ message: "This tab has too many unsaved layout changes. Connect before making more.", tone: "error", duration: 0 });
    else if (definitive) core.toast.show({ message: "That layout change was not saved. The saved layout is back.", tone: "error", duration: 5000 });
    // A delayed save (`_delayed`) gets no toast of its own: the persistent "Not saved" status below is shown for exactly as long as
    // the layout is waiting and already says to keep the tab open. A second transient toast said the same and stacked on it (#377).
  }, options.onSessionRevoked, (look) => {
    if (!disposed) lookBridge()?.lookRefused(look);
  }, () => {
    if (!disposed) core.toast.show({ message: "A layout change may not have saved. The saved layout is shown.", tone: "error", duration: 5000 });
  });
  const pendingNotice = mountToast(core.stage, { aboveNotifications: true });
  // Shown only when an edit is still unsaved after about a second, so a normal move never flashes it (D358).
  const pendingWatch = watchPendingNotice(() => store.pending === true, {
    show: () => { pendingNotice.show({ message: "Not saved — keep this tab open", icon: ICON_INFO, duration: 0 }); },
    hide: () => { pendingNotice.dismiss(); },
  });
  const offPending = store.onPending?.(() => pendingWatch.update()); pendingWatch.update();

  // A ready result carries the admitted UUID; labels are only presentation.
  // The real provisioning glue loads with the wizard on first use, then stays for the page (D188 deferred budget).
  let provisioning: Promise<ProvisioningService> | undefined;
  const loadProvisioning = (): Promise<ProvisioningService> =>
    (provisioning ??= onDemand(() => import("./addhost/real.on-demand")).then((m) =>
      m.createRealProvisioning()).catch((e: unknown) => { provisioning = undefined; throw e; }));
  const authority = createAuthorityControl(core, {
    service: loadProvisioning,
    // Hosts other than this server itself: only they have connections that a restart locks.
    hasRemoteHosts: () => sessions.hosts().some((entry) => entry.id !== "embedded"),
    onHostsChange: (listener) => sessions.onChange(listener),
  });
  // The server acknowledges after installing each authorized watch, including on reconnect.
  // On return to the tab, resubscribe to cover changes the hidden viewer did not receive.
  const inboxSources = new Set<() => void>();
  const inboxReaders = new Set<() => Promise<void>>();
  let inboxDisposed = false;
  /** Turn one payload-free subscription into visible reads. */
  const bindInbox = (topic: string, source: { refresh(): Promise<void>; dispose(): void }): void => {
    const subscription = connection.subscribe({ topic }, () => {
      if (document.visibilityState === "visible") void source.refresh();
    });
    const onVisibility = (): void => {
      if (document.visibilityState === "visible") subscription.resync();
    };
    document.addEventListener("visibilitychange", onVisibility);
    inboxReaders.add(() => source.refresh());
    inboxSources.add(() => {
      subscription();
      document.removeEventListener("visibilitychange", onVisibility);
      source.dispose();
    });
  };
  whenIdle(() => {
    void onDemand(() => import("./access-left.on-demand")).then((module) => {
      if (!inboxDisposed) bindInbox("remote.access-reports", module.createAccessReportInbox(core, module.serverAccessReports()));
    }).catch(() => undefined);
    void onDemand(() => import("./devices-waiting.on-demand")).then((module) => {
      if (!inboxDisposed) bindInbox("auth.device-waiting", module.createDevicesWaitingInbox(core, module.serverDevicesWaiting()));
    }).catch(() => undefined);
  }, 1000);
  /** Release both Inbox subscriptions when the product canvas goes away. */
  const disposeInbox = (): void => {
    inboxDisposed = true;
    for (const dispose of inboxSources) dispose();
    inboxSources.clear();
    inboxReaders.clear();
  };
  /** Read both Inbox sources now: the shell asks after a person's own action, where no server notice is due. */
  const refreshInbox = (): void => { for (const refresh of inboxReaders) void refresh(); };
  let welcomedOnce = false;
  const offAuthorityWelcome = connection.onWelcome(() => {
    // A restart can lock the CA while this page retains its old unlocked state.
    // Refresh independently of terminal replay; the existing shared action owns unlock.
    if (welcomedOnce) void authority.refresh();
    welcomedOnce = true;
  });
  let readyRemoval: import("./context").Adapters["hostRemoval"];
  const removal: NonNullable<import("./context").Adapters["hostRemoval"]> = { label: () => readyRemoval?.label(), forget: (id, name, anchor, returnFocus) => readyRemoval?.forget?.(id, name, anchor, returnFocus), remove: (id, name, anchor, returnFocus, confirmed) => readyRemoval?.remove(id, name, anchor, returnFocus, confirmed) ?? Promise.resolve({ state: "refused" as const, message: "Device removal is still loading. Try again in a moment." }) };
  const offStartup = connection.onWelcome(() => {
    startup.welcomed();
    updateShellLink({ status: "connected", path: "Via coordinator" });
  });
  const saved = await store.load();
  offStartup();
  startup.dispose();
  startupOver = true;
  // Registry metadata is optional chrome: load it once the layout and styles are in so it never delays the first terminal (#573).
  void onDemand(() => import("./host-removal.on-demand")).then((module) => module.createHostRemoval(core, (id) => {
    setupPendingHostIds.delete(id);
    sessions.forgetHost(id);
  })).then((adapter) => { readyRemoval = adapter; core.refreshPalette(); });
  const offTakeoverWelcome = connection.onWelcome(() => takeover.welcomed());
  /** Ends the takeover toast and its listeners (both teardown paths). */
  const disposeTakeover = (): void => { offTakeoverWelcome(); document.removeEventListener("visibilitychange", onTakeoverVisibility); takeover.dispose(); offSetupNotice(); };
  if (options.isCurrent?.() === false) {
    disposed = true; disposeTakeover(); offPending?.(); pendingWatch.dispose(); pendingNotice.dispose(); store.dispose?.(); offRoundTrip(); offSessionInventory(); offAuthorityWelcome(); authority.dispose(); disposeInbox(); inventory.dispose(); sessions.dispose(); connection.dispose();
    throw Error("The signed-in screen changed while layout was loading.");
  }
  // Positions the person pinned in the Mesh graph come back from the canvas document (D180).
  const savedMesh = saved?.views.find((v) => v.id === "mesh");
  const mesh = createLazyMeshApi({
    transport: connectionTransport(connection, "welcome"),
    pins: savedMesh?.layout.type === "graph" ? savedMesh.layout.pinned : {},
  });
  // The account model and the Settings → Account rows are their own chunk (#330): they stay out of the critical class. It is
  // fetched with the card's code once the canvas is up, or at once when Settings → Account opens first. The shell rows below
  // are all that Settings needs synchronously: a row whose text is still undefined stays hidden and draws when the chunk lands.
  const person = options.person;
  let accountLoaded: import("./account/session.on-demand").AccountSession | undefined;
  let accountLoading: Promise<import("./account/session.on-demand").AccountSession> | undefined;
  const shellListeners = new Set<() => void>();
  const loadAccount = (): Promise<import("./account/session.on-demand").AccountSession> => accountLoading ??= onDemand(() => import("./account/session.on-demand")).then((module) => {
    const session = module.createAccountSession({ person: person!, accountId: options.accountId, lifetime: () => store.lifetime ?? options.sessionIncarnation, toast: core.toast });
    accountLoaded = session;
    // One subscription covers both rows: the model drives the text, and the passkey row's own busy state reports through it.
    session.statuses[0]?.onChange(() => { for (const listener of shellListeners) listener(); });
    for (const listener of shellListeners) listener();
    return session;
  }, (error: unknown) => { accountLoading = undefined; throw error; });
  const shellRow = (index: number, id: string, title: string): StatusActionPref => ({
    id, title,
    text: () => accountLoaded?.statuses[index]?.text(),
    action: () => accountLoaded?.statuses[index]?.action(),
    act: () => accountLoaded?.statuses[index]?.act(),
    refresh: () => undefined,
    onChange: (listener) => { shellListeners.add(listener); return () => { shellListeners.delete(listener); }; },
  });
  const accountStatuses: SettingsSource["accountStatuses"] = person ? () => {
    void loadAccount().catch(() => { /* the rows stay hidden; opening Settings again retries */ });
    return [shellRow(0, "passkeys", "Passkeys"), shellRow(1, "recovery", "Recovery key")];
  } : undefined;
  /** Signs in with a passkey (the server wants a recent one for an owner change) and waits until the reconnected socket carries it. */
  const confirmAndReconnect = async (): Promise<void> => {
    const [{ loginWithPasskey }, { deviceName }] = await Promise.all([onDemand(() => import("../auth")), onDemand(() => import("../onboarding"))]);
    await loginWithPasskey(deviceName());
    await new Promise<void>((resolve, reject) => {
      const timer = window.setTimeout(() => { off(); reject(new Error("no reconnect")); }, 8000);
      let off = (): void => undefined;
      let dropped = false;
      off = connection.onWelcome(() => { if (!dropped) return; window.clearTimeout(timer); off(); resolve(); });
      dropped = true;
      connection.forceDrop();
    });
  };
  // The Browser Extension window asks for the same passkey sheet when linking a browser needs the admin window (#580, J1879).
  const unregisterExtensionConfirm = registerExtensionConfirm(() => confirmAndReconnect());
  /** The real Secrets source this page made, if any; disposed with the shell. */
  let liveSecrets: LiveVaultSource | undefined;
  /** Where the Secrets windows report each press or key, the uses that keep the idle lock from locking (#830, D503). */
  const secretsActivity = new EventTarget();
  // Screen Sharing has no switch while it has no private path (#893): its Settings window shows a note instead. The Secrets
  // Unlock window reads the vault source when it draws, because the live one is made below, once the shell module loads.
  const productRows = createProductRows(
    () => options.peopleAdmin !== false, options.peopleAdmin === true, () => options.secrets ?? liveSecrets,
  );
  // Desktop streams and their icon calls have their own lazy socket. A video
  // frame already queued in TCP cannot hold a terminal reply behind it.
  const appWindows = createAppWindowsAdapter(connection, () => new MuxConnection({
    desktop: () => true,
    ...(options.sessionIncarnation ? { sessionIncarnation: options.sessionIncarnation } : {}),
  }));
  const settings: SettingsSource = { sections: [], ...productRows, ...(accountStatuses ? { accountStatuses, accountRefresh: () => {
    void loadAccount().then((session) => session.model.refresh?.()).catch(() => undefined);
  } } : {}) };
  const bridge = lookBridge();
  let lookDocument: CanvasDocument = store.current?.() ?? saved ?? { format: FORMAT, version: VERSION, revision: 0, views: [] };
  // Workspaces have their own store. Submit only a look edit against the latest canvas projection.
  const offLookEdit = bridge?.onChange(() => {
    const look = bridge.snapshot();
    if (!look) return;
    const before = store.current?.() ?? lookDocument;
    lookDocument = { ...before, look };
    void store.save(lookDocument, undefined, before);
  });
  /** Apply the journal projection and confirm it only once the store has no pending edits. */
  const readLook = (): void => {
    lookDocument = store.current?.() ?? lookDocument;
    bridge?.apply(lookDocument.look);
    if (store.pending !== true) bridge?.confirmed(lookDocument.look);
  };
  const offLookRead = store.subscribe(readLook);
  readLook();
  /** The experimental frame uses the existing connection, with independent teardown. */
  const release = (): void => {
    disposed = true;
    unregisterExtensionConfirm();
    offLookEdit?.();
    offLookRead();
    store.dispose?.();
    offShellWelcome();
    offHosts?.();
    disposeTakeover(); offPending?.(); pendingWatch.dispose(); pendingNotice.dispose();
    offRoundTrip(); offSessionInventory(); offAuthorityWelcome(); authority.dispose();
    disposeInbox(); startupHints.dispose();
    appWindows.dispose(); mesh.dispose(); inventory.dispose(); sessions.dispose(); connection.dispose();
    linkListeners.clear(); setupPendingHostIds.clear();
  };
  startHosts = () => {
    if (disposed || hostsStarted) return;
    hostsStarted = true;
    void import("./sessions/hosts").then(({ syncAdmittedHosts }) => {
      if (disposed) return;
      offHosts = syncAdmittedHosts(connection, { replaceHosts(hosts) {
        for (const host of hosts) setupPendingHostIds.delete(host.id);
        sessions.replaceHosts(hosts, [...setupPendingHostIds]);
      } });
    }, () => { hostsStarted = false; });
  };
  const offShellWelcome = connection.onWelcome(() => {
    updateShellLink({ status: "connected", path: "Via coordinator" });
    startHosts();
  });
  let dropStyles: (() => void) | undefined;
  try {
    const { mountProductShell, loadShellStyles } = await shellModule;
    dropStyles = await loadShellStyles();
    if (options.isCurrent?.() === false) throw new Error("The signed-in screen changed while the shell was loading.");
    const setupHandoffs: HostSetupHandoffs = new Map();
    // The real Secrets source is built only where the vault module ships; its code and the module load on demand (#830).
    // The define is tested first: in a build without the module it is `null`, so the whole branch folds away at build time
    // and the on-demand chunk is never emitted; `options.secrets` (a preview or test source) is a run-time value.
    liveSecrets = typeof __SECRETS_MODULE__ !== "undefined" && __SECRETS_MODULE__ && !options.secrets
      ? (await onDemand(() => import("../shell/sections/secrets-live.on-demand"))).createLiveSecrets({
        accountId: options.accountId,
        call: (actionId, input) => connection.call(actionId, input),
        hosts: () => sessions.hosts().map((host) => host.id).filter((id) => id !== "embedded"),
        activity: secretsActivity,
      })
      : undefined;
    const secrets = options.secrets ?? liveSecrets;
    const shell = await mountProductShell({
      core, connection, mesh, peopleAdmin: options.peopleAdmin === true,
      ...(options.person ? { person: options.person } : {}),
      ...(options.workspace ? { workspace: options.workspace } : {}),
      ...(secrets ? { secrets, secretsActivity } : {}),
      ...(options.publish ? { publish: options.publish } : {}),
      ...(options.containers ? { containers: options.containers } : {}),
      console: {
        sessions, inventory, authority, appWindows, setupHandoffs, canManageHosts: () => removal.label() !== undefined,
        ownDevice: { name: options.host.name, get: () => sessions.ownDevice(), choose: (id) => sessions.chooseOwnDevice(id) },
      },
      addHosts: { core, sessions, setupPendingHostIds, setupHandoffs, removal, authority },
      settings: { settings, appWindows, startupHints, authority }, rows: productRows, refreshInbox,
      connectionSource: {
        read: () => shellLink,
        subscribe(listener) { linkListeners.add(listener); return () => linkListeners.delete(listener); },
      },
    }, options.isCurrent);
    // Sign-out and an account change dispose the shell, which locks Secrets: the module forgets every key.
    return { sessions, connection, dispose() { shell.dispose(); liveSecrets?.dispose(); dropStyles?.(); release(); } };
  } catch (error) {
    liveSecrets?.dispose();
    dropStyles?.();
    release();
    throw error;
  }
}

/** Publishes terminal inspection only after the explicit product fixture opens its first PTY. */
export function exposeProductTerminal(client: TerminalClient): void {
  window.__tracerProductTestDouble = {
    isConnected: () => client.isConnected,
    dropConnection: () => client.forceDrop(),
    screenText: () => client.readScreenText(),
    terminalLinks: () => client.linksOnScreen(),
    rendererMetrics: () => client.rendererMetrics,
  };
}
