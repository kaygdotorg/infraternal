/** Pending edits stay with their original authenticated lifetime across reconnects (D312, R250-02). */
import { expect, test } from "bun:test";
import { ServerCanvasStore, type LayoutTransport } from "./server-store";
import { LayoutJournal } from "./journal";
import { announceSignedInAgain, retractSignedInAgain } from "../../session-lifetime";
import type { CanvasDocument } from "./schema";

const document = (name = "Saved"): CanvasDocument => ({ format: "infraternal.canvas", version: 1, revision: 1, views: [{ id: "console", kind: "console", name, cell: { x: 0, y: 0 }, layout: { type: "tiled", columns: [] } }] });
/** This page's own passkey sign-in, as `auth.ts` announces it. */
const confirm = (userId = "session-test"): void => announceSignedInAgain({ userId, incarnation: "confirmed" });
const emptyDocument = (): CanvasDocument => ({ format: "infraternal.canvas", version: 1, revision: 0, views: [] });
class Transport implements LayoutTransport {
  sessionIncarnation: string | undefined = "original";
  isWelcomed = true;
  calls: Record<string, unknown>[] = [];
  event: (event: Record<string, unknown>) => void = () => {};
  open = () => {};
  call(_action: string, input: Record<string, unknown>): Promise<Record<string, unknown>> { this.calls.push(input); return new Promise(() => {}); }
  subscribe(_filter: { topic: string }, event: (event: Record<string, unknown>) => void, open?: () => void) {
    this.event = event; this.open = open ?? (() => {}); this.open();
    return Object.assign(() => {}, { resync: () => this.open() });
  }
  snapshot(value = document()): void { this.event({ type: "canvas.layout.snapshot", revision: 1, document: value, initialized: true }); }
}
for (const replacement of ["original", "replacement"]) test(`reconnect ${replacement} fences unsent work before the snapshot pump`, async () => {
  const transport = new Transport(); let lost = 0;
  const store = new ServerCanvasStore(transport, "session-test", () => {}, (work) => { if (work === "unsent") lost++; });
  try {
    transport.snapshot(); transport.isWelcomed = false;
    const next = document(); next.views[0]!.name = "Unconfirmed"; await store.save(next);
    expect(store.pending).toBe(true); expect(transport.calls).toHaveLength(0);
    transport.sessionIncarnation = replacement; transport.isWelcomed = true; transport.open(); transport.snapshot();
    if (replacement === "original") {
      expect(transport.calls).toHaveLength(1); expect(transport.calls[0]!.session_incarnation).toBe("original"); expect(lost).toBe(0);
    } else {
      expect(transport.calls).toHaveLength(0); expect(store.pending).toBe(false); expect(lost).toBe(1); expect(store.current()).toEqual(emptyDocument());
      await store.save(next); expect(store.pending).toBe(false); expect(store.current()).toEqual(emptyDocument()); expect(transport.calls).toHaveLength(0);
    }
  } finally { store.dispose(); }
});

test("queued work with no original binding cannot adopt a later incarnation", async () => {
  const transport = new Transport(); transport.sessionIncarnation = undefined;
  let lost = 0;
  const store = new ServerCanvasStore(transport, "session-test", () => {}, (work) => { if (work === "unsent") lost++; });
  try {
    transport.snapshot(); transport.isWelcomed = false;
    const next = document(); next.views[0]!.name = "Unbound edit"; await store.save(next);
    transport.sessionIncarnation = "replacement"; transport.isWelcomed = true; transport.open(); transport.snapshot(document("Replacement account"));
    expect(transport.calls).toHaveLength(0); expect(store.pending).toBe(false); expect(lost).toBe(1);
    expect(store.current()).toEqual(emptyDocument());
  } finally { store.dispose(); }
});

test("a session-incarnation change ends the old canvas and refuses later edits", async () => {
  const transport = new Transport(); const lost: string[] = [];
  const store = new ServerCanvasStore(transport, "session-test", () => {}, (work) => { lost.push(work); });
  try {
    transport.snapshot();
    transport.sessionIncarnation = "replacement";
    transport.open();
    transport.snapshot(document("Replacement account"));
    expect(lost).toEqual(["none"]);
    expect(store.pending).toBe(false);
    expect(store.current()).toEqual(emptyDocument());
    await store.save(document("Late edit"));
    expect(store.pending).toBe(false);
    expect(store.current()).toEqual(emptyDocument());
    expect(transport.calls).toHaveLength(0);
  } finally { store.dispose(); }
});

test("a revoked store does not adopt a replacement account snapshot", () => {
  const transport = new Transport();
  const store = new ServerCanvasStore(transport, "session-test");
  try {
    transport.snapshot();
    transport.sessionIncarnation = "replacement";
    transport.open();
    transport.snapshot(document("Replacement account"));
    expect(store.current()).toEqual(emptyDocument());
  } finally { store.dispose(); }
});

for (const welcomed of ["confirmed", "replacement"]) test(`after this page's own confirmation a welcome as ${welcomed} ${welcomed === "confirmed" ? "continues the canvas" : "still ends it"} (#706)`, async () => {
  const transport = new Transport(); const lost: string[] = [];
  const store = new ServerCanvasStore(transport, "session-test", () => {}, (work) => { lost.push(work); });
  try {
    transport.snapshot(); transport.isWelcomed = false;
    const next = document(); next.views[0]!.name = "Unconfirmed"; await store.save(next);
    confirm();
    transport.sessionIncarnation = welcomed; transport.isWelcomed = true; transport.open(); transport.snapshot();
    if (welcomed === "confirmed") {
      expect(lost).toEqual([]); expect(transport.calls).toHaveLength(1); expect(transport.calls[0]!.session_incarnation).toBe("confirmed"); expect(store.pending).toBe(true);
    } else {
      expect(lost).toEqual(["unsent"]); expect(transport.calls).toHaveLength(0); expect(store.current()).toEqual(emptyDocument());
    }
  } finally { store.dispose(); }
});

test("a reconnect before the confirmed session is used keeps the old lifetime, and the confirmed one is still accepted (#706)", async () => {
  const transport = new Transport(); const lost: string[] = [];
  const store = new ServerCanvasStore(transport, "session-test", () => {}, (work) => { lost.push(work); });
  try {
    transport.snapshot();
    confirm();
    transport.open(); transport.snapshot();
    transport.sessionIncarnation = "confirmed"; transport.open(); transport.snapshot();
    expect(lost).toEqual([]); expect(store.current()).toEqual(document());
  } finally { store.dispose(); }
});

test("a canvas with no lifetime of its own adopts none from a confirmation (#706)", async () => {
  const transport = new Transport(); transport.sessionIncarnation = undefined;
  const lost: string[] = [];
  const store = new ServerCanvasStore(transport, "session-test", () => {}, (work) => { lost.push(work); });
  try {
    transport.snapshot(); transport.isWelcomed = false;
    const next = document(); next.views[0]!.name = "Unbound edit"; await store.save(next);
    confirm();
    transport.sessionIncarnation = "confirmed"; transport.isWelcomed = true; transport.open();
    expect(lost).toEqual(["unsent"]); expect(transport.calls).toHaveLength(0);
  } finally { store.dispose(); }
});

class ReceiptTransport extends Transport {
  receipts: Array<(result: Record<string, unknown>) => void> = [];
  override call(_action: string, input: Record<string, unknown>): Promise<Record<string, unknown>> {
    this.calls.push(input); return new Promise((resolve) => { this.receipts.push(resolve); });
  }
}
const revokeAfter = async (receipt: boolean): Promise<string[]> => {
  const transport = new ReceiptTransport(); const work: string[] = [];
  const store = new ServerCanvasStore(transport, "session-test", () => {}, (value) => { work.push(value); });
  try {
    transport.snapshot();
    const next = document(); next.views[0]!.name = "Renamed"; await store.save(next);
    expect(transport.calls).toHaveLength(1);
    // R250-R3-01: the receipt arrives, its ordered event does not, then the sign-in is replaced.
    if (receipt) { transport.receipts[0]!({ revision: 2 }); await Promise.resolve(); await Promise.resolve(); }
    transport.sessionIncarnation = "replacement"; transport.open();
    return work;
  } finally { store.dispose(); }
};
test("R250-R3-01: a server-confirmed edit is never reported as lost on session replacement", async () => {
  expect(await revokeAfter(true)).toEqual(["none"]);
});
test("a sent edit without a receipt is reported as uncertain, not lost", async () => {
  expect(await revokeAfter(false)).toEqual(["unconfirmed"]);
});

/** A store with one sent edit and, optionally, its receipt, on a transport whose replies the test controls. */
const sentEdit = async (receipt: boolean) => {
  const transport = new ReceiptTransport(); const lost: string[] = []; let uncertain = 0;
  const store = new ServerCanvasStore(transport, "session-test", () => {}, (work) => { lost.push(work); }, () => {}, () => { uncertain++; });
  transport.snapshot();
  const next = document(); next.views[0]!.name = "Renamed"; await store.save(next);
  if (receipt) { transport.receipts[0]!({ revision: 2 }); await Promise.resolve(); await Promise.resolve(); }
  return { transport, store, lost, uncertain: () => uncertain, next };
};
/** The page confirms with a passkey, and the connection comes back welcomed under the new lifetime. */
const reconnectConfirmed = (transport: Transport): void => {
  transport.isWelcomed = false; confirm();
  transport.sessionIncarnation = "confirmed"; transport.isWelcomed = true; transport.open(); transport.snapshot();
};

test("a sent edit without a receipt is not sent again under the confirmed lifetime, and is reported as uncertain (#706)", async () => {
  const { transport, store, lost, uncertain } = await sentEdit(false);
  try {
    reconnectConfirmed(transport);
    expect(transport.calls).toHaveLength(1); expect(store.pending).toBe(false); expect(uncertain()).toBe(1); expect(lost).toEqual([]);
    // The saved layout is what is drawn, and the next edit goes out under the new lifetime.
    expect(store.current()).toEqual(document());
    const later = document(); later.views[0]!.name = "Later"; await store.save(later);
    expect(transport.calls).toHaveLength(2); expect(transport.calls[1]!.session_incarnation).toBe("confirmed");
  } finally { store.dispose(); }
});

test("a sent edit with a receipt is neither sent again nor reported after a confirmation (#706)", async () => {
  const { transport, store, uncertain } = await sentEdit(true);
  try {
    reconnectConfirmed(transport);
    expect(transport.calls).toHaveLength(1); expect(uncertain()).toBe(0);
  } finally { store.dispose(); }
});

test("an ordinary reconnect still sends an unanswered edit again and reports nothing (#706)", async () => {
  const { transport, store, uncertain } = await sentEdit(false);
  try {
    transport.open(); transport.snapshot();
    expect(transport.calls).toHaveLength(2); expect(transport.calls[1]!.op_id).toBe(transport.calls[0]!.op_id); expect(uncertain()).toBe(0);
  } finally { store.dispose(); }
});

test("only a sent import without a receipt is dropped (#706)", () => {
  const journal = () => new LayoutJournal({ canonical: emptyDocument(), pending: [], unresolved: new Set(), migration: { op_id: "import", document: document() } });
  const unsent = journal();
  expect(unsent.dropUnconfirmed()).toBe(false); expect(unsent.migration).toBeDefined();
  const sent = journal(); sent.accept({ type: "canvas.layout.snapshot", revision: 0, document: emptyDocument(), initialized: false });
  expect(sent.next()).toBeDefined();
  expect(sent.dropUnconfirmed()).toBe(true); expect(sent.migration).toBeUndefined();
});

test("another account's confirmation changes nothing, so its lifetime still ends the canvas (#706)", async () => {
  const transport = new Transport(); const lost: string[] = [];
  const store = new ServerCanvasStore(transport, "session-test", () => {}, (work) => { lost.push(work); });
  try {
    transport.snapshot();
    confirm("someone-else");
    expect(store.lifetime).toBe("original");
    transport.sessionIncarnation = "confirmed"; transport.open();
    expect(lost).toEqual(["none"]); expect(store.current()).toEqual(emptyDocument());
  } finally { store.dispose(); }
});

test("the canvas names the confirmed lifetime at once, and stops listening when it is disposed (#706)", () => {
  const open = new ServerCanvasStore(new Transport(), "session-test");
  const closed = new ServerCanvasStore(new Transport(), "session-test");
  closed.dispose();
  try {
    confirm();
    expect(open.lifetime).toBe("confirmed"); expect(closed.lifetime).toBe("original");
  } finally { open.dispose(); }
});

test("a confirmation that fails after its announcement leaves the canvas on its own lifetime (#706)", async () => {
  const transport = new Transport(); const lost: string[] = [];
  const store = new ServerCanvasStore(transport, "session-test", () => {}, (work) => { lost.push(work); });
  try {
    transport.snapshot();
    confirm();
    expect(store.lifetime).toBe("confirmed");
    // The unlock failed and the new session was rolled back, for this account and for another one.
    retractSignedInAgain({ userId: "someone-else", incarnation: "confirmed" });
    expect(store.lifetime).toBe("confirmed");
    retractSignedInAgain({ userId: "session-test", incarnation: "confirmed" });
    expect(store.lifetime).toBe("original");
    // A welcome under the dead label no longer continues the canvas.
    transport.sessionIncarnation = "confirmed"; transport.open();
    expect(lost).toEqual(["none"]);
  } finally { store.dispose(); }
});
