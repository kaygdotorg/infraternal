/** Every stream state says something honest and never leaves a live-looking frozen frame. */
import { expect, test } from "bun:test";
import { controlLine, describe, onConnection, permissionHint, retryable, type StreamState } from "./status";
import { parseStatus } from "./stream";

const ctx = { machine: "studio-mac", app: "Editor", screen: false };

test("a live window keeps its picture and shows nothing over it", () => {
  const v = describe({ kind: "live" }, ctx);
  expect(v).toEqual({ dot: "live", keepPicture: true });
});

test("connecting shows a spinner card and no picture", () => {
  const v = describe({ kind: "connecting" }, ctx);
  expect(v.dot).toBe("connecting");
  expect(v.keepPicture).toBe(false);
  expect(v.card?.mark).toBe("spinner");
  expect(v.card?.title).toBe("Opening Editor");
});

test("paused and reconnecting keep only a dimmed memory and say so in the pill, never in a text strip", () => {
  const paused = describe({ kind: "paused" }, ctx);
  expect(paused.dim).toBe(true);
  expect(paused.mark?.glyph).toBe("paused");
  expect(paused.mark?.tip).toContain("Editor is not drawn");
  expect(paused.keepPicture).toBe(true);
  expect(paused.card).toBeUndefined();
  const re = describe({ kind: "reconnecting" }, ctx);
  expect(re.dot).toBe("connecting");
  expect(re.dim).toBe(true);
  expect(re.keepPicture).toBe(true);
  expect(re.card).toBeUndefined();
  // No state has a text strip over the picture any more.
  expect(Object.keys(paused).concat(Object.keys(re))).not.toContain("strip");
});

test("a console user change says the person at the machine changed, in one line, and names the app as still open (#146)", () => {
  const card = describe({ kind: "closed", why: "console-user-changed" }, ctx).card!;
  expect(card).toMatchObject({ title: "The person at studio-mac changed", hint: "Editor is still open on studio-mac. Open it again to see it.", action: { id: "close" } });
  expect(card.title).not.toContain("closed");
  expect(describe({ kind: "closed", why: "console-user-changed" }, { ...ctx, screen: true }).card?.hint).toBe("Open the screen again to see it.");
  expect(describe({ kind: "closed", why: "console-user-changed" }, ctx).keepPicture).toBe(false);
});

test("a closed app, a missing permission, an unsupported browser and a failure each name the cause and the next step", () => {
  expect(describe({ kind: "closed" }, ctx).card).toMatchObject({ title: "Editor was closed", action: { id: "close" } });
  const perm = describe({ kind: "permission", what: "Screen Recording" }, ctx);
  expect(perm.card?.hint).toContain("System Settings, Privacy & Security, Screen & System Audio Recording");
  expect(perm.card?.action?.id).toBe("retry");
  expect(describe({ kind: "unsupported", reason: "decoder" }, ctx).card?.title).toBe("This browser can't show app windows");
  expect(describe({ kind: "failed", reason: "unreachable" }, ctx).card?.title).toBe("studio-mac can't be reached");
  expect(describe({ kind: "failed", reason: "decode" }, ctx).card?.title).toBe("Couldn't decode the video stream");
  expect(describe({ kind: "failed", reason: "refused" }, ctx).card?.title).toBe("Couldn't open Editor");
  expect(describe({ kind: "closed" }, { ...ctx, screen: true }).card?.title).toBe("The screen is not available");
});

test("the permission words name the capture app and the pane this Mac's System Settings shows", () => {
  const control = (macos?: number) => permissionHint("Accessibility", "studio-mac", macos);
  expect(control(27)).toContain("open System Settings, Privacy & Security, Device Control and Data Access, and turn on InfraternalCaptureHelper.");
  expect(control(26)).toContain("open System Settings, Privacy & Security, Accessibility, and turn on InfraternalCaptureHelper.");
  // Until the Mac has said its version, no pane is named.
  expect(control()).toContain("open System Settings, Privacy & Security, and let InfraternalCaptureHelper use Accessibility.");
  expect(control()).not.toContain("Device Control");
  expect(permissionHint("Screen Recording", "studio-mac", 27)).toContain("Privacy & Security, Screen & System Audio Recording, and turn on InfraternalCaptureHelper.");
  expect(permissionHint("Screen Recording", "studio-mac")).toContain("Privacy & Security, Screen & System Audio Recording, and turn on InfraternalCaptureHelper.");
  expect(permissionHint("Screen Recording", "studio-mac", 14)).toContain("Privacy & Security, Screen Recording, and turn on InfraternalCaptureHelper.");
  expect(describe({ kind: "permission", what: "Accessibility" }, { ...ctx, macos: 27 }).card?.hint).toBe(permissionHint("Accessibility", ctx.machine, 27));
  expect(controlLine({ kind: "view-only", why: "accessibility" }, "studio-mac", 27)?.text).toBe(control(27));
});

test("an accessibility hint says the person can still watch", () => {
  expect(permissionHint("Accessibility", "studio-mac")).toContain("You can still watch");
});

test("only a failure or a missing permission can be tried again", () => {
  const all: StreamState[] = [{ kind: "idle" }, { kind: "connecting" }, { kind: "live" }, { kind: "paused" }, { kind: "reconnecting" }, { kind: "closed" }, { kind: "permission", what: "Screen Recording" }, { kind: "unsupported", reason: "codec" }, { kind: "failed", reason: "refused" }];
  expect(all.filter(retryable).map((s) => s.kind)).toEqual(["permission", "failed"]);
});

test("a dropped connection never leaves a window looking live", () => {
  expect(onConnection({ kind: "live" }, false, true)).toEqual({ kind: "reconnecting" });
  expect(onConnection({ kind: "connecting" }, false, false)).toEqual({ kind: "connecting" });
  expect(onConnection({ kind: "reconnecting" }, true, true)).toEqual({ kind: "connecting" });
  expect(onConnection({ kind: "closed" }, true, true)).toEqual({ kind: "closed" });
  expect(onConnection({ kind: "paused" }, false, true)).toEqual({ kind: "paused" });
});

test("the control line is quiet text only when there is something to say", () => {
  expect(controlLine({ kind: "none" }, "m")).toBeUndefined();
  expect(controlLine({ kind: "controlled" }, "m")?.text).toBe("Controlled from infraternal");
  expect(controlLine({ kind: "view-only", why: "rights" }, "m")?.text).toBe("View only");
  expect(controlLine({ kind: "view-only", why: "accessibility" }, "studio-mac")).toEqual({ text: permissionHint("Accessibility", "studio-mac"), mark: "view" });
  expect(controlLine({ kind: "paused", untilMs: 1 }, "studio-mac")?.text).toBe("Paused while someone uses studio-mac");
});

test("the machine's status is read only where it says something, and bounded", () => {
  expect(parseStatus({ state: "capturing" })).toEqual({});
  expect(parseStatus({ state: "gone" })).toEqual({ gone: true });
  expect(parseStatus({ state: "permission_missing", permission: "accessibility" })).toEqual({ permission: "Accessibility" });
  expect(parseStatus({ input: { pause_remaining_ms: 1500 } })).toEqual({ inputPausedMs: 1500 });
  expect(parseStatus({ input: { pause_remaining_ms: 1e9 } })).toEqual({});
  expect(parseStatus("nonsense")).toEqual({});
});
