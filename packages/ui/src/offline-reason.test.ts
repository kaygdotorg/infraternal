/** The three offline cases and their sentences (offline-reason.ts, #769). */
import { expect, test } from "bun:test";
import { offlineReason, offlineSentence } from "./offline-reason";

test("only a browser that knows it is offline counts as no network", () => {
  expect(offlineReason(false)).toBe("no-network");
  expect(offlineReason(true)).toBe("server-unreachable");
});

test("each case has its own sentence from the offline-first report", () => {
  expect(offlineSentence("no-network")).toBe("Needs a connection.");
  expect(offlineSentence("server-unreachable")).toBe("Needs the server, which is not reachable. Your machines keep working.");
  expect(offlineSentence("machine-unreachable", { machine: "build01", lastSeen: "14:02" })).toBe("Needs build01 to be online. Last seen 14:02.");
  expect(offlineSentence("machine-unreachable", { machine: " " })).toBe("Needs this machine to be online.");
});
