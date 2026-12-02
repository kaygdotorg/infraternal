// SPDX-License-Identifier: AGPL-3.0-only
/** @file Check the actual deferred files and run a query through the built worker. */
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { SEARCH_LOADER_PATH, SEARCH_WASM_PATH, SEARCH_WORKER_PATH, type SearchCommand, type SearchReply } from "./src/search-wire";

/** Run the shipped worker with two known rows. Reject an incomplete or incompatible bundle. */
export async function verifySearchWorker(dist: string): Promise<void> {
  for (const name of [SEARCH_LOADER_PATH, SEARCH_WASM_PATH, SEARCH_WORKER_PATH]) {
    const file = Bun.file(resolve(dist, name));
    if (!await file.exists() || file.size === 0) throw new Error(`missing search asset ${name}`);
  }
  const worker = new Worker(pathToFileURL(resolve(dist, SEARCH_WORKER_PATH)));
  try {
    await request(worker, { kind: "begin" });
    await request(worker, { kind: "append", json: JSON.stringify([{ id: 7, text: "Mesh" }, { id: 9, text: "Keys" }]) });
    await request(worker, { kind: "commit" });
    const initial = await request(worker, { kind: "window", text: "mesh", ranked: false, offset: 0, limit: 1 });
    const reply = initial ?? await request(worker, { kind: "step" });
    if (typeof reply !== "object" || !("ids" in reply) || reply.ids.length !== 1 || reply.ids[0] !== 7 || reply.more) {
      throw new Error("compiled search worker returned the wrong window");
    }
  } finally {
    worker.terminate();
  }
}

/** Exchange a command with the emitted worker and fail the build on bad assets or replies. */
function request(worker: Worker, command: SearchCommand): Promise<Extract<SearchReply, { ok: true }>["value"]> {
  return new Promise((resolveReply, reject) => {
    const timeout = setTimeout(() => reject(new Error("compiled search worker did not respond")), 15_000);
    worker.onmessage = ({ data }: MessageEvent<SearchReply>) => {
      clearTimeout(timeout);
      if (data.ok) resolveReply(data.value);
      else reject(new Error(data.error));
    };
    worker.onerror = (event) => {
      clearTimeout(timeout);
      reject(new Error(event.message || "compiled search worker failed"));
    };
    worker.postMessage(command);
  });
}
