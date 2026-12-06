// SPDX-License-Identifier: AGPL-3.0-only
/** The Publish and Containers sections through the shared record section: addresses, sidebar rows, row words and the preview actions. */
import { expect, test } from "bun:test";
import { createWindowRegistry } from "../registry";
import { formatAddress, parseAddress } from "../route";

// The section's modules read `matchMedia` when they load (the shared pointer check); this test has no page, so it answers "no match".
(globalThis as { matchMedia?: unknown }).matchMedia ??= () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
const { registerPublish, publishSpec } = await import("./publish.on-demand");
const { registerContainers, containersSpec } = await import("./containers.on-demand");
const { createPreviewContainerSource, createPreviewPublishSource } = await import("./records-preview");

/** A toast that remembers what it was asked to say. */
const toast = () => { const said: string[] = []; return { said, show: (value: { message: string }) => { said.push(value.message); return ""; } } as never; };

test("each section has a list and a record address that read back to the same target", () => {
  const views = createWindowRegistry();
  registerPublish(views, createPreviewPublishSource(), toast());
  registerContainers(views, createPreviewContainerSource(), toast());
  for (const [hash, section, kind, ref] of [["#/publish", "publish", "list", ""], ["#/publish/service/web", "publish", "record", "web"], ["#/containers", "containers", "list", ""], ["#/containers/container/worker", "containers", "record", "worker"]] as const) {
    const address = parseAddress(views, hash);
    expect(address).toEqual({ section, target: { section, kind, ref } });
    expect(formatAddress(views, address!)).toBe(hash);
  }
  expect(parseAddress(views, "#/publish/Service")).toBeUndefined();
});

test("the sidebar rows follow the source and a service is named by its address", () => {
  const views = createWindowRegistry();
  const nav = registerPublish(views, createPreviewPublishSource(), toast());
  expect(nav().map((row) => row.label)).toEqual(["web.example.com", "registry.mesh.example.com", "docs.mesh.example.com", "grafana.example.com"]);
});

test("a container row says its use while it runs and its state when it does not", () => {
  const source = createPreviewContainerSource();
  const spec = containersSpec(source, toast());
  const byId = (id: string) => source.records().find((container) => container.id === id)!;
  expect(spec.row(byId("web-api")).trailing).toBe("0.4%");
  expect(spec.row(byId("worker")).trailing).toBe("restarting");
  expect(spec.row(byId("proxy")).trailing).toBe("exited");
});

test("restart and stop change the container, and stop is asked first", async () => {
  const source = createPreviewContainerSource();
  const spec = containersSpec(source, toast());
  let heard = 0;
  source.onChange(() => { heard++; });
  const actions = spec.actions(source.records().find((container) => container.id === "proxy")!);
  expect(actions.find((action) => action.id === "stop")?.confirm?.confirmLabel).toBe("Stop");
  expect(actions.find((action) => action.id === "restart")?.confirm).toBeUndefined();
  await source.restart!("proxy");
  expect(source.records().find((container) => container.id === "proxy")!.state).toBe("running");
  await source.stop!("proxy");
  expect(source.records().find((container) => container.id === "proxy")!.state).toBe("exited");
  expect(heard).toBe(2);
});

test("a source without controls offers no restart, stop or unpublish", () => {
  const container = createPreviewContainerSource();
  const publish = createPreviewPublishSource();
  const { restart: _r, stop: _s, ...readOnlyContainers } = container;
  const { unpublish: _u, ...readOnlyPublish } = publish;
  expect(containersSpec(readOnlyContainers, toast()).actions(container.records()[0]!)).toEqual([]);
  expect(publishSpec(readOnlyPublish, toast()).actions(publish.records()[0]!).map((action) => action.id)).toEqual(["copy"]);
});

test("unpublish removes the address and asks first", async () => {
  const source = createPreviewPublishSource();
  const spec = publishSpec(source, toast());
  const action = spec.actions(source.records()[0]!).find((candidate) => candidate.id === "unpublish")!;
  expect(action.confirm?.confirmLabel).toBe("Unpublish");
  await source.unpublish!("web");
  expect(source.records().some((service) => service.id === "web")).toBe(false);
});
