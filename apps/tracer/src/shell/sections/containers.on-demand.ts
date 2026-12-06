// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Containers section: the containers that run on the person's machines, grouped by machine, with their state and use.
 * It is a {@link registerRecordSection} section; this file holds only what is Containers' own. A container's log page and the
 * phone's machine and state filters from the mockup are not here yet: they need a log stream from the machine.
 */
import { ICONS } from "../../../../../packages/ui/src/icons";
import type { ToastController } from "../../../../../packages/ui/src/toast";
import { ICON } from "../../canvas/views/icons";
import type { WindowRegistry } from "../registry";
import { recordNavigation, registerRecordSection, type RecordSectionSpec, type RecordSource } from "./record-section";

/** One container as the machine reports it. */
export interface ContainerRecord {
  readonly id: string;
  readonly node: string;
  readonly image: string;
  readonly state: "running" | "restarting" | "exited";
  readonly cpu: string;
  readonly memory: string;
  readonly port: string;
  readonly started: string;
}

/** The containers. `restart` and `stop` are absent when this account may not control them. */
export interface ContainerSource extends RecordSource<ContainerRecord> {
  restart?(id: string): Promise<void>;
  stop?(id: string): Promise<void>;
}

/** The badge of each state; the row also says it in words. */
const TONE = { running: "ok", restarting: "warn", exited: "off" } as const;
/** A state's name with a capital, for the page's State row. */
const word = (state: string): string => state[0]!.toUpperCase() + state.slice(1);

/** What Containers hands the shared record section. */
export function containersSpec(source: ContainerSource, toast: ToastController): RecordSectionSpec<ContainerRecord> {
  const fail = (what: string) => (): void => { toast.show({ message: `Couldn’t ${what}. Nothing changed.`, tone: "error" }); };
  return {
    section: "containers", title: "Containers", noun: "Container", icon: ICON.containers, source,
    id: (container) => container.id, name: (container) => container.id, group: (container) => container.node,
    row: (container) => ({ detail: container.image, trailing: container.state === "running" ? container.cpu : container.state, tone: TONE[container.state] }),
    facts: (container) => [
      { group: "Container", key: "State", value: word(container.state), mark: container.state === "running" ? "ok" : container.state === "restarting" ? "busy" : "off" },
      { group: "Container", key: "Image", value: container.image },
      { group: "Container", key: "Machine", value: container.node },
      { group: "Use", key: "CPU", value: container.cpu },
      { group: "Use", key: "Memory", value: container.memory },
      { group: "Runtime", key: "Port", value: container.port },
      { group: "Runtime", key: "Started", value: container.started },
    ],
    actions: (container) => [
      ...(source.restart ? [{ id: "restart", label: "Restart", icon: ICONS.restart, swipe: "left" as const, swipeKeeps: true, run: () => { void source.restart!(container.id).catch(fail("restart")); } }] : []),
      ...(source.stop ? [{
        id: "stop", label: "Stop…", swipeLabel: "Stop", icon: ICONS.stop, danger: true,
        confirm: { title: `Stop ${container.id}?`, question: "Stop container?", shortQuestion: "Stop?", effect: `${container.id} stops serving until you start it again.`, confirmLabel: "Stop" },
        run: () => { void source.stop!(container.id).catch(fail("stop")); },
      }] : []),
    ],
    empty: "No containers on your machines yet.",
  };
}

/** Registers Containers and returns its sidebar rows. */
export function registerContainers(registry: WindowRegistry, source: ContainerSource, toast: ToastController): () => ReturnType<typeof recordNavigation> {
  const spec = containersSpec(source, toast);
  registerRecordSection(registry, spec);
  return () => recordNavigation(spec);
}
