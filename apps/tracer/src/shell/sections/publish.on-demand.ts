// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Publish section: addresses that point at a service on one of the person's machines, and who may open each.
 * It is a {@link registerRecordSection} section; this file holds only what is Publish's own: the record, the words and the actions.
 */
import { writeClipboard } from "../../../../../packages/ui/src/copy-feedback";
import { ICONS } from "../../../../../packages/ui/src/icons";
import type { ToastController } from "../../../../../packages/ui/src/toast";
import type { WindowRegistry } from "../registry";
import { recordNavigation, registerRecordSection, type RecordSectionSpec, type RecordSource } from "./record-section";

/** One published service. `status` is what the address does now: it answers, its certificate is being made, or the service does not answer.
 * The status names are the data's; {@link STATE_WORDS} holds the words a person reads (#827: no "certificate" in a status). */
export interface PublishedService {
  readonly id: string;
  readonly node: string;
  readonly port: string;
  readonly url: string;
  readonly audience: "Mesh only" | "Sign-in required" | "Public";
  readonly status: "Ready" | "Issuing certificate" | "Unreachable";
}

/** The published services. `unpublish` is absent when this account may not stop an address. */
export interface PublishSource extends RecordSource<PublishedService> {
  unpublish?(id: string): Promise<void>;
}

/** The badge of each state; the row also says it in words. */
const TONE = { Ready: "ok", "Issuing certificate": "warn", Unreachable: "danger" } as const;

/** What each state reads as: the outcome the person waits for, not the step the server is doing. */
const STATE_WORDS = { Ready: "Ready", "Issuing certificate": "Getting the address ready", Unreachable: "Not answering" } as const;

/** What Publish hands the shared record section. */
export function publishSpec(source: PublishSource, toast: ToastController): RecordSectionSpec<PublishedService> {
  const copy = (service: PublishedService): void => {
    void writeClipboard(`https://${service.url}`, { legacy: true }).then((ok) => toast.show(ok ? { message: "Address copied.", tone: "ok" } : { message: "Couldn’t copy the address.", tone: "error" }));
  };
  return {
    section: "publish", title: "Publish", noun: "Service", icon: ICONS.publish, source,
    id: (service) => service.id, name: (service) => service.url, group: (service) => service.node,
    row: (service) => ({ detail: service.audience, trailing: service.status === "Ready" ? `:${service.port}` : service.status === "Unreachable" ? "Not answering" : "Getting ready", tone: TONE[service.status] }),
    facts: (service) => [
      { group: "Address", key: "Address", value: `https://${service.url}` },
      { group: "Address", key: "Who can open it", value: service.audience },
      { group: "Address", key: "State", value: STATE_WORDS[service.status], mark: service.status === "Ready" ? "ok" : service.status === "Unreachable" ? "warn" : "busy" },
      { group: "Service", key: "Machine", value: service.node },
      { group: "Service", key: "Port", value: service.port },
    ],
    actions: (service) => [
      { id: "copy", label: "Copy address", icon: ICONS.copy, run: () => copy(service) },
      ...(source.unpublish ? [{
        id: "unpublish", label: "Unpublish…", swipeLabel: "Unpublish", swipe: "left" as const, icon: ICONS.stop, danger: true,
        confirm: { title: `Unpublish ${service.url}?`, question: "Unpublish?", effect: "The address stops answering.", confirmLabel: "Unpublish" },
        run: () => { void source.unpublish!(service.id).catch(() => toast.show({ message: "Couldn’t unpublish. Nothing changed.", tone: "error" })); },
      }] : []),
    ],
    empty: "Nothing is published yet.",
  };
}

/** Registers Publish and returns its sidebar rows. */
export function registerPublish(registry: WindowRegistry, source: PublishSource, toast: ToastController): () => ReturnType<typeof recordNavigation> {
  const spec = publishSpec(source, toast);
  registerRecordSection(registry, spec);
  return () => recordNavigation(spec);
}
