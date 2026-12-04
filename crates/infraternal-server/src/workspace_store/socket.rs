//! Save and subscribe over the existing authenticated plugin control stream.

// SPDX-License-Identifier: AGPL-3.0-only

use super::Store;
use bytes::Bytes;
use infraternal_db::Database;
use infraternal_plugin_api::{
    ActionDef, Dependency, DryRun, Effect, Operation, Permission, Plugin, PluginDescriptor,
    ReplySender, RoleDef, SchemaRef, SocketHost, SubscriptionRegistry, Target,
    subscription_current,
};
use infraternal_plugin_secrets::workspace::{
    Checkpoint, Envelope, MAX_WORKSPACE_FRAME, SAVE_ACTION, STATE_TOPIC, SaveRequest, SaveResult,
    StateEvent,
};
use infraternal_protocol::{Frame, decode_muxed_frame, encode_muxed_frame_into};
use serde::Deserialize;
use std::{borrow::Cow, sync::Arc};
use tokio::sync::mpsc;

/// Workspace edits require the current signed-in session and its expected head.
const SAVE: ActionDef = ActionDef {
    id: SAVE_ACTION,
    summary: "Save your encrypted workspace",
    instructions: &[
        "Subscribe to workspace.state.",
        "Seal against the authenticated head and save using the current session incarnation.",
    ],
    input: SchemaRef("workspace.save"),
    output: SchemaRef("workspace.save.result"),
    permission: Permission::One("authenticated"),
    effect: Effect::Write,
    target: Target::Global,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: None,
    fresh_passkey: false,
};

/// Fixed public refusal. It never echoes the submitted envelope or SQL error.
const REFUSED: &[u8] = br#"{"error":"workspace unavailable"}"#;
/// Terminal subscription refusal for invalid filters or inaccessible state.
const EVENT_REFUSED: &[u8] = br#"{"type":"error","error":"workspace unavailable"}"#;

/// Server-only workspace operations are discovered on the same link as other plugins.
const DESCRIPTOR: PluginDescriptor = PluginDescriptor {
    id: "workspace",
    api: infraternal_plugin_api::API_VERSION,
    actions: &[SAVE],
    topics: &[STATE_TOPIC],
    settings: None,
    defaults: &[],
    roles: &[RoleDef {
        id: "server",
        requires: &["server"],
        default_enabled: true,
    }],
    dependencies: &[Dependency::ExistingServer],
    events: &[],
    streams: &[],
    can_enable_components: &[],
    max_frame_len: MAX_WORKSPACE_FRAME,
    unavailable: REFUSED,
    unavailable_event: EVENT_REFUSED,
};

/// Plugin authorizes each operation through its socket host and SQLite transaction.
pub(crate) struct WorkspacePlugin(Store);

impl WorkspacePlugin {
    /// Open workspace storage on the existing coordinator database.
    pub(crate) async fn open(db: Database) -> Result<Self, infraternal_db::Error> {
        Store::open(db).await.map(Self)
    }
}

/// Exact topic filter; there is no caller-supplied account.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter<'a> {
    /// The single workspace topic.
    #[serde(borrow)]
    topic: Cow<'a, str>,
}

/// A socket-local subscription and the last head it was sent.
struct Subscription {
    /// Client's subscription ID.
    id: u32,
    /// Server's stamp preventing reuse of an old subscription ID.
    generation: u32,
    /// Last delivery state, including a delivered empty workspace.
    sent: Delivered,
}

/// Distinguish the initial event from later changes to an account's head.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Delivered {
    /// The socket has not read a head yet.
    Unsent,
    /// The socket observed an account with no saved workspace.
    Empty,
    /// The socket observed this exact head.
    Head(Checkpoint),
}

impl Subscription {
    /// Only the transport's current generation may receive an event.
    fn current(&self, registry: &SubscriptionRegistry) -> bool {
        subscription_current(registry, self.id, self.generation)
    }
}

impl Plugin for WorkspacePlugin {
    /// Withdraw queued save admission before aborting socket workers.
    fn configure(&self, enabled: bool) {
        self.0.configure(enabled);
    }

    /// Join any transaction allowed to finish before acknowledging disable.
    fn stopped(&self) -> Operation<'_, ()> {
        Box::pin(self.0.stopped())
    }

    /// Expose the workspace action and topic to control-link clients.
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }

    /// No task runs until an authenticated socket calls or subscribes.
    fn run(
        &self,
        host: Arc<dyn SocketHost>,
        mut requests: mpsc::Receiver<Bytes>,
        replies: ReplySender,
        registry: SubscriptionRegistry,
    ) -> Operation<'static, ()> {
        let store = self.0.clone();
        let generation = store.generation();
        Box::pin(async move {
            let mut subscriptions = Vec::<Subscription>::new();
            let mut changes: Option<crate::auth::AccountSubscription> = None;
            loop {
                subscriptions.retain(|sub| sub.current(&registry));
                if subscriptions.is_empty() {
                    changes = None;
                }
                let result = tokio::select! {
                    request = requests.recv() => {
                        let Some(request) = request else { break };
                        let Ok(decoded) = decode_muxed_frame(&request) else { break };
                        match decoded.frame {
                            Frame::Call {call_id, action_id: SAVE_ACTION, input_json} =>
                                host.authorized(Box::pin(save(&store, host.as_ref(), &replies, call_id, input_json, generation))).await,
                            Frame::Subscribe {sub_id, filter_json} => {
                                let generation = decoded.stream_id >> 1;
                                if !subscription_current(&registry, sub_id, generation) {
                                    continue;
                                }
                                if valid_filter(filter_json) {
                                    // Register before the first durable read so an intervening write is never lost.
                                    changes.get_or_insert_with(|| store.changes.subscribe(host.user_id()));
                                    subscriptions.push(Subscription {id: sub_id, generation, sent: Delivered::Unsent});
                                    host.authorized(Box::pin(publish(&store, host.as_ref(), &replies, &registry, &mut subscriptions))).await
                                } else {
                                    send(&replies, decoded.stream_id | 1, Frame::Event {sub_id, event_json: EVENT_REFUSED}).await
                                }
                            }
                            _ => Ok(()),
                        }
                    }
                    notice = wait_for_change(&mut changes) => {
                        if notice.is_err() { break; }
                        subscriptions.retain(|sub| sub.current(&registry));
                        if subscriptions.is_empty() {
                            continue;
                        }
                        host.authorized(Box::pin(publish(&store, host.as_ref(), &replies, &registry, &mut subscriptions))).await
                    }
                };
                if result.is_err() {
                    break;
                }
            }
        })
    }
}

/// Without subscribers there is no registered watch to wake or timer to check.
async fn wait_for_change(
    changes: &mut Option<crate::auth::AccountSubscription>,
) -> Result<(), tokio::sync::watch::error::RecvError> {
    match changes {
        Some(changes) => changes.changed().await,
        None => std::future::pending().await,
    }
}

/// Accept only the declared topic and small, strict JSON.
fn valid_filter(json: &[u8]) -> bool {
    json.len() <= 128
        && serde_json::from_slice::<Filter<'_>>(json)
            .is_ok_and(|filter| filter.topic == STATE_TOPIC)
}

/// Accept writes only from the session they were prepared for.
async fn save(
    store: &Store,
    host: &dyn SocketHost,
    replies: &ReplySender,
    call_id: u32,
    input: &[u8],
    generation: u64,
) -> Result<(), ()> {
    let result = match serde_json::from_slice::<SaveRequest>(input) {
        Ok(request) if Some(request.session_incarnation.as_str()) == host.session_incarnation() => {
            store
                .save(
                    host.user_id().to_owned(),
                    host.token_hash().to_owned(),
                    request.envelope,
                    generation,
                )
                .await
                .ok()
        }
        _ => None,
    };
    let Some(result) = result else {
        return send(
            replies,
            0,
            Frame::Result {
                call_id,
                ok: false,
                json: REFUSED,
            },
        )
        .await;
    };
    let ok = matches!(result, SaveResult::Saved { .. });
    let json = match &result {
        SaveResult::Saved { .. } => serde_json::to_vec(&result),
        SaveResult::Conflict { head } => serde_json::to_vec(
            &serde_json::json!({"status":"conflict", "reason":"conflict", "head":head}),
        ),
    }
    .map_err(|_| ())?;
    send(
        replies,
        0,
        Frame::Result {
            call_id,
            ok,
            json: &json,
        },
    )
    .await
}

/// Read the latest committed head once per wake. Skip a head a subscriber
/// already received, including duplicate hints and exact retries.
async fn publish(
    store: &Store,
    host: &dyn SocketHost,
    replies: &ReplySender,
    registry: &SubscriptionRegistry,
    subscriptions: &mut [Subscription],
) -> Result<(), ()> {
    let envelope = store
        .load(host.user_id().to_owned(), host.token_hash().to_owned())
        .await;
    let state = envelope.ok().and_then(|envelope| {
        let head = envelope
            .as_ref()
            .map(Envelope::checkpoint)
            .transpose()
            .ok()?;
        Some((head, StateEvent { envelope }))
    });
    let Some((head, event)) = state else {
        for sub in subscriptions.iter().filter(|sub| sub.current(registry)) {
            send(
                replies,
                (sub.generation << 1) | 1,
                Frame::Event {
                    sub_id: sub.id,
                    event_json: EVENT_REFUSED,
                },
            )
            .await?;
        }
        return Ok(());
    };
    let delivery = head.map_or(Delivered::Empty, Delivered::Head);
    if !subscriptions
        .iter()
        .any(|sub| sub.sent != delivery && sub.current(registry))
    {
        return Ok(());
    }
    let json = serde_json::to_vec(&event).map_err(|_| ())?;
    for sub in subscriptions {
        if sub.sent == delivery || !sub.current(registry) {
            continue;
        }
        send(
            replies,
            sub.generation << 1,
            Frame::Event {
                sub_id: sub.id,
                event_json: &json,
            },
        )
        .await?;
        sub.sent = delivery;
    }
    Ok(())
}

/// Deliver through the host's generation-stamped, bounded reply queue.
async fn send(replies: &ReplySender, stream: u32, frame: Frame<'_>) -> Result<(), ()> {
    let mut wire = Vec::new();
    encode_muxed_frame_into(stream, &frame, &mut wire).map_err(|_| ())?;
    if wire.len() > MAX_WORKSPACE_FRAME {
        return Err(());
    }
    replies.send(Bytes::from(wire)).await.map_err(|_| ())
}
