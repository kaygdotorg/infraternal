//! Adapts declared release actions and the `release.update` topic to the host's
//! cancellable, authenticated socket lifecycle [16,198]; #211 S3.
use crate::{
    descriptor::{DESCRIPTOR, LATEST, LATEST_CANCEL, UPDATE_STATUS, UPDATE_TOPIC},
    service::{ReleaseService, cancel_latest, mac_request},
};
use bytes::Bytes;
use infraternal_plugin_api::{
    Operation, Plugin, PluginDescriptor, ReplySender, SocketHost, SubscriptionRegistry,
    subscription_current,
};
use infraternal_protocol::{Frame, decode_muxed_frame, encode_muxed_frame_into};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Construction binds existing state and starts no timers, sockets or requests.
#[derive(Clone)]
pub struct ReleasePlugin(pub ReleaseService);

/// A subscription filter; only `{"topic":"release.update"}` is accepted.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    topic: String,
}

/// One live `release.update` subscription and the last state it was sent, so an
/// unrelated wake-up (another server's updater in the same process) sends nothing.
struct Subscription {
    id: u32,
    generation: u32,
    sent: Option<Vec<u8>>,
}

/// One independent check per connection. Losing the worker also stops the download.
struct MacCheck {
    /// The control call awaiting one reply.
    call: u32,
    /// An optional caller-supplied token for cancellation on this socket.
    request: Option<uuid::Uuid>,
    /// A task owned by this worker and aborted on close.
    task: tokio::task::JoinHandle<Result<Value, &'static str>>,
}

impl Drop for MacCheck {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Plugin for ReleasePlugin {
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }
    fn run(
        &self,
        host: Arc<dyn SocketHost>,
        mut requests: mpsc::Receiver<Bytes>,
        replies: ReplySender,
        registry: SubscriptionRegistry,
    ) -> Operation<'static, ()> {
        let service = self.0.clone();
        Box::pin(async move {
            // Subscribe before the first read so no state change is missed. The watch
            // only wakes this worker while it has subscriptions: an idle socket costs nothing.
            let mut changes = crate::update::changes();
            let mut subscriptions = Vec::<Subscription>::new();
            let mut mac = None::<MacCheck>;
            loop {
                subscriptions.retain(|s| subscription_current(&registry, s.id, s.generation));
                let result = tokio::select! {
                    wire = requests.recv() => {
                        let Some(wire) = wire else { break };
                        let Ok(decoded) = decode_muxed_frame(&wire) else { break };
                        match decoded.frame {
                            Frame::Call { call_id, action_id, input_json } if action_id == LATEST_CANCEL.id => {
                                host.authorized(Box::pin(async {
                                    let mut stopped = None;
                                    let answer = cancel_latest(input_json, host.as_ref(), |request| {
                                        if mac.as_ref().is_some_and(|check| check.request == Some(request))
                                            && let Some(check) = mac.take()
                                        {
                                            // Dropping the check aborts its download.
                                            stopped = Some(check.call);
                                        }
                                    })
                                    .await;
                                    if let Some(original) = stopped {
                                        reply(&replies, original, Err("Mac release check cancelled")).await?;
                                    }
                                    reply(&replies, call_id, answer).await
                                }))
                                .await
                            }
                            Frame::Call { call_id, action_id, input_json } => {
                                if action_id == LATEST.id && let Some(input) = mac_request(input_json) {
                                    if mac.is_some() {
                                        reply(&replies, call_id, Err("a Mac release check is already running")).await
                                    } else {
                                        mac = Some(start_mac_check(service.clone(), host.clone(), call_id, input.request, input_json));
                                        Ok(())
                                    }
                                } else {
                                    host.authorized(Box::pin(async {
                                        let value = service.call_event(action_id, input_json, Some(host.as_ref())).await;
                                        if let Err(error) = &value
                                            && let Some(challenge) = error.challenge_event(action_id)
                                        {
                                            let json = serde_json::to_vec(&challenge).map_err(|_| ())?;
                                            send(&replies, 0, Frame::Result { call_id, ok: false, json: &json }).await
                                        } else {
                                            reply(&replies, call_id, value.map_err(infraternal_plugin_api::authority::ActionError::message)).await
                                        }
                                    }))
                                    .await
                                }
                            }
                            Frame::Subscribe { sub_id, filter_json } => {
                                let generation = decoded.stream_id >> 1;
                                let valid = filter_json.len() <= 1024
                                    && serde_json::from_slice::<Filter>(filter_json)
                                        .is_ok_and(|f| f.topic == UPDATE_TOPIC);
                                if valid && subscription_current(&registry, sub_id, generation) {
                                    subscriptions.retain(|s| s.id != sub_id);
                                    subscriptions.push(Subscription { id: sub_id, generation, sent: None });
                                    host.authorized(Box::pin(publish(&service, host.as_ref(), &replies, &registry, &mut subscriptions))).await
                                } else {
                                    host.authorized(Box::pin(send(&replies, generation << 1, Frame::Event {
                                        sub_id,
                                        event_json: br#"{"type":"error","error":"invalid release subscription"}"#,
                                    }))).await
                                }
                            }
                            _ => Ok(()),
                        }
                    }
                    (call, answer) = finish_mac_check(&mut mac) => {
                        mac = None;
                        host.authorized(Box::pin(reply(&replies, call, answer))).await
                    }
                    notice = changes.changed(), if !subscriptions.is_empty() => {
                        if notice.is_err() { break; }
                        host.authorized(Box::pin(publish(&service, host.as_ref(), &replies, &registry, &mut subscriptions))).await
                    }
                };
                if result.is_err() {
                    break;
                }
            }
        })
    }
}

/// Run network and signature checks independently of status and cancellation handling.
fn start_mac_check(
    service: ReleaseService,
    host: Arc<dyn SocketHost>,
    call: u32,
    request: Option<uuid::Uuid>,
    input: &[u8],
) -> MacCheck {
    let input = input.to_vec();
    let task = tokio::spawn(async move {
        let mut answer = Err("not permitted");
        host.authorized(Box::pin(async {
            answer = service.call(LATEST.id, &input, Some(host.as_ref())).await;
            Ok(())
        }))
        .await
        .map_err(|()| "not permitted")?;
        answer
    });
    MacCheck {
        call,
        request,
        task,
    }
}

/// Wait for the owned task without detaching it when another worker event wins.
async fn finish_mac_check(mac: &mut Option<MacCheck>) -> (u32, Result<Value, &'static str>) {
    let Some(check) = mac else {
        return std::future::pending().await;
    };
    let result = (&mut check.task)
        .await
        .unwrap_or(Err("Mac release check stopped"));
    (check.call, result)
}

/// Return one bounded result on the control stream.
async fn reply(
    replies: &ReplySender,
    call_id: u32,
    answer: Result<Value, &'static str>,
) -> Result<(), ()> {
    let (ok, value) = match answer {
        Ok(value) => (true, value),
        Err(error) => (false, serde_json::json!({"error":error})),
    };
    let json = serde_json::to_vec(&value).map_err(|_| ())?;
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

/// Send the current update state to every subscription that has not seen it yet.
/// The state goes through the same owner check as `release.update.status`; a refusal
/// is sent as an error event instead.
async fn publish(
    service: &ReleaseService,
    host: &dyn SocketHost,
    replies: &ReplySender,
    registry: &SubscriptionRegistry,
    subscriptions: &mut [Subscription],
) -> Result<(), ()> {
    let event = match service.call(UPDATE_STATUS.id, b"{}", Some(host)).await {
        Ok(update) => serde_json::json!({"type":"update","update":update}),
        Err(error) => serde_json::json!({"type":"error","error":error}),
    };
    let json = serde_json::to_vec(&event).map_err(|_| ())?;
    for sub in subscriptions {
        if sub.sent.as_deref() == Some(json.as_slice())
            || !subscription_current(registry, sub.id, sub.generation)
        {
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
        sub.sent = Some(json.clone());
    }
    Ok(())
}

/// Encode one frame on `stream` and queue it, refusing frames over the declared bound.
async fn send(replies: &ReplySender, stream: u32, frame: Frame<'_>) -> Result<(), ()> {
    let mut wire = Vec::with_capacity(256);
    encode_muxed_frame_into(stream, &frame, &mut wire).map_err(|_| ())?;
    if wire.len() > DESCRIPTOR.max_frame_len {
        return Err(());
    }
    replies.send(Bytes::from(wire)).await.map_err(|_| ())
}
