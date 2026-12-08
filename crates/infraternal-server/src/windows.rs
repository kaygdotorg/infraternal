//! `infraternal windows`: hands a host's window requests to the person's last-used device (D288, D491).
//!
//! # The path
//!
//! 1. `infraternal windows open local:build --beside` runs inside a saved session. The host's
//!    infraternal agent checks the caller (own saved session, same host and account) and sends
//!    a small `windows.request` event up its link, naming the calling session.
//! 2. [`serve_host`] receives it with the host it came from and asks the [`Broker`].
//! 3. The broker finds the person who owns the calling session (`terminal_sessions`). A calling
//!    session that belongs to nobody is refused. A target session that belongs to another
//!    person is refused (D288: crossing an account needs a rule and approval, which do not exist
//!    yet, so the answer is no). A target made with `sessions new` belongs to nobody yet; it is
//!    recorded for the caller's person, on the caller's host, so the app may attach to it.
//! 4. The broker hands the request to that person's last-used device (D491): the device whose
//!    app the person touched most recently. Each device reports a touch with `windows.active`.
//!    That device places the window in its own layout (the layout is end-to-end encrypted, so
//!    only a device can change it) and answers with `windows.answer`.
//! 5. With no device open, or none answering in time, the request is queued for the person and
//!    handed to the next device that opens the app. A later request for the same session
//!    replaces the queued one. The command is told it was queued.
//!
//! # Bounds
//!
//! Everything here is in memory and small: at most [`MAX_QUEUED`] queued requests per person,
//! [`DEVICE_QUEUE`] undelivered requests per device, and one waiter per request in flight. A
//! server restart forgets queued requests; the command that queued one already returned.
use bytes::Bytes;
use infraternal_plugin_api::{
    ActionDef, Dependency, DryRun, Effect, Operation, Permission, Plugin, PluginDescriptor,
    ReplySender, RoleDef, SchemaRef, SocketHost, SubscriptionRegistry, Target,
    subscription_current,
};
use infraternal_protocol::{Frame, decode_muxed_frame, encode_muxed_frame_into};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};

/// The topic a device subscribes to for window requests.
pub(crate) const TOPIC: &str = "windows.requests";
/// Most requests queued for one person while no device is open (D491).
const MAX_QUEUED: usize = 16;
/// Most requests waiting to be written to one device's socket.
const DEVICE_QUEUE: usize = 8;
/// How long the chosen device has to place a window before the request is queued instead.
/// A device that is open but asleep (a phone in a pocket) answers when it wakes.
const DEVICE_WAIT: Duration = Duration::from_secs(6);
/// Largest answer a device may send (a window list of a busy screen).
const MAX_ANSWER: usize = 7 * 1024;

/// One device with the app open: a subscribed socket of one person.
struct Device {
    id: u64,
    /// When the person last touched this device, as a broker-wide tick.
    used: u64,
    requests: mpsc::Sender<Arc<Value>>,
}

/// A request waiting for the person's next open device.
struct Queued {
    /// The session it shows; a later request for the same session replaces it.
    session: String,
    request: Arc<Value>,
}

/// The broker's state, guarded by one short lock that is never held across an await.
#[derive(Default)]
struct Inner {
    devices: HashMap<String, Vec<Device>>,
    queued: HashMap<String, VecDeque<Queued>>,
    answers: HashMap<u64, (String, oneshot::Sender<Value>)>,
}

/// Matches host requests with devices (see the module docs). One per server.
pub(crate) struct Broker {
    pool: SqlitePool,
    tick: AtomicU64,
    inner: Mutex<Inner>,
}

/// The server's broker, registered when its WebSocket plugins are built.
static CURRENT: Mutex<Option<Arc<Broker>>> = Mutex::new(None);

/// Register the server's broker so host links can reach it.
pub(crate) fn install(broker: Arc<Broker>) {
    *CURRENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(broker);
}

/// The registered broker, if the server has built its plugins.
fn current() -> Option<Arc<Broker>> {
    CURRENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// A reply in the shape the infraternal agent hands to the CLI (`code`, `message`, `next`, `data`).
fn reply(code: u8, message: &str, next: &str, data: Value) -> Value {
    let mut reply = json!({"code": code, "message": message, "next": next});
    reply["data"] = data;
    reply
}

impl Broker {
    /// Create the broker over the server's database.
    pub(crate) fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            tick: AtomicU64::new(1),
            inner: Mutex::default(),
        }
    }

    /// The broker state; a poisoned lock still holds consistent data, so it is used as is.
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Add a device that just opened the app. It counts as the last used, and any
    /// queued requests for its person go to it now.
    fn register(&self, account: &str) -> (u64, mpsc::Receiver<Arc<Value>>) {
        let id = self.tick.fetch_add(1, Ordering::Relaxed);
        let (requests, receiver) = mpsc::channel(DEVICE_QUEUE);
        let mut inner = self.lock();
        let queued = inner.queued.remove(account).unwrap_or_default();
        for item in queued {
            // A full device queue drops the oldest queued requests; the person sees the rest.
            let _ = requests.try_send(item.request);
        }
        inner
            .devices
            .entry(account.to_owned())
            .or_default()
            .push(Device {
                id,
                used: id,
                requests,
            });
        (id, receiver)
    }

    /// Forget a device whose socket ended.
    fn unregister(&self, account: &str, device: u64) {
        let mut inner = self.lock();
        if let Some(devices) = inner.devices.get_mut(account) {
            devices.retain(|d| d.id != device);
            if devices.is_empty() {
                inner.devices.remove(account);
            }
        }
    }

    /// The person touched this device: it is now their last used.
    fn touch(&self, account: &str, device: u64) {
        let tick = self.tick.fetch_add(1, Ordering::Relaxed);
        if let Some(found) = self
            .lock()
            .devices
            .get_mut(account)
            .and_then(|devices| devices.iter_mut().find(|d| d.id == device))
        {
            found.used = tick;
        }
    }

    /// A device answered request `id`. Only the answering person's own requests are accepted.
    fn answer(&self, account: &str, id: u64, answer: Value) -> bool {
        let mut inner = self.lock();
        if inner
            .answers
            .get(&id)
            .is_none_or(|(owner, _)| owner != account)
        {
            return false;
        }
        inner
            .answers
            .remove(&id)
            .is_some_and(|(_, waiter)| waiter.send(answer).is_ok())
    }

    /// Which device acts on a request: the person's last-used device (D491).
    /// Kept as one small function so the rule is easy to find and change.
    fn pick(devices: &[Device]) -> Option<&Device> {
        devices
            .iter()
            .filter(|d| !d.requests.is_closed())
            .max_by_key(|d| d.used)
    }

    /// Queue a request for the person's next open device, replacing one for the same session.
    fn enqueue(&self, account: &str, session: String, request: Arc<Value>) {
        let mut inner = self.lock();
        let queue = inner.queued.entry(account.to_owned()).or_default();
        queue.retain(|item| item.session != session);
        if queue.len() >= MAX_QUEUED {
            queue.pop_front();
        }
        queue.push_back(Queued { session, request });
    }

    /// The requests waiting for a device, for `windows` with no device open.
    fn queued(&self, account: &str) -> Vec<Value> {
        self.lock()
            .queued
            .get(account)
            .map_or_else(Vec::new, |queue| {
                queue
                    .iter()
                    .map(|item| {
                        json!({
                            "place": "queued",
                            "kind": "terminal",
                            "title": item.request["name"],
                            "session": item.session,
                            "focused": false,
                        })
                    })
                    .collect()
            })
    }

    /// Answer one host request (see the module docs). `host` is the host's ID, or
    /// `None` for the server's own machine.
    pub(crate) async fn request(&self, host: Option<uuid::Uuid>, event: &Value) -> Value {
        let Some(verb) = event["verb"]
            .as_str()
            .filter(|v| matches!(*v, "list" | "open" | "focus" | "close"))
        else {
            return reply(
                2,
                "Unknown window request.",
                "Update infraternal on this host.",
                json!({}),
            );
        };
        let Some(caller) = event["caller"]
            .as_str()
            .and_then(|s| uuid::Uuid::parse_str(s).ok())
        else {
            return reply(
                2,
                "Unknown window request.",
                "Update infraternal on this host.",
                json!({}),
            );
        };
        let host_bytes = host.map(|id| id.as_bytes().to_vec());
        let Ok(Some(account)) = self.owner(caller, host_bytes.clone()).await else {
            return reply(
                3,
                "This terminal is not linked to your infraternal account.",
                "Run the command in a terminal you opened in the infraternal app.",
                json!({}),
            );
        };
        let target = event["target"]["session"]
            .as_str()
            .and_then(|s| uuid::Uuid::parse_str(s).ok());
        if verb != "list" && target.is_none() {
            return reply(
                2,
                "Say which session to show.",
                "Name it as <host>:<session>.",
                json!({}),
            );
        }
        if let Some(target) = target
            && let Err(refusal) = self.claim(target, &account, host_bytes).await
        {
            return refusal;
        }
        let id = self.tick.fetch_add(1, Ordering::Relaxed);
        let session = target.map_or_else(String::new, |t| t.hyphenated().to_string());
        let request = Arc::new(json!({
            "type": "windows.request",
            "id": id,
            "verb": verb,
            "host": host.map_or_else(|| "embedded".to_owned(), |h| h.hyphenated().to_string()),
            "session": session,
            "name": event["target"]["name"],
            "place": event["place"],
            "note": event["note"],
            "workspace": event["workspace"],
        }));
        let (waiter, answered) = oneshot::channel();
        let device = {
            let mut inner = self.lock();
            let device = inner
                .devices
                .get(&account)
                .and_then(|devices| Self::pick(devices))
                .map(|d| d.requests.clone());
            if device.is_some() {
                inner.answers.insert(id, (account.clone(), waiter));
            }
            device
        };
        let delivered = match device {
            Some(device) => device.try_send(Arc::clone(&request)).is_ok(),
            None => false,
        };
        let answer = if delivered {
            tokio::time::timeout(DEVICE_WAIT, answered)
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            None
        };
        self.lock().answers.remove(&id);
        if let Some(answer) = answer {
            return answer;
        }
        if verb == "list" {
            let queued = self.queued(&account);
            return reply(
                0,
                "No device has infraternal open right now.",
                "Open infraternal on a device to see its windows.",
                json!({"windows": queued, "queued": false}),
            );
        }
        self.enqueue(&account, session.clone(), request);
        reply(
            0,
            "Queued, will show when you next open infraternal.",
            "",
            json!({"queued": true, "session": session}),
        )
    }

    /// The person who owns a live session on `host`, if any.
    async fn owner(
        &self,
        session: uuid::Uuid,
        host: Option<Vec<u8>>,
    ) -> Result<Option<String>, sqlx::Error> {
        let row = sqlx::query("SELECT user_id FROM terminal_sessions WHERE id=? AND closed_at IS NULL AND remote_host_id IS ?")
            .bind(session.as_bytes().as_slice())
            .bind(host)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| row.get("user_id")))
    }

    /// Make sure `target` is `account`'s live session on `host`, recording a session made with
    /// `sessions new` for that person. The infraternal agent already proved the target runs as
    /// the caller's OS account on the caller's host. Refuses a session of another person.
    async fn claim(
        &self,
        target: uuid::Uuid,
        account: &str,
        host: Option<Vec<u8>>,
    ) -> Result<(), Value> {
        let unavailable = || {
            reply(
                5,
                "The server could not record the session.",
                "Try again in a moment.",
                json!({}),
            )
        };
        // One conditional insert; an existing row is never changed. A rare write, so it
        // takes the ordinary pool rather than a place in the terminal writer's queue.
        sqlx::query("INSERT INTO terminal_sessions(id,user_id,created_at,last_seen,remote_host_id) VALUES(?,?,unixepoch(),unixepoch(),?) ON CONFLICT(id) DO NOTHING")
            .bind(target.as_bytes().as_slice())
            .bind(account)
            .bind(host.clone())
            .execute(&self.pool)
            .await
            .map_err(|_| unavailable())?;
        let row = sqlx::query(
            "SELECT user_id, remote_host_id, closed_at FROM terminal_sessions WHERE id=?",
        )
        .bind(target.as_bytes().as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
        let owner: String = row.get("user_id");
        let on: Option<Vec<u8>> = row.get("remote_host_id");
        let closed: Option<i64> = row.get("closed_at");
        if owner != account || on != host {
            return Err(reply(
                3,
                "That session belongs to another person.",
                "Use one of your own sessions; showing another person's session needs an access rule and their approval.",
                json!({}),
            ));
        }
        if closed.is_some() {
            return Err(reply(
                4,
                "That session has ended.",
                "Start it again with infraternal sessions new.",
                json!({}),
            ));
        }
        Ok(())
    }
}

/// Serve one host link's window requests until the link's actor ends. `host` is the
/// host's ID, or `None` for the server's own machine.
pub(crate) fn serve_host(agent: &crate::embedded::EmbeddedAgent, host: Option<uuid::Uuid>) {
    let mut requests = agent.window_requests();
    let agent = agent.downgrade();
    tokio::spawn(async move {
        loop {
            let event = match requests.recv().await {
                Ok(event) => event,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            };
            let agent = agent.clone();
            tokio::spawn(async move {
                let Ok(event) = serde_json::from_slice::<Value>(&event) else {
                    return;
                };
                let Some(number) = event["request"].as_u64() else {
                    return;
                };
                let answer = match current() {
                    Some(broker) => broker.request(host, &event).await,
                    None => reply(
                        5,
                        "Windows are not available on this server yet.",
                        "Try again after the server finishes starting.",
                        json!({}),
                    ),
                };
                let Ok(json) = serde_json::to_vec(&json!({"request": number, "reply": answer}))
                else {
                    return;
                };
                let _ = agent.call("windows.reply", json).await;
            });
        }
    });
}

/// Report that the person used this device (pointer, key or becoming visible).
const ACTIVE: ActionDef = ActionDef {
    id: "windows.active",
    summary: "Mark this device as the one you use",
    instructions: &["Call when the person touches the app; at most every few seconds."],
    input: SchemaRef("windows.active"),
    output: SchemaRef("windows.active.result"),
    permission: Permission::One("authenticated"),
    effect: Effect::Write,
    target: Target::Global,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: None,
    fresh_passkey: false,
};
/// A device's answer to one window request.
const ANSWER: ActionDef = ActionDef {
    id: "windows.answer",
    summary: "Answer a window request",
    instructions: &["Send once per windows.request event, with its id and the result."],
    input: SchemaRef("windows.answer"),
    output: SchemaRef("windows.answer.result"),
    ..ACTIVE
};

/// Refusal for a socket that cannot use windows.
const REFUSED: &[u8] = br#"{"error":"windows unavailable"}"#;
/// Refusal event for an invalid subscription.
const EVENT_REFUSED: &[u8] = br#"{"type":"error","error":"windows unavailable"}"#;

/// Devices learn of window requests on the same authenticated link as other plugins.
const DESCRIPTOR: PluginDescriptor = PluginDescriptor {
    id: "windows",
    api: infraternal_plugin_api::API_VERSION,
    actions: &[ACTIVE, ANSWER],
    topics: &[TOPIC],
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
    max_frame_len: 8 * 1024,
    unavailable: REFUSED,
    unavailable_event: EVENT_REFUSED,
};

/// The socket side of the broker: one worker per authenticated socket.
pub(crate) struct WindowsPlugin(pub(crate) Arc<Broker>);

/// Forgets the device when its socket worker ends, however it ends.
struct Registered {
    broker: Arc<Broker>,
    account: String,
    device: u64,
}
impl Drop for Registered {
    fn drop(&mut self) {
        self.broker.unregister(&self.account, self.device);
    }
}

impl Plugin for WindowsPlugin {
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
        let broker = Arc::clone(&self.0);
        Box::pin(async move {
            let account = host.user_id().to_owned();
            let mut device: Option<(Registered, mpsc::Receiver<Arc<Value>>, u32, u32)> = None;
            loop {
                if device.as_ref().is_some_and(|(_, _, id, generation)| {
                    !subscription_current(&registry, *id, *generation)
                }) {
                    device = None;
                }
                let result = tokio::select! {
                    request = requests.recv() => {
                        let Some(request) = request else { break };
                        let Ok(decoded) = decode_muxed_frame(&request) else { break };
                        match decoded.frame {
                            Frame::Call { call_id, action_id, input_json } => {
                                let ok = match action_id {
                                    "windows.active" => {
                                        if let Some((registered, ..)) = &device {
                                            broker.touch(&account, registered.device);
                                        }
                                        true
                                    }
                                    "windows.answer" if input_json.len() <= MAX_ANSWER => {
                                        serde_json::from_slice::<Value>(input_json).is_ok_and(|mut answer| {
                                            let id = answer["id"].as_u64();
                                            let result = answer["reply"].take();
                                            id.is_some_and(|id| result.is_object() && broker.answer(&account, id, result))
                                        })
                                    }
                                    _ => false,
                                };
                                let json: &[u8] = if ok { b"{}" } else { REFUSED };
                                host.authorized(Box::pin(send(&replies, 0, Frame::Result { call_id, ok, json }))).await
                            }
                            Frame::Subscribe { sub_id, filter_json } => {
                                let generation = decoded.stream_id >> 1;
                                let valid = filter_json.len() <= 128
                                    && serde_json::from_slice::<Value>(filter_json).is_ok_and(|f| f == json!({"topic": TOPIC}));
                                if valid && subscription_current(&registry, sub_id, generation) {
                                    let (id, receiver) = broker.register(&account);
                                    device = Some((Registered { broker: Arc::clone(&broker), account: account.clone(), device: id }, receiver, sub_id, generation));
                                    Ok(())
                                } else {
                                    host.authorized(Box::pin(send(&replies, decoded.stream_id | 1, Frame::Event { sub_id, event_json: EVENT_REFUSED }))).await
                                }
                            }
                            _ => Ok(()),
                        }
                    }
                    next = async {
                        match device.as_mut() {
                            Some((_, receiver, ..)) => receiver.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let (Some(event), Some((_, _, sub_id, generation))) = (next, device.as_ref()) else { break };
                        let Ok(json) = serde_json::to_vec(event.as_ref()) else { continue };
                        let (sub_id, stream) = (*sub_id, *generation << 1);
                        host.authorized(Box::pin(send(&replies, stream, Frame::Event { sub_id, event_json: &json }))).await
                    }
                };
                if result.is_err() {
                    break;
                }
            }
        })
    }
}

/// Deliver through the host's generation-stamped, bounded reply queue.
async fn send(replies: &ReplySender, stream: u32, frame: Frame<'_>) -> Result<(), ()> {
    let mut wire = Vec::new();
    encode_muxed_frame_into(stream, &frame, &mut wire).map_err(|_| ())?;
    if wire.len() > DESCRIPTOR.max_frame_len {
        return Err(());
    }
    replies.send(Bytes::from(wire)).await.map_err(|_| ())
}

#[cfg(test)]
mod tests {
    //! The broker gives a request to the last-used device, queues without one, and
    //! refuses sessions of other people (D288, D491).
    use super::*;

    /// A broker over an in-memory database with the one table it reads.
    async fn broker() -> Broker {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE terminal_sessions(id BLOB PRIMARY KEY, user_id TEXT NOT NULL, created_at INTEGER, last_seen INTEGER, closed_at INTEGER, remote_host_id BLOB)")
            .execute(&pool)
            .await
            .unwrap();
        Broker::new(pool)
    }

    /// Records a live session `id` owned by `user` on the server's own host.
    async fn session(broker: &Broker, id: u128, user: &str) {
        sqlx::query(
            "INSERT INTO terminal_sessions(id,user_id,created_at,last_seen) VALUES(?,?,0,0)",
        )
        .bind(uuid::Uuid::from_u128(id).as_bytes().as_slice())
        .bind(user)
        .execute(&broker.pool)
        .await
        .unwrap();
    }

    /// A host's `open` request from session `caller` for session `target`.
    fn open(caller: u128, target: u128) -> Value {
        json!({"verb": "open", "caller": uuid::Uuid::from_u128(caller).to_string(),
               "target": {"session": uuid::Uuid::from_u128(target).to_string(), "name": "build"},
               "place": {"side": "beside", "session": uuid::Uuid::from_u128(caller).to_string()}})
    }

    /// Of two open devices, the one touched last gets the request, and only its person may answer.
    #[tokio::test]
    async fn the_last_used_device_gets_the_request_and_answers_it() {
        let broker = Arc::new(broker().await);
        session(&broker, 1, "kayg").await;
        let (phone, mut phone_rx) = broker.register("kayg");
        let (laptop, mut laptop_rx) = broker.register("kayg");
        broker.touch("kayg", phone);
        let asking = tokio::spawn({
            let broker = broker.clone();
            async move { broker.request(None, &open(1, 2)).await }
        });
        let request = phone_rx.recv().await.unwrap();
        assert_eq!(request["verb"], "open");
        assert_eq!(request["host"], "embedded");
        assert_eq!(request["place"]["side"], "beside");
        assert!(
            laptop_rx.try_recv().is_err(),
            "only the last-used device acts"
        );
        assert!(!broker.answer("someone-else", request["id"].as_u64().unwrap(), json!({})));
        assert!(broker.answer(
            "kayg",
            request["id"].as_u64().unwrap(),
            reply(0, "Opened.", "", json!({"queued": false}))
        ));
        assert_eq!(asking.await.unwrap()["message"], "Opened.");
        let _ = laptop;
    }

    /// With no device open the request is queued; a later one for the same session replaces it; the next device gets it.
    #[tokio::test]
    async fn with_no_device_the_request_is_queued_and_replaced_then_delivered_on_open() {
        let broker = broker().await;
        session(&broker, 1, "kayg").await;
        let first = broker.request(None, &open(1, 2)).await;
        assert_eq!(first["data"]["queued"], true);
        assert_eq!(
            first["message"],
            "Queued, will show when you next open infraternal."
        );
        let mut again = open(1, 2);
        again["note"] = json!("second");
        broker.request(None, &again).await;
        broker.request(None, &open(1, 3)).await;
        let (_, mut device) = broker.register("kayg");
        let delivered: Vec<_> = std::iter::from_fn(|| device.try_recv().ok()).collect();
        assert_eq!(
            delivered.len(),
            2,
            "the later request for session 2 replaced the first"
        );
        assert!(delivered.iter().any(|r| r["note"] == "second"));
    }

    /// D288: another person's session, or a terminal no one opened in the app, is refused.
    #[tokio::test]
    async fn another_persons_session_and_an_unlinked_terminal_are_refused() {
        let broker = broker().await;
        session(&broker, 1, "kayg").await;
        session(&broker, 2, "deploy").await;
        assert_eq!(broker.request(None, &open(1, 2)).await["code"], 3);
        assert_eq!(broker.request(None, &open(9, 1)).await["code"], 3);
        // A session from another host never matches a local caller.
        assert_eq!(
            broker
                .request(Some(uuid::Uuid::from_u128(5)), &open(1, 3))
                .await["code"],
            3
        );
    }

    /// A session made by `sessions new` is recorded for the caller's person so the app can show it.
    #[tokio::test]
    async fn a_new_session_is_recorded_for_the_caller() {
        let broker = broker().await;
        session(&broker, 1, "kayg").await;
        broker.request(None, &open(1, 7)).await;
        assert_eq!(
            broker
                .owner(uuid::Uuid::from_u128(7), None)
                .await
                .unwrap()
                .as_deref(),
            Some("kayg")
        );
    }
}
