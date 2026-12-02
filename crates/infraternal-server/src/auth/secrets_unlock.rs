//! QR unlock between two signed-in browsers: the server's part (#609, D152, D419).
//!
//! The new device starts a request and waits; a phone signed in to the same
//! account reads it, then approves it with a passkey tap bound to that request
//! and that approval, or refuses it. The tap is its own ceremony, started for one
//! session, one request and one approval digest and spent once (D336, like key
//! approval, #263): it makes no new sign-in, so the phone's session, which the
//! sealed key names, stays the same. The table of open requests is
//! [`infraternal_plugin_secrets::unlock::relay::UnlockRelay`]; this module gives
//! it the account, session and address that the server authenticated, writes the
//! audit row of an answer and wakes the waiting device. Requests live in memory:
//! a restart drops them.
//!
//! Only a signed-in browser reaches these routes: they take the session cookie,
//! so no API key or command line can start or approve an unlock. The server
//! never receives the QR secret or a key.

use super::{
    Auth, CEREMONY, Error, Result, Session, hash, http::current_time, require_live_session_tx,
};
use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use infraternal_plugin_secrets::unlock::{
    qr::{QrApproval, QrRequest, QrStart},
    relay::{RelayCaller, RelayError, RelayOutcome, UnlockRelay},
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex as StdMutex, PoisonError},
    time::Duration,
};
use tokio::sync::{Mutex, watch};

/// The open requests and who is waiting for them, shared by every request of the
/// auth adapter.
#[derive(Clone)]
pub(super) struct SecretsUnlock(Arc<Shared>);

/// What [`SecretsUnlock`] shares.
struct Shared {
    /// The open requests. Held across the audit write of an approval, so a
    /// request is answered once.
    relay: Mutex<UnlockRelay>,
    /// Marked on every answer and cancel, to wake waiting devices.
    answered: watch::Sender<()>,
    /// Requests a device is waiting for right now: one wait per request.
    waiting: StdMutex<HashSet<String>>,
    /// The approval ceremony of a request, by request ID: the newest one only.
    ceremonies: Mutex<HashMap<String, Ceremony>>,
    /// A test's stop just before an approval's audit insert.
    #[cfg(test)]
    pause_before_audit: StdMutex<Option<AuditPause>>,
}

/// Stops an approval at its last step before the audit insert, so a test can
/// move the clock exactly there.
#[cfg(test)]
#[derive(Clone)]
pub(super) struct AuditPause {
    /// Notified when the approval has stopped.
    pub(super) reached: Arc<tokio::sync::Notify>,
    /// Notified by the test to let the approval go on.
    pub(super) resume: Arc<tokio::sync::Notify>,
}

/// One passkey ceremony for approving one request from one session.
struct Ceremony {
    /// The ceremony's ID, as the browser names it.
    id: String,
    /// Hash of the cookie of the session that started it.
    session_hash: String,
    /// The session's account.
    user_id: String,
    /// Digest of the one approval the tap is for.
    approval_digest: String,
    /// When the ceremony ends.
    expires: i64,
}

impl Default for SecretsUnlock {
    fn default() -> Self {
        Self(Arc::new(Shared {
            relay: Mutex::default(),
            answered: watch::channel(()).0,
            waiting: StdMutex::default(),
            ceremonies: Mutex::default(),
            #[cfg(test)]
            pause_before_audit: StdMutex::default(),
        }))
    }
}

/// Holds a request's one wait; dropping it, also when the browser goes away,
/// frees the request for another wait.
struct Wait<'a> {
    /// The waiting set.
    shared: &'a Shared,
    /// The request.
    request_id: &'a str,
}

impl Drop for Wait<'_> {
    fn drop(&mut self) {
        self.shared
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(self.request_id);
    }
}

/// The HTTP answer for a call the relay refused. Another account's request and a
/// request that never was answer alike.
pub(super) fn refusal(error: &RelayError) -> Response {
    let (status, message, code) = match error {
        RelayError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid request", None),
        RelayError::TooMany => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, "60")],
                Json(json!({"error":"too many requests"})),
            )
                .into_response();
        }
        RelayError::Unavailable => (
            StatusCode::NOT_FOUND,
            "unlock request ended",
            Some("secrets_unlock_gone"),
        ),
        RelayError::OwnRequest => (
            StatusCode::CONFLICT,
            "approve on another device",
            Some("secrets_unlock_own"),
        ),
        RelayError::AlreadyAnswered => (
            StatusCode::CONFLICT,
            "unlock request already answered",
            Some("secrets_unlock_answered"),
        ),
        RelayError::Reused => (
            StatusCode::CONFLICT,
            "unlock request ID already used",
            Some("secrets_unlock_reused"),
        ),
        RelayError::AlreadyWaiting => (
            StatusCode::CONFLICT,
            "already waiting for this request",
            Some("secrets_unlock_waiting"),
        ),
    };
    let body = match code {
        Some(code) => json!({"error":message,"code":code}),
        None => json!({"error":message}),
    };
    (status, Json(body)).into_response()
}

/// The relay's view of an authenticated session.
fn caller(session: &Session) -> RelayCaller<'_> {
    RelayCaller {
        account_id: &session.user_id,
        session_id: &session.session_incarnation,
    }
}

/// Writes the audit row of one answer to `request` and returns the time the row
/// records. That time is the later of `now` and the database clock, so an answer
/// is judged against the same instant the audit trail shows for it.
async fn audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    session: &Session,
    action: &str,
    request: &QrRequest,
    now: i64,
) -> Result<i64> {
    let detail = json!({
        "answering_session": session.session_incarnation,
        "asking_session": request.device_id,
        "asking_device": request.device_name,
        "asking_address": request.source_address,
    });
    let recorded = sqlx::query_scalar(
        "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) \
         VALUES (?,?,?,0,MAX(?,unixepoch()),?) RETURNING occurred_at",
    )
    .bind(&session.user_id)
    .bind(action)
    .bind(&request.request_id)
    .bind(now)
    .bind(serde_json::to_string(&detail)?)
    .fetch_one(&mut **tx)
    .await?;
    Ok(recorded)
}

/// The result of a spawned answer.
async fn finished(task: tokio::task::JoinHandle<Result<Value>>) -> Result<Value> {
    task.await.map_err(|_| Error::Denied)?
}

impl SecretsUnlock {
    /// Records a new device's request from `source`; returns the record it checks
    /// before it shows the code.
    pub(super) async fn start(
        &self,
        auth: &Auth,
        token: &str,
        start: &QrStart,
        source: IpAddr,
        now: i64,
    ) -> Result<Value> {
        let session = auth.session(token, now).await?;
        let record = self
            .0
            .relay
            .lock()
            .await
            .start(caller(&session), start, source, now)
            .map_err(Error::SecretsUnlock)?;
        Ok(serde_json::to_value(record)?)
    }

    /// The record of the request a phone scanned.
    pub(super) async fn read(
        &self,
        auth: &Auth,
        token: &str,
        request_id: &str,
        now: i64,
    ) -> Result<Value> {
        let session = auth.session(token, now).await?;
        let mut relay = self.0.relay.lock().await;
        let record = relay
            .read(caller(&session), request_id, now)
            .map_err(Error::SecretsUnlock)?;
        Ok(serde_json::to_value(record)?)
    }

    /// Starts the passkey ceremony that approves one request from this session
    /// with the approval whose digest is `approval_digest`; returns the options
    /// for the browser. A second start replaces the first.
    pub(super) async fn approve_start(
        &self,
        auth: &Auth,
        token: &str,
        request_id: &str,
        approval_digest: &str,
        now: i64,
    ) -> Result<Value> {
        // 32 bytes in base64url.
        if approval_digest.len() != 43 {
            return Err(Error::Invalid);
        }
        let session = auth.session(token, now).await?;
        // Only for a request this session could approve now.
        self.0
            .relay
            .lock()
            .await
            .read(caller(&session), request_id, now)
            .map_err(Error::SecretsUnlock)?;
        let mut ceremonies = self.0.ceremonies.lock().await;
        ceremonies.retain(|_, ceremony| ceremony.expires > now);
        if let Some(replaced) = ceremonies.remove(request_id) {
            auth.pending.lock().await.logins.remove(&replaced.id);
        }
        let start = auth.login_start(&session.user_id, now).await?;
        let id = start["ceremony"].as_str().ok_or(Error::Denied)?.to_owned();
        ceremonies.insert(
            request_id.to_owned(),
            Ceremony {
                id,
                session_hash: hash(token),
                user_id: session.user_id,
                approval_digest: approval_digest.to_owned(),
                expires: now + CEREMONY,
            },
        );
        Ok(start)
    }

    /// Approves a request with the passkey proof of the ceremony started for this
    /// session, this request and this approval. The ceremony is spent by this
    /// call; the audit row is written before the new device can collect the
    /// answer.
    pub(super) async fn approve_finish(
        &self,
        auth: &Auth,
        token: &str,
        ceremony: &str,
        proof: Value,
        approval: QrApproval,
        now: i64,
    ) -> Result<Value> {
        let session = auth.session(token, now).await?;
        let bound = {
            let mut ceremonies = self.0.ceremonies.lock().await;
            let bound = ceremonies.get(&approval.request_id).ok_or(Error::Denied)?;
            // Another session, request or approval cannot spend this ceremony,
            // and a mismatch leaves it for the page that started it.
            if bound.id != ceremony
                || bound.session_hash != hash(token)
                || bound.approval_digest != approval.digest()
            {
                return Err(Error::Denied);
            }
            ceremonies
                .remove(&approval.request_id)
                .ok_or(Error::Denied)?
        };
        if bound.expires <= now {
            return Err(Error::Denied);
        }
        let verified = auth.verify_passkey(&bound.id, proof, now).await?;
        if verified.user() != bound.user_id {
            return Err(Error::Denied);
        }
        let credential = verified.credential().to_owned();
        let (service, auth) = (self.clone(), auth.clone());
        let session_hash = bound.session_hash;
        // Its own task: an approval and its audit row finish even if the phone's
        // browser goes away in the middle.
        finished(tokio::spawn(async move {
            // Held across the writes, so a request is answered once.
            let mut relay = service.0.relay.lock().await;
            // The proof check and the waits for the relay and the writer can each
            // take long enough to cross the request's 60 s deadline, so the clock is
            // read again after each wait and the checks run on the new time.
            let now = super::http::current_time(&auth)?;
            relay
                .check_approval(caller(&session), &approval, now)
                .map_err(Error::SecretsUnlock)?;
            let mut tx = infraternal_plugin_api::storage::begin_immediate(&auth.pool).await?;
            let now = super::http::current_time(&auth)?;
            let request = relay
                .check_approval(caller(&session), &approval, now)
                .map_err(Error::SecretsUnlock)?
                .clone();
            require_live_session_tx(&mut tx, &session_hash, &session.user_id, now).await?;
            let registered: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM passkeys WHERE id=? AND user_id=?)",
            )
            .bind(&credential)
            .bind(&session.user_id)
            .fetch_one(&mut *tx)
            .await?;
            if !registered {
                return Err(Error::Denied);
            }
            #[cfg(test)]
            service.pause_before_audit().await;
            // The queries above can wait too: the row takes a clock read of its own.
            let now = super::http::current_time(&auth)?;
            let recorded =
                audit(&mut tx, &session, "secrets.unlock.approve", &request, now).await?;
            // The row says when the approval happened. Judge the deadline on that
            // same instant, so an approval cannot be audited after its request
            // ended; the early return rolls the row back. Nothing waits between
            // here and the answer, so the answer carries the same time.
            relay
                .check_approval(caller(&session), &approval, recorded)
                .map_err(Error::SecretsUnlock)?;
            tx.commit().await?;
            relay
                .approve(caller(&session), &approval, recorded)
                .map_err(Error::SecretsUnlock)?;
            drop(relay);
            service.0.answered.send_replace(());
            Ok(json!({"ok":true}))
        }))
        .await
    }

    /// Refuses a request from the phone, with an audit row, or cancels it from
    /// the device that asked. Neither needs a tap: both only say no.
    pub(super) async fn refuse(
        &self,
        auth: &Auth,
        token: &str,
        request_id: &str,
        now: i64,
    ) -> Result<Value> {
        let session = auth.session(token, now).await?;
        let (service, auth) = (self.clone(), auth.clone());
        let request_id = request_id.to_owned();
        let session_hash = hash(token);
        // Its own task: a refusal and its audit row finish even if the browser
        // goes away in the middle.
        finished(tokio::spawn(async move {
            // Held across the audit write, so the new device cannot learn of a
            // refusal that is not yet recorded, and a failed write refuses nothing.
            let mut relay = service.0.relay.lock().await;
            let audited = relay
                .check_refusal(caller(&session), &request_id, now)
                .map_err(Error::SecretsUnlock)?
                .cloned();
            if let Some(request) = &audited {
                let mut tx = infraternal_plugin_api::storage::begin_immediate(&auth.pool).await?;
                require_live_session_tx(&mut tx, &session_hash, &session.user_id, now).await?;
                audit(&mut tx, &session, "secrets.unlock.refuse", request, now).await?;
                tx.commit().await?;
            }
            relay
                .refuse(caller(&session), &request_id, now)
                .map_err(Error::SecretsUnlock)?;
            drop(relay);
            service.0.answered.send_replace(());
            // The request has its answer: a ceremony left for it is dropped too.
            if let Some(ended) = service.0.ceremonies.lock().await.remove(&request_id) {
                auth.pending.lock().await.logins.remove(&ended.id);
            }
            Ok(json!({"ok":true}))
        }))
        .await
    }

    /// Holds the new device's call until its request has an answer or ends, and
    /// delivers it once: `approved` with the answer to open, `refused`, or
    /// `ended` for a request that expired, was cancelled or is not this
    /// session's.
    pub(super) async fn wait(&self, auth: &Auth, token: &str, request_id: &str) -> Result<Value> {
        let session = auth.session(token, current_time(auth)?).await?;
        // Subscribed before the first look, so no answer slips in between.
        let mut answered = self.0.answered.subscribe();
        let mut held = None;
        let outcome = loop {
            let now = current_time(auth)?;
            let ends = {
                let mut relay = self.0.relay.lock().await;
                match relay.take(caller(&session), request_id, now) {
                    Ok(Some(outcome)) => break Some(outcome),
                    Ok(None) => relay
                        .ends_at(caller(&session), request_id, now)
                        .map_err(Error::SecretsUnlock)?,
                    Err(RelayError::Unavailable) => break None,
                    Err(error) => return Err(Error::SecretsUnlock(error)),
                }
            };
            // Claimed only for the session's own open request.
            if held.is_none() {
                held = Some(self.claim_wait(request_id)?);
            }
            let left = u64::try_from(ends.saturating_sub(now).saturating_add(1)).unwrap_or(1);
            // Waking on the timeout is how an unanswered request ends.
            let _ = tokio::time::timeout(Duration::from_secs(left), answered.changed()).await;
        };
        // The login may have ended while the call was held.
        auth.session(token, current_time(auth)?).await?;
        Ok(match outcome {
            Some(RelayOutcome::Approved(answer)) => {
                json!({"state":"approved","answer":answer})
            }
            Some(RelayOutcome::Refused) => json!({"state":"refused"}),
            None => json!({"state":"ended"}),
        })
    }

    /// Takes the request's one wait.
    fn claim_wait<'a>(&'a self, request_id: &'a str) -> Result<Wait<'a>> {
        let claimed = self
            .0
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(request_id.to_owned());
        if !claimed {
            return Err(Error::SecretsUnlock(RelayError::AlreadyWaiting));
        }
        Ok(Wait {
            shared: &self.0,
            request_id,
        })
    }

    /// Makes the next approvals stop before their audit insert, for tests.
    #[cfg(test)]
    pub(super) fn pause_approvals_before_audit(&self) -> AuditPause {
        let pause = AuditPause {
            reached: Arc::default(),
            resume: Arc::default(),
        };
        *self
            .0
            .pause_before_audit
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(pause.clone());
        pause
    }

    /// Stops here when a test asked for it; see [`AuditPause`].
    #[cfg(test)]
    async fn pause_before_audit(&self) {
        let pause = self
            .0
            .pause_before_audit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.resume.notified().await;
        }
    }

    /// How many approval ceremonies are open, for tests.
    #[cfg(test)]
    pub(super) async fn ceremonies_open(&self) -> usize {
        self.0.ceremonies.lock().await.len()
    }

    /// Takes the table of open requests, to hold a call between its steps in tests.
    #[cfg(test)]
    pub(super) async fn hold_relay(&self) -> tokio::sync::MutexGuard<'_, UnlockRelay> {
        self.0.relay.lock().await
    }

    /// How many requests have a device waiting, for tests.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.0
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}
