//! Browser Inbox subscriptions, role checks and coalesced refresh notices.

use axum::extract::ws::Message;
use infraternal_protocol::Frame;

use super::{CONTROL_STREAM, WebSocketState, send_frame};

/// Inbox lists share the same invalidation frame and keep distinct read scopes.
#[derive(Clone, Copy)]
pub(super) enum InboxTopic {
    /// The unassigned waiting device requests that any approver may read.
    WaitingDevices,
    /// The current Owner's access reports for their account.
    AccessReports,
    /// Join-key admissions and offline removals visible to the current Owner.
    JoinKeys,
}

impl InboxTopic {
    /// Recognize an exact Inbox filter before plugin subscription dispatch.
    pub(super) fn parse(filter: &[u8]) -> Option<Self> {
        let filter = serde_json::from_slice::<serde_json::Value>(filter).ok()?;
        match filter.get("topic")?.as_str()? {
            "auth.device-waiting" if filter.as_object()?.len() == 1 => Some(Self::WaitingDevices),
            "remote.access-reports" if filter.as_object()?.len() == 1 => Some(Self::AccessReports),
            "auth.api-join-inbox" if filter.as_object()?.len() == 1 => Some(Self::JoinKeys),
            _ => None,
        }
    }

    /// Recheck the current read role before delivering any notice.
    pub(super) async fn admits(self, state: &WebSocketState, user: &str) -> Result<bool, ()> {
        match self {
            Self::WaitingDevices => {
                crate::auth::can_approve_devices(&state.pool, user, Some("device"))
                    .await
                    .map_err(|_| ())
            }
            #[cfg(feature = "remote")]
            Self::AccessReports | Self::JoinKeys => sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND owner=1 AND removed_at IS NULL)",
            )
            .bind(user)
            .fetch_one(&state.pool)
            .await
            .map_err(|_| ()),
            #[cfg(not(feature = "remote"))]
            Self::AccessReports | Self::JoinKeys => Ok(false),
        }
    }
}

/// Coalescing cursors for the Inbox. Resubscribing replaces the old cursor.
#[derive(Default)]
pub(super) struct InboxSubscriptions {
    /// The shared list for people with the approval role.
    waiting: InboxCursor,
    /// The authenticated Owner's report list.
    reports: InboxCursor,
    /// The authenticated Owner's join-key activity.
    join_keys: InboxCursor,
    /// The account's role remains watched even when the shared list is refused.
    waiting_role: InboxCursor,
}

/// The browser's subscription ID and the watch cursor installed for it.
type InboxCursor = Option<(u32, crate::auth::AccountSubscription)>;

/// An Inbox socket wakes for a list change or a change to its own approval role.
pub(super) enum InboxChange {
    /// Recheck list authority before sending the hint.
    List(InboxTopic, u32),
    /// Recompute admission and tell the client to reconcile its rows.
    Role(u32),
}

impl InboxSubscriptions {
    /// Install watches before the initial acknowledgement. A waiting-device refusal
    /// also acknowledges the subscription so a reconnect clears an older snapshot.
    pub(super) async fn subscribe(
        &mut self,
        state: &WebSocketState,
        user: &str,
        sub_id: u32,
        topic: InboxTopic,
    ) -> Result<bool, ()> {
        match topic {
            InboxTopic::WaitingDevices => {
                self.waiting_role = Some((sub_id, state.auth.inbox_role_events(user)));
                self.sync_waiting(state, user, sub_id).await?;
                Ok(true)
            }
            InboxTopic::AccessReports => {
                self.reports = if topic.admits(state, user).await? {
                    Some((sub_id, state.auth.inbox_events(Some(user))))
                } else {
                    None
                };
                Ok(self.reports.is_some())
            }
            #[cfg(feature = "remote")]
            InboxTopic::JoinKeys => {
                self.join_keys = if topic.admits(state, user).await? {
                    Some((sub_id, state.auth.join_key_inbox_events()))
                } else {
                    None
                };
                Ok(self.join_keys.is_some())
            }
            #[cfg(not(feature = "remote"))]
            InboxTopic::JoinKeys => Ok(false),
        }
    }

    /// Register before checking the role. A commit during admission must reach the
    /// first HTTPS snapshot or leave a pending wake. A refused cursor is dropped.
    pub(super) async fn sync_waiting(
        &mut self,
        state: &WebSocketState,
        user: &str,
        sub_id: u32,
    ) -> Result<(), ()> {
        self.waiting = Some((sub_id, state.auth.inbox_events(None)));
        if !InboxTopic::WaitingDevices.admits(state, user).await? {
            self.waiting = None;
        }
        Ok(())
    }

    /// Wait for a list or role to change. A cursor without a subscriber stays idle.
    pub(super) async fn changed(&mut self) -> Option<InboxChange> {
        tokio::select! {
            sub_id = inbox_cursor_changed(&mut self.waiting_role) => sub_id.map(InboxChange::Role),
            sub_id = inbox_cursor_changed(&mut self.waiting) => sub_id.map(|id| InboxChange::List(InboxTopic::WaitingDevices, id)),
            sub_id = inbox_cursor_changed(&mut self.reports) => sub_id.map(|id| InboxChange::List(InboxTopic::AccessReports, id)),
            sub_id = inbox_cursor_changed(&mut self.join_keys) => sub_id.map(|id| InboxChange::List(InboxTopic::JoinKeys, id)),
        }
    }
}

/// Watch retains just one unread change even if several commits finish together.
async fn inbox_cursor_changed(cursor: &mut InboxCursor) -> Option<u32> {
    match cursor {
        Some((id, events)) => events.changed().await.ok().map(|()| *id),
        None => std::future::pending().await,
    }
}

/// The subscription ID identifies the read. The event carries no request data.
pub(super) async fn send_inbox_refresh<K>(
    sink: &mut K,
    sub_id: u32,
    encode: &mut Vec<u8>,
) -> Result<(), ()>
where
    K: futures_util::Sink<Message, Error = axum::Error> + Unpin,
{
    send_frame(
        sink,
        CONTROL_STREAM,
        &Frame::Event {
            sub_id,
            event_json: b"{}",
        },
        encode,
    )
    .await
}
