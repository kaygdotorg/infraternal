//! Carry Linux host rotation requests and accepted roster positions on the
//! existing authenticated roster control path (#801, D498).
//!
//! A rotation commit first offers the keeper's head and clock window to the
//! rotating host. The keeper orders only an op 16 from that host. The accepted
//! suffix then goes back through ordinary roster sync. A host independently
//! enforces the switch gate, including when no keeper can answer.
//!
//! On the peer side, send the latest verified position as part of delivery of
//! the next mesh configuration. The mesh coordinator retries failed deliveries.
//! The fence is the keeper's head, not only its rotations: a configuration that
//! names a host which just joined must reach a peer whose roster lists that host,
//! or the peer's gate drops it and nothing adds it back (#801 L1 d).
//! A peer that is behind keeps using its verified predecessor through the
//! staged overlap, and receives the accepted position before the new key
//! configuration. This avoids a second data-plane trust path or any grace
//! period for a key that is known to be retired.

use std::sync::{Mutex, PoisonError};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use infraternal_roster::{HeadTuple, InstallationId};
use serde_json::{Value, json};

use crate::{
    auth::{RosterFeed, Standing},
    embedded::EmbeddedAgent,
    remote_runtime::{roster_call, sync_roster_position},
};

/// Per host, remember the keeper head the host was caught up to before its last mesh
/// configuration.
pub(crate) struct Channel {
    /// The keeper behind the existing roster sync.
    feed: RosterFeed,
    /// The installation authorized by this channel or the local socketpair.
    host: InstallationId,
    /// The keeper head this host acknowledged before its last mesh configuration, or `None`
    /// before the first.
    configured_at: Mutex<Option<HeadTuple>>,
}

impl Channel {
    /// Bind one authenticated node channel to its own roster installation.
    pub(crate) fn new(feed: RosterFeed, id: uuid::Uuid) -> Self {
        Self {
            feed,
            host: InstallationId(id.into_bytes()),
            configured_at: Mutex::new(None),
        }
    }

    /// Run any roster work that the mesh action needs before using its key.
    pub(crate) async fn before_call(
        &self,
        actor: &EmbeddedAgent,
        action: &str,
    ) -> Result<(), &'static str> {
        if !matches!(action, "mesh.rotation.commit" | "mesh.configure") {
            return Ok(());
        }
        // One roster exchange with this host at a time: its commit follower may be offering
        // the same head right now (`RosterFeed::host_turn`).
        let _turn = self.feed.host_turn(self.host).await;
        // Membership and head come from one keeper read: a host removed between
        // two reads could otherwise be offered a head past its removal.
        let head = match self.feed.standing(self.host).await {
            // No keeper: the existing mesh behavior stays available. A host the roster never
            // listed (a legacy peer) is never offered the signed chain; its
            // configuration goes on as before, and it has no rotation to order.
            None | Some(Standing::Unlisted) => return Ok(()),
            // A removed host takes no mesh configuration and orders no rotation, even while its
            // transport authority lasts. It reads its own removal from its follower or its
            // cleanup link, not here.
            Some(Standing::Removed(_)) => return Err("Node was removed from the roster."),
            // A keeper that cannot be read could be hiding this host's removal: refuse, and
            // the coordinator retries once the keeper reads again.
            Some(Standing::Unreadable) => return Err("The roster could not be read."),
            Some(Standing::Member(head)) => head,
        };
        match action {
            "mesh.rotation.commit" => self.order_pending(actor, head).await,
            "mesh.configure" => self.sync_before_configure(actor, head).await?,
            _ => {}
        }
        Ok(())
    }

    /// Fetch, order and return at most one host proposal. The host stays queued
    /// when roster sync or ordering fails and decides independently at commit.
    ///
    /// `member_head` is the head this host was read as a member at. Without a rotation window
    /// (the keeper has no clock, or the host left the roster since), the host is caught up to
    /// that head only: never to whatever head the keeper holds by now.
    async fn order_pending(&self, actor: &EmbeddedAgent, member_head: HeadTuple) {
        let (head, window) =
            if let Some((head, now, next_at)) = self.feed.rotation_window(self.host).await {
                (head, Some(json!({"now": now, "next_at": next_at})))
            } else {
                // An already signed change can still arrive when the
                // keeper currently lacks a clock for new proposals.
                (member_head, None)
            };
        let wire = actor.downgrade();
        let reply =
            sync_roster_position(&self.feed, head, window, |input| roster_call(&wire, input))
                .await
                .reply;
        let Some(proposal) = reply
            .as_ref()
            .and_then(|value| value.get("proposal"))
            .and_then(Value::as_str)
            .and_then(|value| STANDARD.decode(value).ok())
        else {
            return;
        };
        if let Some(accepted) = self.feed.order_rotation(self.host, proposal).await {
            sync_roster_position(&self.feed, accepted, None, |input| {
                roster_call(&wire, input)
            })
            .await;
        }
    }

    /// Catch up a listed peer to the keeper's head before delivering a mesh view, whenever
    /// the head moved since its last one: a rotation, and just as much a join or a removal.
    ///
    /// The view may name a host whose `AddMachine` this peer has not verified yet. Its gate
    /// would drop that peer from the view, and roster reconciliation only ever removes, so the
    /// new host would stay unreachable from this peer until some later view. Every
    /// host in a view joined before the view was made, so the head read here lists it. With
    /// equal heads this costs one 108-byte call. A peer that does not catch up gets no view;
    /// the coordinator retries.
    ///
    /// `head` is the keeper's head as read together with this host's membership.
    async fn sync_before_configure(
        &self,
        actor: &EmbeddedAgent,
        head: HeadTuple,
    ) -> Result<(), &'static str> {
        if *self
            .configured_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            == Some(head)
        {
            return Ok(());
        }
        let wire = actor.downgrade();
        let reply = sync_roster_position(&self.feed, head, None, |input| roster_call(&wire, input))
            .await
            .reply;
        if !reply.as_ref().is_some_and(|reply| caught_up(reply, head)) {
            return Err("Node roster is still catching up.");
        }
        *self
            .configured_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(head);
        Ok(())
    }
}

/// Accept an acknowledgement of the offered head or a later pin on the same
/// deployment. Same-generation forks are different heads.
fn caught_up(reply: &Value, target: HeadTuple) -> bool {
    reply
        .get("head")
        .and_then(Value::as_str)
        .and_then(|value| STANDARD.decode(value).ok())
        .and_then(|bytes| HeadTuple::from_bytes(&bytes).ok())
        .is_some_and(|head| {
            head == target
                || head.deployment == target.deployment && head.generation > target.generation
        })
}

/// Configuration delivery waits for the peer's roster acknowledgement.
#[cfg(test)]
mod tests {
    use infraternal_roster::{DeploymentId, Digest};

    use super::*;

    /// A connection at the preceding position has to verify the suffix first.
    #[test]
    fn host_rotation_peer_requires_the_ordered_position_before_mesh_delivery() {
        let target = HeadTuple {
            deployment: DeploymentId([1; 32]),
            generation: 12,
            digest: Digest([2; 64]),
        };
        let lagging = HeadTuple {
            generation: target.generation - 1,
            digest: Digest([3; 64]),
            ..target
        };
        let fork = HeadTuple {
            digest: Digest([4; 64]),
            ..target
        };
        let reply = |head: HeadTuple| json!({"head": STANDARD.encode(head.to_bytes())});
        assert!(!caught_up(&reply(lagging), target));
        assert!(!caught_up(&reply(fork), target));
        assert!(caught_up(&reply(target), target));
    }
}
