//! The signed-in browser's push notification routes (#770).
//!
//! Each route acts on the caller's own login session or account only:
//! subscribing this browser, turning it off, reading and changing the
//! account's kinds, and resolving a notification's tap id. None of them
//! needs a passkey tap: they change only who gets told about one's own
//! events, and the owner asked for no new taps (2026-12-02).
use super::{Auth, Error, Result, hash};
use crate::push::{NewSubscription, PreferencesUpdate};
use serde::Deserialize;
use serde_json::{Value, json};

/// Names one notification's tap id.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PushOpen {
    /// The id from the notification payload.
    pub(super) id: String,
}

impl Auth {
    /// The server's public VAPID key, whether this browser is subscribed,
    /// and the account's choices: everything a Settings row needs.
    pub(super) async fn push_status(&self, token: &str, now: i64) -> Result<Value> {
        let session = self.session(token, now).await?;
        Ok(json!({
            "public_key": self.push.public_key().await?,
            "subscribed": self.push.subscribed(&hash(token)).await?,
            "preferences": self.push.preferences(&session.user_id).await?,
        }))
    }

    /// Save this browser's subscription for this login session.
    pub(super) async fn push_subscribe(
        &self,
        token: &str,
        subscription: NewSubscription,
        now: i64,
    ) -> Result<Value> {
        let session = self.session(token, now).await?;
        match self
            .push
            .subscribe(&hash(token), &session.user_id, &subscription, now)
            .await
        {
            Ok(Ok(())) => Ok(json!({ "subscribed": true })),
            Ok(Err(_)) => Err(Error::Invalid),
            // The session ended between the check and the write.
            Err(sqlx::Error::RowNotFound) => Err(Error::Denied),
            Err(error) => Err(error.into()),
        }
    }

    /// Stop notifications on this browser.
    pub(super) async fn push_unsubscribe(&self, token: &str, now: i64) -> Result<Value> {
        self.session(token, now).await?;
        self.push.unsubscribe(&hash(token)).await?;
        Ok(json!({ "subscribed": false }))
    }

    /// Change which kinds the account is told about.
    pub(super) async fn push_preferences_update(
        &self,
        token: &str,
        update: PreferencesUpdate,
        now: i64,
    ) -> Result<Value> {
        let session = self.session(token, now).await?;
        let preferences = self
            .push
            .update_preferences(&session.user_id, &update)
            .await?;
        Ok(json!({ "preferences": preferences }))
    }

    /// Where a notification's tap leads. An unknown, expired or foreign id
    /// is a plain refusal, so ids cannot be probed.
    pub(super) async fn push_open(&self, token: &str, open: &PushOpen, now: i64) -> Result<Value> {
        let session = self.session(token, now).await?;
        let target = self
            .push
            .open(&open.id, &session.user_id, now)
            .ok_or(Error::Denied)?;
        Ok(serde_json::to_value(target)?)
    }
}
