//! Immutable join settings validated before an administrator signs a roster policy.

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use super::{Error, Result, hash};

/// Machine enrollment scope. Device sign-in cannot mint it.
pub(super) const JOIN_SCOPE: &str = "hosts:join";

/// The selected mode constrains every admission made with this key.
#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum InstallMode {
    /// System service only.
    System,
    /// User service only.
    User,
    /// Either mode.
    #[default]
    Both,
}

/// The owner recorded on the host. Community supports the creator or a shared machine.
#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Owner {
    /// The creator owns the joined machine.
    #[default]
    Creator,
    /// The creator is recorded for audit and the machine has no personal access.
    Shared,
}

/// Every field approved in the creation tap, including explicit choices for both expiry clocks.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JoinKeySettings {
    /// Display name of the API key.
    pub(super) name: String,
    /// Additional scopes chosen from the API's known read scopes.
    #[serde(default)]
    pub(super) read_scopes: Vec<String>,
    /// Inclusive lifetime limit for successful admissions, or unlimited.
    #[serde(default = "one_use")]
    pub(super) max_uses: Option<NonZeroU32>,
    /// Exclusive Unix second at which the key stops working, or forever.
    #[serde(deserialize_with = "Option::deserialize")]
    pub(super) expires_at: Option<i64>,
    /// Maximum seconds between successful uses, or forever.
    #[serde(deserialize_with = "Option::deserialize")]
    pub(super) inactivity_seconds: Option<NonZeroU32>,
    /// Accepted machine install mode.
    #[serde(default)]
    pub(super) mode: InstallMode,
    /// Tags selected on the creation screen.
    #[serde(default)]
    pub(super) tags: Vec<String>,
    /// Association of the joined machine with a person.
    #[serde(default)]
    owner: Owner,
    /// Seconds offline before removal, or keep the machine.
    pub(super) offline_seconds: Option<u32>,
    /// Permit reach beyond grants for the machine's tags.
    #[serde(default)]
    pub(super) reach_all: bool,
}

/// Choose one admission when a draft omits its limit. Explicit null means unlimited.
const fn one_use() -> Option<NonZeroU32> {
    NonZeroU32::new(1)
}

impl JoinKeySettings {
    /// Check every choice and canonicalize the two sets before computing the tap digest.
    pub(super) fn validate(&mut self, now: i64) -> Result<()> {
        if self.name.trim() != self.name
            || self.name.is_empty()
            || self.name.len() > 128
            || self.name.chars().any(char::is_control)
            || self.expires_at.is_some_and(|end| end <= now)
            || self
                .offline_seconds
                .is_some_and(|time| !infraternal_roster::limits::setup_offline_window(time))
            || self.tags.len() > 64
            || self.tags.iter().any(|tag| tag.is_empty() || tag.len() > 63)
            || (self.shared() && self.tags.is_empty())
        {
            return Err(Error::Invalid);
        }
        let read_scope_count = infraternal_sign_in::SCOPES
            .iter()
            .chain(&infraternal_sign_in::ADDITIONAL_SCOPES)
            .filter(|scope| scope.ends_with(":read"))
            .count();
        if self.read_scopes.len() > read_scope_count
            || !self.read_scopes.iter().all(|scope| {
                let scope = scope.as_str();
                scope.ends_with(":read")
                    && (infraternal_sign_in::SCOPES.contains(&scope)
                        || infraternal_sign_in::ADDITIONAL_SCOPES.contains(&scope))
            })
        {
            return Err(Error::Invalid);
        }
        self.read_scopes.sort_unstable();
        self.tags.sort_unstable();
        if self.read_scopes.windows(2).any(|pair| pair[0] == pair[1])
            || self.tags.windows(2).any(|pair| pair[0] == pair[1])
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Shared machines keep the creator as their audit owner, with no person link.
    pub(super) const fn shared(&self) -> bool {
        matches!(self.owner, Owner::Shared)
    }

    /// Bind the tap to every setting in stable field order, after validation.
    pub(super) fn tap_digest(&self) -> Result<String> {
        Ok(hash(&serde_json::to_string(self)?))
    }

    /// Scopes for the ordinary API key row. The join permission is intrinsic to this draft.
    pub(super) fn scopes(&self) -> Vec<&str> {
        std::iter::once(JOIN_SCOPE)
            .chain(self.read_scopes.iter().map(String::as_str))
            .collect()
    }
}

/// Check the same settings shape the signed policy and creation tap will bind.
#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "known fixture settings must decode")]
mod tests {
    use super::*;
    use serde_json::json;

    /// Make a request with every available setting explicit.
    fn settings() -> serde_json::Value {
        json!({
            "name": "builders",
            "read_scopes": ["status:read", "hosts:read"],
            "max_uses": 1,
            "expires_at": 10_000,
            "inactivity_seconds": 3_600,
            "mode": "system",
            "tags": ["build", "test"],
            "owner": "shared",
            "offline_seconds": 3_600,
            "reach_all": false
        })
    }

    /// Decode and validate the wire shape under a fixed time.
    fn parse(value: serde_json::Value) -> Result<JoinKeySettings> {
        let mut settings: JoinKeySettings = serde_json::from_value(value)?;
        settings.validate(100)?;
        Ok(settings)
    }

    /// Reordering a set preserves the signed settings. Each changed choice needs a new tap.
    #[test]
    fn approval_covers_each_immutable_setting() {
        let original = parse(settings()).unwrap().tap_digest().unwrap();
        let mut reordered = settings();
        reordered["read_scopes"] = json!(["hosts:read", "status:read"]);
        reordered["tags"] = json!(["test", "build"]);
        let reordered = parse(reordered).unwrap();
        assert_eq!(reordered.tap_digest().unwrap(), original);
        assert_eq!(
            reordered.scopes(),
            [JOIN_SCOPE, "hosts:read", "status:read"]
        );
        for (field, value) in [
            ("name", json!("phones")),
            ("read_scopes", json!(["hosts:read"])),
            ("max_uses", json!(null)),
            ("expires_at", json!(null)),
            ("inactivity_seconds", json!(null)),
            ("mode", json!("both")),
            ("tags", json!(["test"])),
            ("owner", json!("creator")),
            ("offline_seconds", json!(null)),
            ("reach_all", json!(true)),
        ] {
            let mut changed = settings();
            changed[field] = value;
            assert_ne!(
                parse(changed).unwrap().tap_digest().unwrap(),
                original,
                "{field}"
            );
        }
    }

    /// Shared joins need a tag. Join keys never carry a write, connect or approval scope.
    #[test]
    fn malformed_limits_and_widening_scopes_are_refused() {
        for (field, value) in [
            ("read_scopes", json!(["hosts:write"])),
            ("read_scopes", json!(["terminal:connect"])),
            ("read_scopes", json!(["fake:read"])),
            ("read_scopes", json!(["hosts:read", "hosts:read"])),
            ("tags", json!([])),
            ("tags", json!(["build", "build"])),
            ("max_uses", json!(0)),
            ("expires_at", json!(100)),
            ("inactivity_seconds", json!(0)),
            ("offline_seconds", json!(42)),
        ] {
            let mut changed = settings();
            changed[field] = value;
            assert!(parse(changed).is_err(), "{field}");
        }
    }
}
