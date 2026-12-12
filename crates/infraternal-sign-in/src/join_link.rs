//! The join link's messages between `infraternal up`, the server and the approving page
//! (contracts/join-link.md §5 and §7, D498, #801).
//!
//! The link itself, the offer encoding, the tags and the proposal parser live in the roster
//! crate (lane JU5L0). This module holds only what travels over HTTP, so the host, the server
//! and the page cannot drift apart:
//!
//! - [`LinkStart`]: the three extra fields of a host's start request (§7 step 1.3);
//! - [`LinkWaitRequest`] and [`LinkWait`]: the host waiting for the approver's answer and,
//!   after it signs, for the committed change (§7 steps 4 and 6);
//! - [`LinkCheckpointRequest`] and [`LinkCheckpoint`]: the checkpoint at the approver's pin
//!   (§7 step 4.2);
//! - [`LinkSubjectRequest`] and [`LinkSubjectReply`]: the host's possession proof going back
//!   (§7 step 4.5).
//!
//! Every byte field is unpadded base64url. The server carries the bytes and never vouches for
//! them: the host and the page check every tag, pin and signature themselves (D491). Sizes are
//! the contract's, taken from the roster crate where it defines them, and the server refuses any
//! other size before it stores or relays a field.

use serde::{Deserialize, Serialize};

/// Most bytes an offer can have (§5); the roster crate's offer parser holds the layout.
pub use infraternal_roster::join_link::{MAX_OFFER_BYTES, TAG_BYTES};
/// Fewest bytes an offer can have: no `WireGuard` key, no uid, a one-byte name (§5).
pub const MIN_OFFER_BYTES: usize = 4 + 16 + 32 + 1 + 1 + 1 + 1 + 1 + 1;
/// The host's raw composite identity key (§5).
pub const IDENTITY_KEY_BYTES: usize = infraternal_roster::record::COMPOSITE_KEY_BYTES;
/// `Pin::to_bytes()`: `IFR2`, deployment, generation, head and state digest (§6).
pub const PIN_BYTES: usize = infraternal_roster::Pin::BYTES;
/// The genesis digest an approver vouches for (§6).
pub const GENESIS_DIGEST_BYTES: usize = 64;
/// How many times one request may be signed again after the roster moved (§7 step 5.3).
pub const MAX_RESIGNS: u8 = 3;

/// The join-link fields a host adds to its start request (§7 step 1.3), next to today's
/// machine facts. The server stores them unchanged and hands them unchanged to the approver.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LinkStart {
    /// The exact offer bytes (§5).
    pub offer: String,
    /// The raw 1,984-byte composite identity key whose SHA-256 the offer holds.
    pub identity_key: String,
    /// `tag_machine` over the offer digest (§6).
    pub tag_machine: String,
}

/// The host asks for the next answer after the one it already has.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinkWaitRequest {
    /// The poll token from the start reply.
    pub token: String,
    /// The highest answer number the host has seen; 0 before the first.
    pub after: u32,
}

/// What the server holds for a waiting host. Answer numbers start at 1 and grow with every
/// proposal or anchor the approver sends, so a re-signed proposal is a new answer.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum LinkWait {
    /// Nothing newer than `after` yet. Ask again.
    Pending,
    /// A proposal to check and, if it passes, sign (§7 step 4).
    Proposal {
        /// This answer's number; send it back with the signature.
        seq: u32,
        /// The canonical proposal bytes, with no `subject_sig` and no `keeper_sig`.
        proposal: String,
        /// `tag_approver` (§6).
        tag_approver: String,
        /// The approver's pin, whose head is the proposal's parent.
        pin: String,
        /// The genesis digest the approver vouches for.
        genesis_digest: String,
    },
    /// Anchor only: the host's record is already live (§7, "A record only a person can
    /// recover from"). There is no proposal to sign.
    Anchor {
        /// This answer's number.
        seq: u32,
        /// `tag_anchor` (§6).
        tag_anchor: String,
        /// The approver's current pin.
        pin: String,
        /// The genesis digest the approver vouches for.
        genesis_digest: String,
    },
    /// The keeper committed a change after the host signed (§7 step 6). The host accepts it
    /// only if it verifies forward from a pin it checked in this request.
    Committed {
        /// The committed change bytes, keeper countersignature included.
        change: String,
    },
    /// The request is over: expired, refused, or the roster kept changing. The host stops.
    Ended,
}

/// The host asks for the checkpoint at the approver's pin (§7 step 4.2).
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinkCheckpointRequest {
    /// The poll token from the start reply.
    pub token: String,
    /// The pin from the answer the host is checking.
    pub pin: String,
}

/// The checkpoint at a pin. The host verifies it against the pin it already checked under a
/// tag; the server cannot change a byte of it unnoticed.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinkCheckpoint {
    /// The checkpoint encoding of the roster state at the pin.
    pub checkpoint: String,
}

/// The host's possession proof for one proposal (§7 step 4.5).
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinkSubjectRequest {
    /// The poll token from the start reply.
    pub token: String,
    /// The answer number of the proposal this proof is for.
    pub seq: u32,
    /// The canonical `subject_sig` encoding.
    pub subject_sig: String,
}

/// What became of a possession proof.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum LinkSubjectReply {
    /// The keeper committed the change. Wait for [`LinkWait::Committed`].
    Committed,
    /// The roster moved first. The approver may sign again; keep waiting.
    Stale,
    /// The keeper refused the change, or the request is over.
    Refused,
}

/// The JSON shapes the host and the server agree on.
#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "the fixed wire shapes must round trip; a failure is the test's answer"
)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Every wait answer is a `state` word plus its fields, and parses back to itself.
    #[test]
    fn wait_answers_have_a_state_word() {
        let cases = [
            (LinkWait::Pending, json!({"state": "pending"})),
            (LinkWait::Ended, json!({"state": "ended"})),
            (
                LinkWait::Committed {
                    change: "AA".into(),
                },
                json!({"state": "committed", "change": "AA"}),
            ),
            (
                LinkWait::Anchor {
                    seq: 2,
                    tag_anchor: "t".into(),
                    pin: "p".into(),
                    genesis_digest: "g".into(),
                },
                json!({"state": "anchor", "seq": 2, "tag_anchor": "t", "pin": "p", "genesis_digest": "g"}),
            ),
        ];
        for (answer, text) in cases {
            assert_eq!(serde_json::to_value(&answer).unwrap(), text);
            assert_eq!(serde_json::from_value::<LinkWait>(text).unwrap(), answer);
        }
        // An answer with a field it doesn't define is refused. (Serde checks unknown fields
        // only on variants that have fields, so `pending` and `ended` carry no such check.)
        assert!(
            serde_json::from_value::<LinkWait>(json!({
                "state": "anchor", "seq": 2, "tag_anchor": "t", "pin": "p",
                "genesis_digest": "g", "proposal": "x"
            }))
            .is_err()
        );
    }

    /// A host's start body carries the link beside today's machine facts, and none without it.
    #[test]
    fn the_start_body_carries_the_link() {
        let link = LinkStart {
            offer: "o".into(),
            identity_key: "k".into(),
            tag_machine: "t".into(),
        };
        let fingerprint = format!("SHA256:{}", "A".repeat(43));
        let host = uuid::Uuid::nil();
        let body: serde_json::Value = serde_json::from_slice(
            &crate::machine_link_start_body(
                host,
                "build-01",
                &fingerprint,
                "system",
                0,
                Some(&link),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            body["link"],
            json!({"offer": "o", "identity_key": "k", "tag_machine": "t"})
        );
        let plain: serde_json::Value = serde_json::from_slice(
            &crate::machine_start_body(host, "build-01", &fingerprint, "system", 0).unwrap(),
        )
        .unwrap();
        assert!(plain.get("link").is_none());
        assert_eq!(
            serde_json::to_value(LinkSubjectReply::Stale).unwrap(),
            json!({"state": "stale"})
        );
    }
}
