//! The first-anchor relay's messages between the tab, the server and an approver
//! (`docs/design/first-anchor-fa3-fa5.md` FA3, `contracts/first-anchor.md` §3 and §4, #897).
//!
//! A browser tab that has no roster anchor yet asks the server for a short code
//! (`POST /auth/anchor-start`) and shows a link holding that code and a one-time secret `s`.
//! An anchored approver (the CLI, later the apps) answers with its public `anchor_record` and
//! `tag_browser`, an HMAC under `s` (`POST /auth/anchor-answer`). The tab long-polls for that
//! answer (`POST /auth/anchor-wait`) and checks the tag itself. The server relays the two fields
//! and never learns `s`.
//!
//! This module holds only what travels over HTTP, so the server and every client use one copy:
//!
//! - the request and reply bodies of the three routes ([`AnchorStartRequest`],
//!   [`AnchorStartResponse`], [`AnchorAnswerRequest`], [`AnchorAnswerResponse`],
//!   [`AnchorWaitRequest`], [`AnchorWait`]);
//! - the refusal codes and their HTTP statuses ([`AnchorRefusal`], [`AnchorRefusalBody`]);
//! - the fixed widths and the strict field decoder ([`decode_fixed`], [`AnchorAnswer`]).
//!
//! **What it does not check.** The record's magics, its `state_digest` rule and its tag belong
//! to the first-anchor codec (FA2); the record's deployment, genesis and head belong to the
//! server's keeper. This module only refuses a field of the wrong width or encoding, so nothing
//! but the contract's bytes is ever stored or relayed, and no field can carry free text.
//!
//! Every byte field is canonical unpadded base64url. Every body refuses unknown fields.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::{USER_CODE_LENGTH, server_capability_has_shape};

/// Bytes of `anchor_record` (IAR1): magic, pin and genesis digest (contract §2).
pub const ANCHOR_RECORD_BYTES: usize = 240;
/// Bytes of `tag_browser`, an HMAC-SHA-256 output (contract §4).
pub const TAG_BYTES: usize = 32;
/// Characters of a request code: the join link's user-code shape, 96 random bits (contract §3).
pub const CODE_LENGTH: usize = USER_CODE_LENGTH;
/// Characters of `anchor_record` in unpadded base64url.
pub const ANCHOR_RECORD_CHARS: usize = base64url_chars(ANCHOR_RECORD_BYTES);
/// Characters of `tag_browser` in unpadded base64url.
pub const TAG_CHARS: usize = base64url_chars(TAG_BYTES);
/// Seconds a request lives from its start (first-anchor §3, the join link's bound).
pub const LIFETIME_SECONDS: u64 = 10 * 60;
/// Seconds one wait holds before it answers `pending` (`Prefer: wait=10`).
pub const WAIT_SECONDS: u64 = 10;
/// The largest body any of the three routes reads; the server refuses more before parsing.
pub const MAX_BODY_BYTES: usize = 1024;
/// Bytes of the largest well-formed body, the compact JSON of an answer: code, record and tag.
pub const ANSWER_BODY_BYTES: usize = r#"{"code":"","anchor_record":"","tag":""}"#.len()
    + CODE_LENGTH
    + ANCHOR_RECORD_CHARS
    + TAG_CHARS;

// The widths the contract states, and the body cap above every well-formed body.
const _: () = {
    assert!(ANCHOR_RECORD_CHARS == 320);
    assert!(TAG_CHARS == 43);
    assert!(ANSWER_BODY_BYTES <= MAX_BODY_BYTES);
};

/// Characters of `bytes` bytes in unpadded base64: four per three bytes, rounded up.
const fn base64url_chars(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

/// The body of `POST /auth/anchor-start`: empty. The session cookie says who starts.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnchorStartRequest {}

/// The server's reply to `anchor-start`: the code the tab puts in its link.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnchorStartResponse {
    /// [`CODE_LENGTH`] base64url characters from the server's random source.
    pub code: String,
    /// Seconds until the request is dropped; always [`LIFETIME_SECONDS`].
    pub expires_in: u64,
}

/// The body of `POST /auth/anchor-answer`, sent by an approver with its bearer key.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnchorAnswerRequest {
    /// The code from the link the approver was given.
    pub code: String,
    /// The approver's `anchor_record`, [`ANCHOR_RECORD_CHARS`] characters.
    pub anchor_record: String,
    /// `tag_browser`, [`TAG_CHARS`] characters.
    pub tag: String,
}

/// The server's reply to an accepted answer. Every refusal is an [`AnchorRefusalBody`] instead.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnchorAnswerResponse {
    /// Always `true`: the server took the answer and will hand it to the waiting tab once.
    pub ok: bool,
}

/// The body of `POST /auth/anchor-wait`: which request the tab waits on.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnchorWaitRequest {
    /// The code from the tab's own start reply.
    pub code: String,
}

/// What one wait answered.
///
/// Every variant has braces, even the empty one. Serde reads a unit variant of an internally
/// tagged enum without checking for extra keys, so `deny_unknown_fields` would not cover
/// `{"state":"pending","k":...}`. An empty struct variant is checked like any struct and
/// serializes the same way: `{"state":"pending"}`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum AnchorWait {
    /// No answer within [`WAIT_SECONDS`]. Wait again.
    Pending {},
    /// An approver answered. The server removed the request when it sent this; the tab checks
    /// the tag before it parses the record.
    Answered {
        /// The approver's `anchor_record`, [`ANCHOR_RECORD_CHARS`] characters.
        anchor_record: String,
        /// `tag_browser`, [`TAG_CHARS`] characters.
        tag: String,
    },
}

/// Why the relay refused, as the `code` of an [`AnchorRefusalBody`]. Clients map each one to
/// their own copy and exit code; the server picks the status with [`AnchorRefusal::status`].
///
/// Rate limits (`429` with `Retry-After`), malformed bodies (`400`) and missing sessions or
/// bearers (`401`) carry no code: they come from layers in front of the relay.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum AnchorRefusal {
    /// The server has no roster keeper or no genesis yet (`503`).
    #[serde(rename = "anchor_unavailable")]
    Unavailable,
    /// Too many open requests for this person or this server (`429`).
    #[serde(rename = "anchor_too_many")]
    TooMany,
    /// The bearer key lacks [`crate::DEVICE_APPROVE_SCOPE`] (`403`).
    #[serde(rename = "anchor_scope")]
    Scope,
    /// The code is unknown, expired, another person's or another session's (`404`). One
    /// answer for all of them, so a caller learns nothing about codes it does not hold.
    #[serde(rename = "anchor_request_gone")]
    RequestGone,
    /// The request already has an answer (`409`).
    #[serde(rename = "anchor_answered")]
    Answered,
    /// The record breaks a fixed rule of its layout, such as a non-zero `state_digest`
    /// (contract reason `state_digest_nonzero`) (`400`).
    #[serde(rename = "anchor_record_shape")]
    RecordShape,
    /// The record names another deployment or genesis, a future generation, or a head this
    /// server's roster never had at that generation (`409`).
    #[serde(rename = "anchor_record_foreign")]
    RecordForeign,
    /// Another wait on the same request is still held (`409`).
    #[serde(rename = "anchor_waiting")]
    Waiting,
}

impl AnchorRefusal {
    /// Every refusal, for tests and exhaustive client tables.
    pub const ALL: [Self; 8] = [
        Self::Unavailable,
        Self::TooMany,
        Self::Scope,
        Self::RequestGone,
        Self::Answered,
        Self::RecordShape,
        Self::RecordForeign,
        Self::Waiting,
    ];

    /// The HTTP status the relay sends with this refusal.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::Unavailable => 503,
            Self::TooMany => 429,
            Self::Scope => 403,
            Self::RequestGone => 404,
            Self::Answered | Self::RecordForeign | Self::Waiting => 409,
            Self::RecordShape => 400,
        }
    }

    /// The wire code, the same string serde writes.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "anchor_unavailable",
            Self::TooMany => "anchor_too_many",
            Self::Scope => "anchor_scope",
            Self::RequestGone => "anchor_request_gone",
            Self::Answered => "anchor_answered",
            Self::RecordShape => "anchor_record_shape",
            Self::RecordForeign => "anchor_record_foreign",
            Self::Waiting => "anchor_waiting",
        }
    }
}

/// The JSON body of a refusal: `{"code": "anchor_..."}`.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnchorRefusalBody {
    /// Why the relay refused.
    pub code: AnchorRefusal,
}

/// An answer whose fields passed the width and encoding checks, with the bytes decoded.
///
/// Only the shape is checked: the record's content and the tag are for the codec, the keeper
/// and the tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorAnswer {
    /// The request code, [`CODE_LENGTH`] base64url characters.
    pub code: String,
    /// The approver's `anchor_record`.
    pub anchor_record: [u8; ANCHOR_RECORD_BYTES],
    /// `tag_browser`.
    pub tag: [u8; TAG_BYTES],
}

impl AnchorAnswer {
    /// The body an approver sends for this answer.
    #[must_use]
    pub fn to_request(&self) -> AnchorAnswerRequest {
        AnchorAnswerRequest {
            code: self.code.clone(),
            anchor_record: URL_SAFE_NO_PAD.encode(self.anchor_record),
            tag: URL_SAFE_NO_PAD.encode(self.tag),
        }
    }

    /// The wait reply that hands this answer to the tab. The code stays with the server.
    #[must_use]
    pub fn to_wait(&self) -> AnchorWait {
        AnchorWait::Answered {
            anchor_record: URL_SAFE_NO_PAD.encode(self.anchor_record),
            tag: URL_SAFE_NO_PAD.encode(self.tag),
        }
    }
}

impl AnchorAnswerRequest {
    /// Check every field's width and encoding and decode the bytes.
    ///
    /// Returns `None` for a code that is not [`CODE_LENGTH`] base64url characters, or a record
    /// or tag that is not exactly its width in canonical unpadded base64url. The server answers
    /// `400` for any of them.
    #[must_use]
    pub fn decode(&self) -> Option<AnchorAnswer> {
        if !code_has_shape(&self.code) {
            return None;
        }
        Some(AnchorAnswer {
            code: self.code.clone(),
            anchor_record: decode_fixed(&self.anchor_record)?,
            tag: decode_fixed(&self.tag)?,
        })
    }
}

/// Whether `code` has a request code's shape: exactly [`CODE_LENGTH`] base64url characters.
#[must_use]
pub fn code_has_shape(code: &str) -> bool {
    server_capability_has_shape(code, CODE_LENGTH)
}

/// Decode exactly `N` bytes from canonical unpadded base64url.
///
/// Refuses, before decoding, any input that is not exactly the encoded width of `N` bytes, so
/// the work is bounded by the field's fixed width. Then refuses padding, characters outside the
/// URL-safe alphabet, and non-zero spare bits in the last character: one byte string has one
/// accepted encoding, so a field cannot carry extra bits.
#[must_use]
pub fn decode_fixed<const N: usize>(field: &str) -> Option<[u8; N]> {
    if field.len() != base64url_chars(N) {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(field).ok()?;
    let bytes = <[u8; N]>::try_from(decoded.as_slice()).ok()?;
    // The engine already refuses spare bits; re-encoding keeps the rule if that default moves.
    (URL_SAFE_NO_PAD.encode(bytes) == field).then_some(bytes)
}

/// The wire shapes, widths and refusal codes the server and the clients share.
#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "the fixed wire shapes must round trip; a failure is the test's answer"
)]
mod tests {
    use super::*;

    /// A code of the server's shape.
    const CODE: &str = "AbCdEfGhIjKlMn-_";

    /// An answer with distinct record and tag bytes.
    fn answer() -> AnchorAnswer {
        let mut anchor_record = [0u8; ANCHOR_RECORD_BYTES];
        for (i, byte) in anchor_record.iter_mut().enumerate() {
            *byte = u8::try_from(i % 251).unwrap();
        }
        AnchorAnswer {
            code: CODE.to_owned(),
            anchor_record,
            tag: [0xA5; TAG_BYTES],
        }
    }

    /// The start request is exactly `{}`, and the reply's bytes are pinned.
    #[test]
    fn start_shapes_are_pinned() {
        assert_eq!(serde_json::to_string(&AnchorStartRequest {}).unwrap(), "{}");
        assert_eq!(
            serde_json::from_str::<AnchorStartRequest>("{}").unwrap(),
            AnchorStartRequest {}
        );
        let reply = AnchorStartResponse {
            code: CODE.to_owned(),
            expires_in: LIFETIME_SECONDS,
        };
        assert_eq!(
            serde_json::to_string(&reply).unwrap(),
            r#"{"code":"AbCdEfGhIjKlMn-_","expires_in":600}"#
        );
    }

    /// An answer round trips, and its body is the largest one at [`ANSWER_BODY_BYTES`].
    #[test]
    fn answer_round_trips_at_its_fixed_size() {
        let request = answer().to_request();
        assert_eq!(request.anchor_record.len(), ANCHOR_RECORD_CHARS);
        assert_eq!(request.tag.len(), TAG_CHARS);
        let body = serde_json::to_vec(&request).unwrap();
        assert_eq!(body.len(), ANSWER_BODY_BYTES);
        let parsed: AnchorAnswerRequest = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed.decode().unwrap(), answer());
        assert_eq!(
            serde_json::to_string(&AnchorAnswerResponse { ok: true }).unwrap(),
            r#"{"ok":true}"#
        );
    }

    /// Wait replies are tagged by `state`, and an answered one carries the same fields.
    #[test]
    fn wait_shapes_are_pinned() {
        assert_eq!(
            serde_json::to_string(&AnchorWait::Pending {}).unwrap(),
            r#"{"state":"pending"}"#
        );
        let wait = answer().to_wait();
        let text = serde_json::to_string(&wait).unwrap();
        assert!(text.starts_with(r#"{"state":"answered","anchor_record":""#));
        assert_eq!(serde_json::from_str::<AnchorWait>(&text).unwrap(), wait);
        assert_eq!(
            serde_json::to_string(&AnchorWaitRequest {
                code: CODE.to_owned()
            })
            .unwrap(),
            r#"{"code":"AbCdEfGhIjKlMn-_"}"#
        );
    }

    /// No body takes a field the contract does not name, such as a `k` carrying the secret.
    #[test]
    fn unknown_fields_are_refused() {
        let request = answer().to_request();
        let mut value = serde_json::to_value(&request).unwrap();
        value["k"] = serde_json::Value::String("x".repeat(43));
        assert!(serde_json::from_value::<AnchorAnswerRequest>(value).is_err());
        assert!(serde_json::from_str::<AnchorStartRequest>(r#"{"k":"x"}"#).is_err());
        assert!(serde_json::from_str::<AnchorWaitRequest>(r#"{"code":"","k":"x"}"#).is_err());
        assert!(serde_json::from_str::<AnchorWait>(r#"{"state":"pending","k":"x"}"#).is_err());
        let mut answered = serde_json::to_value(answer().to_wait()).unwrap();
        answered["k"] = serde_json::Value::String("x".repeat(43));
        assert!(serde_json::from_value::<AnchorWait>(answered).is_err());
        assert_eq!(
            serde_json::from_str::<AnchorWait>(r#"{"state":"pending"}"#).unwrap(),
            AnchorWait::Pending {}
        );
        assert!(
            serde_json::from_str::<AnchorStartResponse>(
                r#"{"code":"AbCdEfGhIjKlMn-_","expires_in":600,"k":1}"#
            )
            .is_err()
        );
    }

    /// A record of 239 or 241 bytes, a tag of 31 or 33, padding, the standard alphabet and
    /// non-zero spare bits are all refused; only the exact canonical width decodes.
    #[test]
    fn wrong_widths_and_encodings_are_refused() {
        let good = answer().to_request();
        let with = |edit: &dyn Fn(&mut AnchorAnswerRequest)| {
            let mut request = good.clone();
            edit(&mut request);
            request.decode()
        };
        assert!(with(&|_| {}).is_some());
        for bytes in [ANCHOR_RECORD_BYTES - 1, ANCHOR_RECORD_BYTES + 1] {
            let record = URL_SAFE_NO_PAD.encode(vec![7u8; bytes]);
            assert!(
                with(&|r| r.anchor_record.clone_from(&record)).is_none(),
                "{bytes}"
            );
        }
        for bytes in [TAG_BYTES - 1, TAG_BYTES + 1] {
            let tag = URL_SAFE_NO_PAD.encode(vec![7u8; bytes]);
            assert!(with(&|r| r.tag.clone_from(&tag)).is_none(), "{bytes}");
        }
        // Padded: the 43 characters plus `=`.
        assert!(with(&|r| r.tag.push('=')).is_none());
        // The standard alphabet's `+` and `/` are not base64url.
        assert!(with(&|r| r.tag.replace_range(0..1, "+")).is_none());
        assert!(with(&|r| r.anchor_record.replace_range(0..1, "/")).is_none());
        // 32 bytes leave two spare bits in the 43rd character. The tag 0xA5 repeated ends in
        // `U` (index 20); `V` (index 21) carries the same data with one spare bit set.
        assert!(good.tag.ends_with('U'));
        assert!(with(&|r| r.tag.replace_range(42..43, "V")).is_none());
        // A code of the wrong length or alphabet.
        assert!(with(&|r| r.code.push('A')).is_none());
        assert!(with(&|r| r.code.replace_range(0..1, ".")).is_none());
    }

    /// Each refusal's wire code is the plan's, serde writes the same string, and the statuses
    /// match the refusal table.
    #[test]
    fn refusal_codes_and_statuses_are_pinned() {
        let table = [
            (AnchorRefusal::Unavailable, "anchor_unavailable", 503),
            (AnchorRefusal::TooMany, "anchor_too_many", 429),
            (AnchorRefusal::Scope, "anchor_scope", 403),
            (AnchorRefusal::RequestGone, "anchor_request_gone", 404),
            (AnchorRefusal::Answered, "anchor_answered", 409),
            (AnchorRefusal::RecordShape, "anchor_record_shape", 400),
            (AnchorRefusal::RecordForeign, "anchor_record_foreign", 409),
            (AnchorRefusal::Waiting, "anchor_waiting", 409),
        ];
        assert_eq!(table.map(|(refusal, _, _)| refusal), AnchorRefusal::ALL);
        for (refusal, code, status) in table {
            assert_eq!(refusal.code(), code);
            assert_eq!(refusal.status(), status);
            let body = serde_json::to_string(&AnchorRefusalBody { code: refusal }).unwrap();
            assert_eq!(body, format!(r#"{{"code":"{code}"}}"#));
            assert_eq!(
                serde_json::from_str::<AnchorRefusalBody>(&body)
                    .unwrap()
                    .code,
                refusal
            );
        }
    }
}
