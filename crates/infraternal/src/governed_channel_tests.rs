//! A remote answer must mean the same to a command as the control socket's answer, and the
//! sentences must name what to do.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::cli::api_actions::RemoteFailure;
use hyper::StatusCode;

/// Nothing sent, a lost answer and a proxy during a restart stay apart from a refusal, so an
/// apply whose answer is lost is followed and one that never left is reported.
#[test]
fn remote_outcomes_keep_sent_and_unsent_apart() {
    for (failure, outcome) in [
        (RemoteFailure::NotSent, CallError::NotRunning),
        (RemoteFailure::NoAnswer, CallError::Closed),
        (
            RemoteFailure::Refused(StatusCode::BAD_GATEWAY, None),
            CallError::Closed,
        ),
        (
            RemoteFailure::Refused(StatusCode::FORBIDDEN, None),
            CallError::NotAllowed,
        ),
        (
            RemoteFailure::Refused(StatusCode::FORBIDDEN, Some("not permitted".into())),
            CallError::Refused("not permitted".into()),
        ),
        (
            RemoteFailure::Refused(
                StatusCode::BAD_REQUEST,
                Some("a different release is staged".into()),
            ),
            CallError::Refused("a different release is staged".into()),
        ),
        (
            RemoteFailure::Refused(StatusCode::TOO_MANY_REQUESTS, None),
            CallError::Refused("this key reached its action limit".into()),
        ),
        (RemoteFailure::Unreadable, CallError::Broken),
    ] {
        assert_eq!(remote_outcome(failure), outcome);
    }
}

/// A refused grant reads the same for updates and publish nodes and exits "not allowed".
#[test]
fn a_remote_refusal_names_the_grant() {
    for reason in ["not permitted", "forbidden"] {
        let (message, next, exit) = explain_remote(&CallError::Refused(reason.into()));
        assert_eq!(message, "The server refused: not permitted.");
        assert!(next.contains("Mesh role"), "{next}");
        assert_eq!(exit, Exit::NotAllowed);
    }
    assert_eq!(explain_remote(&CallError::NotRunning).2, Exit::Unreachable);
}
