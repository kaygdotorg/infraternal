//! The authority contract on its own: the D333 proof of a declaration, the surface a bearer may
//! report, and the order [`dispatch`] keeps (admit, run, recheck a read, record once).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::{DryRun, Permission, SchemaRef, Target};

/// A declaration with the two fields the proof depends on.
const fn action(effect: Effect, fresh_passkey: bool) -> ActionDef {
    ActionDef {
        id: "fixture.act",
        summary: "Act",
        instructions: &["Act."],
        input: SchemaRef("Empty"),
        output: SchemaRef("Empty"),
        permission: Permission::One("server.configure"),
        effect,
        target: Target::Global,
        dry_run: DryRun::Unsupported,
        opens: None,
        api_scope: Some("settings:write"),
        fresh_passkey,
    }
}

/// D333: reads need no tap, ordinary changes sit in the admin window, and the tap-each-time list
/// stays tap-each-time whatever its effect.
#[test]
fn the_proof_follows_the_declaration() {
    assert_eq!(action(Effect::Read, false).proof(), Proof::Live);
    assert_eq!(action(Effect::Write, false).proof(), Proof::AdminWindow);
    assert_eq!(
        action(Effect::Destructive, false).proof(),
        Proof::AdminWindow
    );
    assert_eq!(action(Effect::Write, true).proof(), Proof::EachTime);
    assert_eq!(action(Effect::Read, true).proof(), Proof::EachTime);
}

/// A bearer request can name itself a command or an MCP server, never the local operator or the
/// web canvas.
#[test]
fn a_bearer_cannot_report_a_surface_it_cannot_be() {
    assert_eq!(Surface::reported(Some("cli")), Surface::Cli);
    assert_eq!(Surface::reported(Some("mcp")), Surface::Mcp);
    for header in [None, Some("local"), Some("web"), Some("CLI"), Some("")] {
        assert_eq!(Surface::reported(header), Surface::Api, "{header:?}");
    }
}

#[cfg(feature = "socket-host")]
mod dispatch_order {
    //! What a handler sees, with a host that records every step.
    use super::*;
    use crate::{Operation, SocketHost};
    use std::sync::{Arc, Mutex};

    /// The shared step log.
    type Log = Arc<Mutex<Vec<String>>>;

    /// An admission whose later checks answer `later`.
    struct Admitted {
        log: Log,
        later: Result<(), Refusal>,
    }

    impl Admission for Admitted {
        fn person(&self) -> Option<&str> {
            Some("person")
        }
        fn surface(&self) -> Surface {
            Surface::Api
        }
        fn name_target(&self, target: String) {
            self.log.lock().unwrap().push(format!("target {target}"));
        }
        fn recheck<'a>(&'a self, _: &'a dyn Grant) -> Operation<'a, Result<(), Refusal>> {
            Box::pin(async move {
                self.log.lock().unwrap().push("recheck".into());
                self.later
            })
        }
        fn check<'a>(
            &'a self,
            _: &'a mut sqlx::Transaction<'static, sqlx::Sqlite>,
            _: &'a dyn Grant,
        ) -> Operation<'a, Result<(), Refusal>> {
            Box::pin(async move { self.later })
        }
        fn finish(&self, outcome: Result<(), &'static str>) -> Operation<'_, ()> {
            Box::pin(async move {
                self.log.lock().unwrap().push(format!("finish {outcome:?}"));
            })
        }
    }

    /// A host that admits with `admit`, or uses the trait's default when `None`.
    struct Host {
        log: Log,
        admit: Option<(Result<(), Refusal>, Result<(), Refusal>)>,
    }

    impl SocketHost for Host {
        fn user_id(&self) -> &'static str {
            "person"
        }
        fn token_hash(&self) -> &'static str {
            "hash"
        }
        fn authorized<'a>(
            &'a self,
            operation: Operation<'a, Result<(), ()>>,
        ) -> Operation<'a, Result<(), ()>> {
            operation
        }
        fn fresh(&self, _: i64) -> Operation<'_, bool> {
            Box::pin(async { true })
        }
        fn live(&self) -> Operation<'_, bool> {
            Box::pin(async { true })
        }
        fn may_configure(&self) -> Operation<'_, bool> {
            Box::pin(async { true })
        }
        fn admit<'a>(
            &'a self,
            call: &'a ActionCall<'_>,
        ) -> Operation<'a, Result<Arc<dyn Admission>, Refusal>> {
            Box::pin(async move {
                let Some((first, later)) = self.admit else {
                    return DefaultHost.admit(call).await;
                };
                self.log.lock().unwrap().push("admit".into());
                first?;
                Ok(Arc::new(Admitted {
                    log: self.log.clone(),
                    later,
                }) as Arc<dyn Admission>)
            })
        }
    }

    /// A host that implements nothing beyond the required methods.
    struct DefaultHost;

    impl SocketHost for DefaultHost {
        fn user_id(&self) -> &'static str {
            "person"
        }
        fn token_hash(&self) -> &'static str {
            "hash"
        }
        fn authorized<'a>(
            &'a self,
            operation: Operation<'a, Result<(), ()>>,
        ) -> Operation<'a, Result<(), ()>> {
            operation
        }
        fn fresh(&self, _: i64) -> Operation<'_, bool> {
            Box::pin(async { true })
        }
        fn live(&self) -> Operation<'_, bool> {
            Box::pin(async { true })
        }
        fn may_configure(&self) -> Operation<'_, bool> {
            Box::pin(async { true })
        }
    }

    /// Run `effect` through the dispatcher and return the answer with the recorded steps.
    async fn run(
        host: Host,
        effect: Effect,
        answer: Result<u8, &'static str>,
    ) -> (Result<u8, &'static str>, Vec<String>) {
        let log = host.log.clone();
        let ran = log.clone();
        let result = dispatch(
            &host,
            ActionCall {
                action: action(effect, false),
                target: None,
                grant: &ServerAdmin,
            },
            |_| async move {
                ran.lock().unwrap().push("run".into());
                answer
            },
        )
        .await;
        let steps = log.lock().unwrap().clone();
        (result, steps)
    }

    /// A host that does not implement admission refuses, and the handler never runs.
    #[tokio::test]
    async fn a_host_without_admission_runs_nothing() {
        let host = Host {
            log: Log::default(),
            admit: None,
        };
        let (result, steps) = run(host, Effect::Write, Ok(1)).await;
        assert_eq!(result, Err("not permitted"));
        assert!(steps.is_empty(), "{steps:?}");
    }

    /// A refused call never reaches the handler.
    #[tokio::test]
    async fn a_refused_call_runs_nothing() {
        let host = Host {
            log: Log::default(),
            admit: Some((
                Err(Refusal::Challenge(Challenge::RENEW_ADMIN_WINDOW)),
                Ok(()),
            )),
        };
        let (result, steps) = run(host, Effect::Write, Ok(1)).await;
        assert_eq!(result, Err(crate::CONFIRM_AGAIN));
        assert_eq!(steps, ["admit"]);
    }

    /// A change is recorded once with its outcome; its commit-time checks belong to the handler.
    #[tokio::test]
    async fn a_change_records_its_outcome_once() {
        for answer in [Ok(1), Err("a different release is staged")] {
            let host = Host {
                log: Log::default(),
                admit: Some((Ok(()), Ok(()))),
            };
            let (result, steps) = run(host, Effect::Write, answer).await;
            assert_eq!(result, answer);
            assert_eq!(
                steps,
                [
                    "admit".to_owned(),
                    "run".to_owned(),
                    format!("finish {:?}", answer.map(|_| ()))
                ]
            );
        }
    }

    /// A read whose caller stopped passing the check meanwhile returns nothing.
    #[tokio::test]
    async fn a_read_is_released_only_to_a_caller_who_still_passes() {
        let host = Host {
            log: Log::default(),
            admit: Some((Ok(()), Err(Refusal::NotPermitted))),
        };
        let (result, steps) = run(host, Effect::Read, Ok(1)).await;
        assert_eq!(result, Err("not permitted"));
        assert_eq!(
            steps,
            ["admit", "run", "recheck", "finish Err(\"not permitted\")"]
        );
    }
}

/// Both proof kinds use one event schema, with delivery fields only for an issued request.
#[test]
fn challenges_use_one_event_shape() {
    use serde_json::json;

    assert_eq!(
        serde_json::to_value(ChallengeEvent::new("ssh.start", Challenge::APPROVE_ACTION)).unwrap(),
        json!({
            "type": "challenge", "code": "approval_needed", "error": "approval needed",
            "action_id": "ssh.start", "challenge": {"kind": "passkey", "purpose": "approve_action"}
        })
    );
    assert_eq!(
        serde_json::to_value(
            ChallengeEvent::new("fixture.act", Challenge::Oidc).with_delivery(ChallengeDelivery {
                request_id: "request".into(),
                approval_url: "https://fixture.invalid/approve".into(),
                user_code: "ABCD".into(),
                expires: 1_800_000_000,
            })
        )
        .unwrap(),
        json!({
            "type": "challenge", "code": "approval_needed", "error": "approval needed",
            "action_id": "fixture.act", "challenge": {"kind": "oidc"},
            "request_id": "request", "approval_url": "https://fixture.invalid/approve", "user_code": "ABCD", "expires": 1_800_000_000
        })
    );
}
