//! #835: a `fresh_passkey` action never runs through the registry without a tap proof for it.
//!
//! Each test counts how often the plugin's handlers ran, so a refusal is proven by the handler
//! never being reached, not only by the error the caller sees.
use crate::{
    API_VERSION, ActionDef, AgentPlugin, DryRun, Effect, PluginDescriptor, PluginError,
    PluginRegistry, TapProof,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// An ordinary public read: it must behave exactly as before the fix.
const READ: ActionDef = ActionDef {
    id: "vault.read",
    summary: "Read vault state",
    instructions: &["Read vault state."],
    input: crate::SchemaRef("{}"),
    output: crate::SchemaRef("{}"),
    permission: crate::Permission::One("vault.read"),
    effect: Effect::Read,
    target: crate::Target::Node,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: None,
    fresh_passkey: false,
};
/// A public action on D333's tap-each-time list.
const WIPE: ActionDef = ActionDef {
    id: "vault.wipe",
    effect: Effect::Write,
    fresh_passkey: true,
    ..READ
};
/// A public read that still asks for a tap each time; it must not leak through concurrent reads.
const PEEK: ActionDef = ActionDef {
    id: "vault.peek",
    fresh_passkey: true,
    ..READ
};
/// A machine-only control action that asks for a tap each time.
const ROTATE: ActionDef = ActionDef {
    id: "vault.rotate",
    effect: Effect::Write,
    fresh_passkey: true,
    ..READ
};
/// An ordinary machine-only control action.
const SYNC: ActionDef = ActionDef {
    id: "vault.sync",
    effect: Effect::Write,
    ..READ
};
/// The fixture plugin's public actions: one plain read and two fresh ones.
const PUBLIC: &[ActionDef] = &[READ, WIPE, PEEK];
/// The fixture plugin's machine-only control actions: one fresh, one ordinary.
const CONTROL: &[ActionDef] = &[ROTATE, SYNC];
/// The fixture plugin, `vault`, declaring [`PUBLIC`] as its public actions.
const DESCRIPTOR: PluginDescriptor = PluginDescriptor {
    id: "vault",
    api: API_VERSION,
    actions: PUBLIC,
    settings: None,
    defaults: &[],
    dependencies: &[],
    can_enable_components: &[],
    events: &[],
    streams: &[],
    topics: &[],
    roles: &[],
    max_frame_len: crate::MAX_ACTION_BYTES,
    unavailable: br#"{"error":"action unavailable"}"#,
    unavailable_event: br#"{"type":"error","error":"action unavailable"}"#,
};

/// Echoes its input and counts every handler entry, synchronous, asynchronous or concurrent.
struct Counted(Arc<AtomicUsize>);

impl AgentPlugin for Counted {
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }
    fn control_actions(&self) -> &'static [ActionDef] {
        CONTROL
    }
    fn call(&mut self, _: &str, input: &[u8]) -> Result<Vec<u8>, PluginError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(input.to_vec())
    }
    fn call_async(
        &mut self,
        _: &str,
        input: &[u8],
    ) -> Option<crate::Operation<'static, Result<crate::ActionReply, PluginError>>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let json = input.to_vec();
        Some(Box::pin(async move {
            Ok(crate::ActionReply {
                json,
                after_write: None,
            })
        }))
    }
    fn concurrent_read(&self, _: &str, _: crate::ReadReady) -> Option<crate::ConcurrentRead> {
        let calls = self.0.clone();
        Some(Arc::new(move |input: &[u8]| {
            calls.fetch_add(1, Ordering::SeqCst);
            Some(Ok(input.to_vec()))
        }))
    }
}

/// A registry holding one counted plugin, and its handler counter.
fn registry() -> (PluginRegistry, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut registry = PluginRegistry::default();
    registry
        .register(Box::new(Counted(calls.clone())))
        .expect("fresh actions may be declared; the registry guards their dispatch");
    (registry, calls)
}

/// plugins.sock: a same-uid process reaches only `call_public`, and it never runs a fresh action.
#[test]
fn call_public_refuses_a_fresh_action_before_its_handler() {
    let (mut registry, calls) = registry();
    for id in ["vault.wipe", "vault.peek"] {
        assert_eq!(
            registry.call_public(id, b"{}"),
            Err(PluginError::TapRequired),
            "{id} ran over plugins.sock without a tap"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a fresh handler ran");
}

/// plugins.sock never sees control actions at all: a fresh one is unknown there, not "approval
/// needed", so a same-uid process cannot even learn that it exists.
#[test]
fn call_public_treats_a_fresh_control_action_as_unknown() {
    let (mut registry, calls) = registry();
    assert_eq!(
        registry.call_public("vault.rotate", b"{}"),
        Err(PluginError::UnknownAction)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a control handler ran");
}

/// The refusal says only "approval needed" (D333's words) and carries nothing from the input.
#[test]
fn tap_required_answers_approval_needed_without_the_input() {
    assert_eq!(
        PluginError::TapRequired.control_error_message(),
        "approval needed"
    );
    assert_eq!(
        PluginError::TapRequired.control_error_json(),
        br#"{"error":"approval needed"}"#
    );
}

/// The node link's synchronous paths refuse public and control fresh actions alike.
#[test]
fn call_and_call_with_reply_refuse_fresh_actions_before_their_handlers() {
    let (mut registry, calls) = registry();
    for id in ["vault.wipe", "vault.peek", "vault.rotate"] {
        assert_eq!(registry.call(id, b"{}"), Err(PluginError::TapRequired));
        assert_eq!(
            registry.call_with_reply(id, b"{}").map(|reply| reply.json),
            Err(PluginError::TapRequired),
            "{id} ran over the node link without a tap"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a fresh handler ran");
}

/// The native-streams node path refuses before the plugin can even build its future.
#[tokio::test]
async fn begin_call_refuses_fresh_actions_before_their_handlers() {
    let (mut registry, calls) = registry();
    for id in ["vault.wipe", "vault.rotate"] {
        let refused = match registry.begin_call(id, b"{}") {
            Ok(operation) => operation.await.map(|reply| reply.json),
            Err(error) => Err(error),
        };
        assert_eq!(
            refused,
            Err(PluginError::TapRequired),
            "{id} began without a tap"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a fresh handler ran");
}

/// A read that asks for a tap each time is never offered as an unguarded concurrent read.
#[test]
fn concurrent_reads_never_include_a_fresh_read() {
    let (registry, calls) = registry();
    let ready: crate::ReadReady = Arc::new(|| {});
    let readers = registry.concurrent_reads(&ready);
    assert!(
        readers.contains_key("vault.read"),
        "plain reads keep their fast path"
    );
    assert!(
        !readers.contains_key("vault.peek"),
        "a fresh read escaped the registry's tap check"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// The tap route: a proof for this exact action runs it once; no proof, or a proof for another
/// action, is refused and the handler never runs.
#[test]
fn a_tap_proof_runs_only_the_action_it_names() {
    let (mut registry, calls) = registry();
    assert_eq!(
        registry
            .call_with_tap(
                "vault.wipe",
                b"{}",
                TapProof::after_spending_bound_tap(&ROTATE)
            )
            .map(|reply| reply.json),
        Err(PluginError::TapRequired),
        "a tap for vault.rotate ran vault.wipe"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "a mismatched tap reached the handler"
    );
    assert_eq!(
        registry
            .call_with_tap(
                "vault.wipe",
                b"{}",
                TapProof::after_spending_bound_tap(&WIPE)
            )
            .map(|reply| reply.json),
        Ok(b"{}".to_vec())
    );
    assert_eq!(
        registry
            .call_with_tap(
                "vault.rotate",
                b"{}",
                TapProof::after_spending_bound_tap(&ROTATE)
            )
            .map(|reply| reply.json),
        Ok(b"{}".to_vec()),
        "a control fresh action runs with its own tap"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// Non-regression: ordinary actions answer exactly as before, on every path.
#[tokio::test]
async fn ordinary_actions_are_unchanged() {
    let (mut registry, calls) = registry();
    assert_eq!(
        registry.call_public("vault.read", b"{}"),
        Ok(b"{}".to_vec())
    );
    assert_eq!(
        registry.call_public("vault.sync", b"{}"),
        Err(PluginError::UnknownAction),
        "control actions stay off plugins.sock"
    );
    assert_eq!(registry.call("vault.sync", b"{}"), Ok(b"{}".to_vec()));
    assert_eq!(
        registry
            .call_with_reply("vault.read", b"{}")
            .map(|reply| reply.json),
        Ok(b"{}".to_vec())
    );
    let began = registry.begin_call("vault.sync", b"{}").expect("begins");
    assert_eq!(began.await.map(|reply| reply.json), Ok(b"{}".to_vec()));
    assert_eq!(
        registry.call("other.read", b"{}"),
        Err(PluginError::UnknownAction)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}
