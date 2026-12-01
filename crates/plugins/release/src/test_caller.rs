//! A host whose calls are always admitted, so these tests see the release service's own
//! behaviour. The server's tests prove the real check.
use infraternal_plugin_api::{
    Operation, SocketHost,
    authority::{ActionCall, Admission, Grant, Refusal, Surface},
};
use std::sync::{Arc, Mutex};

/// A caller that passes every check, like the local operator.
pub(crate) struct Operator;

/// The admission [`Operator`] receives.
struct Allowed;

impl Admission for Allowed {
    fn person(&self) -> Option<&str> {
        None
    }
    fn surface(&self) -> Surface {
        Surface::Local
    }
    fn name_target(&self, _: String) {}
    fn recheck<'a>(&'a self, _: &'a dyn Grant) -> Operation<'a, Result<(), Refusal>> {
        Box::pin(async { Ok(()) })
    }
    fn check<'a>(
        &'a self,
        _: &'a mut sqlx::Transaction<'static, sqlx::Sqlite>,
        _: &'a dyn Grant,
    ) -> Operation<'a, Result<(), Refusal>> {
        Box::pin(async { Ok(()) })
    }
    fn finish(&self, _: Result<(), &'static str>) -> Operation<'_, ()> {
        Box::pin(async {})
    }
}

impl SocketHost for Operator {
    fn user_id(&self) -> &'static str {
        ""
    }
    fn token_hash(&self) -> &'static str {
        ""
    }
    fn authorized<'a>(
        &'a self,
        operation: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        operation
    }
    fn fresh(&self, _: i64) -> Operation<'_, bool> {
        Box::pin(async { false })
    }
    fn live(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
    fn may_configure(&self) -> Operation<'_, bool> {
        Box::pin(async { false })
    }
    fn admit<'a>(
        &'a self,
        _: &'a ActionCall<'_>,
    ) -> Operation<'a, Result<Arc<dyn Admission>, Refusal>> {
        Box::pin(async { Ok(Arc::new(Allowed) as Arc<dyn Admission>) })
    }
}

/// A signed-in owner's socket that notes every action the authority check is asked about, and
/// refuses the ones named in `refuse`. It admits nothing a test did not ask it to record.
#[derive(Default)]
pub(crate) struct Recorder {
    /// The actions this host refuses.
    pub(crate) refuse: Vec<&'static str>,
    /// The id of every action the check was asked to admit, in order.
    pub(crate) asked: Mutex<Vec<&'static str>>,
}

impl SocketHost for Recorder {
    fn user_id(&self) -> &'static str {
        "owner"
    }
    fn token_hash(&self) -> &'static str {
        "fixture-session-hash"
    }
    fn authorized<'a>(
        &'a self,
        operation: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        operation
    }
    fn fresh(&self, _: i64) -> Operation<'_, bool> {
        Box::pin(async { false })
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
            self.asked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(call.action.id);
            if self.refuse.contains(&call.action.id) {
                return Err(Refusal::NotPermitted);
            }
            Ok(Arc::new(Allowed) as Arc<dyn Admission>)
        })
    }
}

/// A caller who passes admission and has stopped passing by the next check, as a key revoked while
/// its change waits.
pub(crate) struct EndedMeanwhile;

/// The admission [`EndedMeanwhile`] receives.
struct Ended;

impl Admission for Ended {
    fn person(&self) -> Option<&str> {
        Some("owner")
    }
    fn surface(&self) -> Surface {
        Surface::Api
    }
    fn name_target(&self, _: String) {}
    fn recheck<'a>(&'a self, _: &'a dyn Grant) -> Operation<'a, Result<(), Refusal>> {
        Box::pin(async { Err(Refusal::NotPermitted) })
    }
    fn check<'a>(
        &'a self,
        _: &'a mut sqlx::Transaction<'static, sqlx::Sqlite>,
        _: &'a dyn Grant,
    ) -> Operation<'a, Result<(), Refusal>> {
        Box::pin(async { Err(Refusal::NotPermitted) })
    }
    fn finish(&self, _: Result<(), &'static str>) -> Operation<'_, ()> {
        Box::pin(async {})
    }
}

impl SocketHost for EndedMeanwhile {
    fn user_id(&self) -> &'static str {
        "owner"
    }
    fn token_hash(&self) -> &'static str {
        "fixture-session-hash"
    }
    fn authorized<'a>(
        &'a self,
        operation: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        operation
    }
    fn fresh(&self, _: i64) -> Operation<'_, bool> {
        Box::pin(async { false })
    }
    fn live(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
    fn may_configure(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
    fn admit<'a>(
        &'a self,
        _: &'a ActionCall<'_>,
    ) -> Operation<'a, Result<Arc<dyn Admission>, Refusal>> {
        Box::pin(async { Ok(Arc::new(Ended) as Arc<dyn Admission>) })
    }
}
