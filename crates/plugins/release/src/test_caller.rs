//! A host whose calls are always admitted, so these tests see the release service's own
//! behaviour. The server's tests prove the real check.
use infraternal_plugin_api::{
    Operation, SocketHost,
    authority::{ActionCall, Admission, Grant, Refusal, Surface},
};
use std::sync::Arc;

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
