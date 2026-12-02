//! A caller for this crate's publish node tests. It asks the real grant, as the server's check
//! does; the server's own tests prove sessions, keys, proof and the audit.
#![allow(clippy::unwrap_used)]
use crate::api::{MeshApiError, MeshService};
use infraternal_plugin_api::{
    Operation, SocketHost,
    authority::{ActionCall, Admission, Grant, Refusal, Surface},
};
use serde_json::Value;
use sqlx::{Sqlite, SqlitePool, Transaction};
use std::sync::Arc;

/// A signed-in person from the web canvas, or the local operator, who needs no grant (D400).
#[derive(Clone)]
pub(crate) struct Caller {
    /// The database the grant is read from.
    pool: SqlitePool,
    /// The account the change is recorded for.
    person: Option<String>,
    /// [`Surface::Local`] for the local operator.
    surface: Surface,
}

impl Caller {
    /// The local operator, recorded as the server's owner when it has one.
    pub(crate) async fn local(pool: SqlitePool) -> Self {
        let person = sqlx::query_scalar("SELECT id FROM users WHERE owner=1")
            .fetch_optional(&pool)
            .await
            .unwrap();
        Self {
            pool,
            person,
            surface: Surface::Local,
        }
    }

    /// `person` in the web canvas.
    pub(crate) fn web(pool: SqlitePool, person: &str) -> Self {
        Self {
            pool,
            person: Some(person.to_owned()),
            surface: Surface::Web,
        }
    }

    /// Ask `grant` for this caller inside `tx`.
    async fn ask(
        &self,
        tx: &mut Transaction<'static, Sqlite>,
        grant: &dyn Grant,
    ) -> Result<(), Refusal> {
        if self.surface == Surface::Local {
            return Ok(());
        }
        let person = self.person.as_deref().ok_or(Refusal::NotPermitted)?;
        if grant.held(tx, person).await? {
            Ok(())
        } else {
            Err(Refusal::NotPermitted)
        }
    }
}

impl Admission for Caller {
    fn person(&self) -> Option<&str> {
        self.person.as_deref()
    }
    fn surface(&self) -> Surface {
        self.surface
    }
    fn name_target(&self, _: String) {}
    fn recheck<'a>(&'a self, grant: &'a dyn Grant) -> Operation<'a, Result<(), Refusal>> {
        Box::pin(async move {
            let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool)
                .await
                .map_err(|_| Refusal::Unavailable)?;
            self.ask(&mut tx, grant).await
        })
    }
    fn check<'a>(
        &'a self,
        tx: &'a mut Transaction<'static, Sqlite>,
        grant: &'a dyn Grant,
    ) -> Operation<'a, Result<(), Refusal>> {
        Box::pin(self.ask(tx, grant))
    }
    fn finish(&self, _: Result<(), &'static str>) -> Operation<'_, ()> {
        Box::pin(async {})
    }
}

impl SocketHost for Caller {
    fn user_id(&self) -> &str {
        self.person.as_deref().unwrap_or_default()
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
        call: &'a ActionCall<'_>,
    ) -> Operation<'a, Result<Arc<dyn Admission>, Refusal>> {
        Box::pin(async move {
            self.recheck(call.grant).await?;
            Ok(Arc::new(self.clone()) as Arc<dyn Admission>)
        })
    }
}

impl MeshService {
    /// A publish node action as the local operator runs it.
    pub(crate) async fn execute_local_publish_node(
        &self,
        action: &str,
        input: &[u8],
        now: i64,
    ) -> Result<Value, MeshApiError> {
        let operator = Caller::local(self.pool_for_tests()).await;
        self.publish_assignment(&operator, action, input, now).await
    }
}
