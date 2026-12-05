//! Coalescing Inbox list-change hints, published after the underlying write commits.

use tokio::{runtime::Handle, sync::watch};

/// One committed list's change source. A receiver owns no timer or worker.
#[derive(Clone, Default)]
pub(crate) struct InboxEvents(watch::Sender<()>);

impl InboxEvents {
    /// A new cursor starts at the current generation.
    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.0.subscribe()
    }

    /// Records a change after its successful write.
    pub(crate) fn publish(&self) {
        self.0.send_replace(());
    }

    /// Own the commit and the subsequent hint together even if the requesting client disconnects.
    pub(crate) async fn commit(
        &self,
        transaction: sqlx::Transaction<'static, sqlx::Sqlite>,
        changed: bool,
    ) -> Result<(), sqlx::Error> {
        if !changed {
            return transaction.commit().await;
        }
        let events = self.clone();
        crate::completion::DetachOnDrop::new(Box::pin(async move {
            transaction.commit().await?;
            events.publish();
            Ok(())
        }))
        .on_runtime(Handle::current())
        .await
    }
}
