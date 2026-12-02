//! Lets test targets exercise the production Mesh removal writer after admission.

use super::mesh_approval_fixture_api::{
    MeshApiError, MeshDeletionApproval, MeshDeletionTarget, MeshService,
};
use infraternal_plugin_api::Operation;
use sqlx::{Sqlite, Transaction};

/// Holds the exact reviewed member in a test target that already admits its fixture owner.
struct FixtureMemberApproval<'a>(&'a str, MeshDeletionTarget);

impl MeshDeletionApproval for FixtureMemberApproval<'_> {
    /// Return the actor and target from the fixture review.
    fn target(&self) -> (&str, &MeshDeletionTarget) {
        (self.0, &self.1)
    }

    /// This fixture starts at the already approved writer boundary.
    fn authorize<'a>(
        &'a self,
        _tx: &'a mut Transaction<'static, Sqlite>,
        _now: i64,
    ) -> Operation<'a, Result<(), MeshApiError>> {
        Box::pin(async { Ok(()) })
    }
}

/// Review and remove the exact fixture member through the production writer.
pub(super) async fn remove_member(
    service: &MeshService,
    actor: &str,
    node: u64,
    now: i64,
) -> Result<u64, MeshApiError> {
    let target = service.preview_member_deletion(actor, node).await?;
    service
        .delete_approved_member(&FixtureMemberApproval(actor, target), now)
        .await
}
