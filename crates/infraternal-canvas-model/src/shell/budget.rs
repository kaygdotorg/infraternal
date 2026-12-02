//! Admission for saved views. Pointer samples never use the save path.

use std::io::{self, Write};

use super::{Change, Edit, View};

/// Upper bound of the encrypted workspace's plaintext document (D424).
/// An adapter passes a smaller allowance when its document has other fields.
pub const MAX_SAVED_VIEW_BYTES: usize = 48 * 1024;

/// The edited view exceeds the adapter's JSON byte allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveBudgetExceeded;

impl View {
    /// Applies a new edit only if the resulting view fits the save allowance.
    /// The adapter reserves space for envelope fields and limits its pending
    /// edit count before publishing this change or handling its close effect.
    ///
    /// # Errors
    ///
    /// An oversize result leaves the original view and its effects untouched.
    pub fn apply_for_save(
        &mut self,
        edit: Edit,
        max_view_bytes: usize,
    ) -> Result<Change, SaveBudgetExceeded> {
        if matches!(&edit, Edit::CreateWorkspace { name, .. } | Edit::RenameWorkspace { name, .. }
            if name.len() >= MAX_SAVED_VIEW_BYTES)
        {
            return Err(SaveBudgetExceeded);
        }
        let mut next = self.clone();
        let change = next.apply(edit);
        if change.changed {
            next.check_save_budget(max_view_bytes)?;
            *self = next;
        }
        Ok(change)
    }

    /// Checks a restored or merged view before committing it to storage.
    /// The caller also bounds the incoming edit batch before replay.
    ///
    /// # Errors
    ///
    /// Returns an error if the serialized view exceeds the byte allowance.
    pub fn check_save_budget(&self, max_view_bytes: usize) -> Result<(), SaveBudgetExceeded> {
        let writer = BudgetWriter(max_view_bytes.min(MAX_SAVED_VIEW_BYTES));
        serde_json::to_writer(writer, self).map_err(|_| SaveBudgetExceeded)
    }
}

/// Rejects titles that cannot fit even before their workspace object is encoded.
pub(super) fn valid_workspace_name(name: &str) -> bool {
    name.len() < MAX_SAVED_VIEW_BYTES && !name.trim().is_empty()
}

/// Counts serialized bytes without retaining a second copy of the document.
struct BudgetWriter(usize);

impl Write for BudgetWriter {
    /// Refuses a write as soon as it would exceed the available bytes.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or(io::ErrorKind::WriteZero)?;
        Ok(bytes.len())
    }

    /// There are no buffered bytes to flush.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
