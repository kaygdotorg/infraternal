//! Replay joins client edits made from the same saved checkpoint.
//!
//! The storage layer supplies that checkpoint and the edit sets since it.
//! Tie-breaking uses the operation ID, with no clock dependency. Replay may
//! skip an edit whose target was removed. It never dispatches local effects.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Edit, View};

/// Unique, totally ordered operation identity. The writer advances its
/// counter past any observed counter before creating a causally later edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Stamp {
    /// Lamport counter. A 32-bit value round-trips exactly in browser JSON.
    pub counter: u32,
    /// Stable ID of the writer. Start a new writer if its counter is lost.
    pub writer: Uuid,
}

/// An edit addressed to the arrangement where the action began.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Intent {
    /// Stable identity used to order and deduplicate delivery.
    pub stamp: Stamp,
    /// The action to replay.
    pub edit: Edit,
}

/// The same stamp appeared with two different payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidIntent(pub Stamp);

/// Joins any number of delivery batches from one common checkpoint. Disjoint
/// edits compose. Edits to the same field replay in stamp order. The caller
/// owns checkpoint exchange and retention, including edits from offline peers.
///
/// # Errors
///
/// Rejects different payloads with the same operation identity.
pub fn merge<'a>(
    checkpoint: &View,
    intents: impl IntoIterator<Item = &'a Intent>,
) -> Result<View, InvalidIntent> {
    let mut ordered: BTreeMap<Stamp, &Edit> = BTreeMap::new();
    for intent in intents {
        match ordered.entry(intent.stamp) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(&intent.edit);
            }
            std::collections::btree_map::Entry::Occupied(entry) => {
                if *entry.get() != &intent.edit {
                    return Err(InvalidIntent(intent.stamp));
                }
            }
        }
    }
    let mut merged = checkpoint.clone();
    for edit in ordered.into_values() {
        merged.apply(edit.clone());
    }
    Ok(merged)
}
