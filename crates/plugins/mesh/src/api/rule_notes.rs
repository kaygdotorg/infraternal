//! One optional Markdown note per saved rule. Access checks run in the
//! same transaction as the edit, and note text stays out of the audit log.

use super::{
    MANAGE_GRANTS, MeshApiError, MeshService, authorize, endpoint_scopes, grant_requirements,
    map_sql_error,
    rule_review::{RuleRef, network_rule_for_read, require_login_editor, rule_edit_stamp},
    view_access,
};
use infraternal_plugin_api::storage::begin_immediate;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Sqlite, Transaction};

/// Notes are small enough to carry with their rule details.
const MAX_NOTE_BYTES: usize = 4096;

/// The note's own table is installed when a note is first saved. There is no
/// change to an existing rule table or migration of its data. Foreign keys
/// keep notes attached to the lifetime of each rule, including reused IDs.
const CREATE_NOTES: &str = "
    CREATE TABLE IF NOT EXISTS access_rule_notes (
        starter_id INTEGER REFERENCES mesh_dataplane(singleton) ON DELETE CASCADE UNIQUE,
        network_id INTEGER REFERENCES mesh_grants(id) ON DELETE CASCADE UNIQUE,
        login_id INTEGER REFERENCES login_rules(id) ON DELETE CASCADE UNIQUE,
        markdown TEXT NOT NULL CHECK (length(CAST(markdown AS BLOB)) <= 4096),
        author_id TEXT NOT NULL,
        author_name TEXT NOT NULL,
        edited_at INTEGER NOT NULL,
        version INTEGER NOT NULL CHECK (version > 0),
        CHECK ((starter_id IS NOT NULL) + (network_id IS NOT NULL) + (login_id IS NOT NULL) = 1)
    )";

/// A browser edit uses the last version it read to preserve competing drafts.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EditNote {
    /// Rule whose own write scope authorizes this edit.
    pub rule: RuleRef,
    /// Markdown as plain text; an empty string clears the note.
    pub markdown: String,
    /// Zero for the first edit, otherwise the version in the last read.
    pub expected_version: i64,
    /// The rule lifetime stamp from the explanation response.
    pub edit_stamp: u64,
}

impl EditNote {
    /// Bound UTF-8 bytes ahead of any storage work.
    pub(super) fn validate(&self) -> Result<(), MeshApiError> {
        self.rule.validate()?;
        if self.markdown.len() > MAX_NOTE_BYTES || self.expected_version < 0 {
            return Err(MeshApiError::InvalidInput);
        }
        Ok(())
    }
}

/// A note refers to the saved rule identity, never a mutable display name.
pub(super) enum NoteKey {
    /// The persisted singleton starter rule.
    Starter,
    /// Stable network rule ID.
    Network(i64),
    /// Stable login rule ID.
    Login(i64),
}

impl NoteKey {
    /// Bind the same key to every statement. SQL's IS compares null keys exactly.
    fn columns(&self) -> (Option<i64>, Option<i64>, Option<i64>) {
        match self {
            Self::Starter => (Some(1), None, None),
            Self::Network(id) => (None, Some(*id), None),
            Self::Login(id) => (None, None, Some(*id)),
        }
    }
}

/// Return a note only after the caller can read its rule.
pub(super) async fn read_note(
    tx: &mut Transaction<'_, Sqlite>,
    key: NoteKey,
) -> Result<Value, MeshApiError> {
    let installed: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='access_rule_notes')")
        .fetch_one(&mut **tx).await.map_err(map_sql_error)?;
    if !installed {
        return Ok(Value::Null);
    }
    let (starter, network, login) = key.columns();
    let row: Option<(String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT markdown,author_id,author_name,edited_at,version FROM access_rule_notes
         WHERE starter_id IS ? AND network_id IS ? AND login_id IS ?",
    )
    .bind(starter)
    .bind(network)
    .bind(login)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sql_error)?;
    Ok(row.map_or(Value::Null, |(markdown, author_id, author_name, edited_at, version)|
        json!({"markdown":markdown,"author_id":author_id,"author_name":author_name,"edited_at":edited_at,"version":version})))
}

impl MeshService {
    /// Save one note with a compare-and-set after checking the rule's current scope.
    pub(super) async fn edit_rule_note(
        &self,
        actor: &str,
        request: &EditNote,
        now: i64,
    ) -> Result<Value, MeshApiError> {
        let mut tx = begin_immediate(&self.pool).await.map_err(map_sql_error)?;
        let (key, scopes) = match &request.rule {
            RuleRef::Starter => {
                let access = view_access(&mut tx, actor).await?;
                // The starter replacement is reserved for instance administrators.
                if !access.all {
                    return Err(MeshApiError::Denied);
                }
                super::require_starter_admin(&mut tx, actor).await?;
                (NoteKey::Starter, None)
            }
            RuleRef::Network { name } => {
                let access = view_access(&mut tx, actor).await?;
                let rule = network_rule_for_read(&mut tx, &access, name).await?;
                let requirements = [
                    endpoint_scopes(&mut tx, &rule.arrow.from).await?,
                    endpoint_scopes(&mut tx, &rule.arrow.to).await?,
                ];
                authorize(
                    &mut tx,
                    actor,
                    MANAGE_GRANTS,
                    &grant_requirements(&requirements),
                )
                .await?;
                let id = i64::try_from(rule.arrow.id.0).map_err(|_| MeshApiError::Storage)?;
                (
                    NoteKey::Network(id),
                    Some(requirements.into_iter().flatten().collect()),
                )
            }
            RuleRef::Login { id } => {
                require_login_editor(&mut tx, actor).await?;
                let exists: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM login_rules WHERE id=?)")
                        .bind(id)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(map_sql_error)?;
                if !exists {
                    return Err(MeshApiError::NotFound);
                }
                (NoteKey::Login(*id), None)
            }
        };
        if rule_edit_stamp(&mut tx, &request.rule).await? != request.edit_stamp {
            return Err(MeshApiError::Conflict);
        }
        let author: String = sqlx::query_scalar("SELECT username FROM users WHERE id=?")
            .bind(actor)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sql_error)?;
        sqlx::query(CREATE_NOTES)
            .execute(&mut *tx)
            .await
            .map_err(map_sql_error)?;
        let (starter, network, login) = key.columns();
        let effect = if request.expected_version == 0 {
            sqlx::query(
                "INSERT INTO access_rule_notes
                (starter_id,network_id,login_id,markdown,author_id,author_name,edited_at,version)
                VALUES (?,?,?,?,?,?,?,1) ON CONFLICT DO NOTHING",
            )
            .bind(starter)
            .bind(network)
            .bind(login)
            .bind(&request.markdown)
            .bind(actor)
            .bind(&author)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_sql_error)?
        } else {
            sqlx::query("UPDATE access_rule_notes SET markdown=?,author_id=?,author_name=?,edited_at=?,version=version+1
                WHERE starter_id IS ? AND network_id IS ? AND login_id IS ? AND version=?")
                .bind(&request.markdown).bind(actor).bind(&author).bind(now)
                .bind(starter).bind(network).bind(login).bind(request.expected_version)
                .execute(&mut *tx).await.map_err(map_sql_error)?
        };
        if effect.rows_affected() != 1 {
            return Err(MeshApiError::Conflict);
        }
        let note = read_note(&mut tx, key).await?;
        let revision = self
            .finish_change(
                tx,
                actor,
                "mesh.rule.note.edit",
                "access-rule",
                now,
                json!({"version":note["version"]}),
                scopes,
                None,
            )
            .await?;
        Ok(json!({"note":note,"revision":revision}))
    }
}
