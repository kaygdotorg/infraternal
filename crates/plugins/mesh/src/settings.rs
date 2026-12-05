//! Stored Mesh policy, reach preview and revision-checked fresh-passkey updates [28,211,216,429].
use crate::{
    api::MeshApiError,
    configuration::AccessPolicy,
    dataplane::DefaultPolicy,
    diagnostics::{storage_error, storage_sql_error},
    store::Store,
};
use infraternal_plugin_api::AdminWindow;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// Input for one reviewed page of a starter replacement.
struct Preview {
    default_policy: DefaultPolicy,
    #[serde(default)]
    cursor: Option<crate::api::MeshCursor>,
    continuation: Option<String>,
}
/// Request body for changing the default policy, checked against the revision the person saw.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Set {
    default_policy: DefaultPolicy,
    expected_revision: i64,
    review: Option<String>,
}
/// Request body for changing the rotation interval, checked against the settings revision the person saw.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationIntervalSet {
    rotation_period_secs: u64,
    expected_revision: i64,
}
fn parse<T: serde::de::DeserializeOwned>(input: &[u8]) -> Result<T, MeshApiError> {
    if input.len() > crate::api::MAX_MESH_FRAME_LEN
        || input.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
    {
        return Err(MeshApiError::InvalidInput);
    }
    serde_json::from_slice(input).map_err(|_| MeshApiError::InvalidInput)
}
/// Pure public setting request, shared with parser fuzzing and the action adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Get,
    Preview {
        default_policy: DefaultPolicy,
        cursor: Option<crate::api::MeshCursor>,
        continuation: Option<String>,
    },
    Set {
        default_policy: DefaultPolicy,
        expected_revision: i64,
        review: Option<String>,
    },
    RotationGet,
    RotationIntervalSet {
        rotation_period_secs: u64,
        expected_revision: i64,
    },
}
/// Parse a bounded object and reject unknown/duplicate fields before storage work.
/// # Errors
/// Returns invalid input for unknown actions, non-objects or invalid revision fields.
pub fn parse_action(action: &str, input: &[u8]) -> Result<Request, MeshApiError> {
    match action {
        "mesh.default.get" => {
            let _: Empty = parse(input)?;
            Ok(Request::Get)
        }
        "mesh.default.preview" => {
            let input: Preview = parse(input)?;
            Ok(Request::Preview {
                default_policy: input.default_policy,
                cursor: input.cursor,
                continuation: input.continuation,
            })
        }
        "mesh.default.set" => {
            let input: Set = parse(input)?;
            if input.expected_revision < 0
                || input
                    .review
                    .as_ref()
                    .is_some_and(|review| review.len() > 36)
            {
                return Err(MeshApiError::InvalidInput);
            }
            Ok(Request::Set {
                default_policy: input.default_policy,
                expected_revision: input.expected_revision,
                review: input.review,
            })
        }
        "mesh.rotation.get" => {
            let _: Empty = parse(input)?;
            Ok(Request::RotationGet)
        }
        "mesh.rotation.interval.set" => {
            let input: RotationIntervalSet = parse(input)?;
            if input.rotation_period_secs == 0
                || i64::try_from(input.rotation_period_secs).is_err()
                || input.expected_revision < 0
            {
                return Err(MeshApiError::InvalidInput);
            }
            Ok(Request::RotationIntervalSet {
                rotation_period_secs: input.rotation_period_secs,
                expected_revision: input.expected_revision,
            })
        }
        _ => Err(MeshApiError::InvalidInput),
    }
}
/// Read/preview/apply from the same action adapter. Setter refuses a changed preview revision.
/// # Errors
/// Returns denied/fresh/conflict/storage failures without leaking database details.
pub async fn execute(
    pool: &SqlitePool,
    store: &Store,
    actor: &str,
    action: &str,
    input: &[u8],
    now: i64,
    fresh: Option<(&str, &AdminWindow)>,
    session: Option<&str>,
) -> Result<Value, MeshApiError> {
    let request = parse_action(action, input)?;
    let owner: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND (owner=1 OR admin=1))",
    )
    .bind(actor)
    .fetch_one(pool)
    .await
    .map_err(|error| storage_sql_error(error))?;
    if !owner {
        return Err(MeshApiError::Denied);
    }
    match request {
        Request::Get => {
            let mut conn = pool.acquire().await.map_err(storage_sql_error)?;
            let policy = mesh_policy(&mut conn).await?;
            Ok(json!({"default_policy":policy.default}))
        }
        Request::Preview {
            default_policy,
            cursor,
            continuation,
        } => {
            preview_starter(
                pool,
                store,
                actor,
                session,
                default_policy,
                cursor,
                continuation.as_deref(),
            )
            .await
        }
        Request::Set {
            default_policy,
            expected_revision,
            review,
        } => {
            set_default(
                pool,
                store,
                actor,
                default_policy,
                expected_revision,
                review.as_deref(),
                now,
                fresh,
                session,
            )
            .await
        }
        Request::RotationGet => get_rotation(pool, actor).await,
        Request::RotationIntervalSet {
            rotation_period_secs,
            expected_revision,
        } => {
            set_rotation_interval(
                pool,
                actor,
                rotation_period_secs,
                expected_revision,
                now,
                fresh,
            )
            .await
        }
    }
}

/// Interpret the saved starter state consistently in reads, preview and enforcement.
pub(crate) fn starter_policy(stored: Option<&str>) -> Result<DefaultPolicy, MeshApiError> {
    match stored {
        Some("allow") => Ok(DefaultPolicy::Allow),
        Some("deny") => Ok(DefaultPolicy::Deny),
        None => Ok(DefaultPolicy::default()),
        _ => Err(storage_error("stored starter rule invalid")),
    }
}

/// Read the evaluator and its default from the same snapshot.
pub(crate) async fn mesh_policy(
    conn: &mut sqlx::SqliteConnection,
) -> Result<AccessPolicy, MeshApiError> {
    let stored: Option<String> =
        sqlx::query_scalar("SELECT default_policy FROM mesh_dataplane WHERE singleton=1")
            .fetch_one(conn)
            .await
            .map_err(storage_sql_error)?;
    Ok(AccessPolicy::new(starter_policy(stored.as_deref())?))
}

/// Resolve active ownership with indexed UUID joins. A missing or revoked
/// record never lets a node borrow another person's starter access.
pub(crate) async fn machine_owners(
    conn: &mut sqlx::SqliteConnection,
) -> Result<crate::configuration::MeshOwners, MeshApiError> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT n.id,u.id FROM mesh_nodes n
         LEFT JOIN remote_hosts h ON h.id=unhex(n.dataplane_host,'-') AND h.revoked_at IS NULL
         JOIN users u ON u.id=h.owner_id OR (n.dataplane_host='server' AND u.owner=1)
         WHERE u.removed_at IS NULL",
    )
    .fetch_all(conn)
    .await
    .map_err(storage_sql_error)?;
    rows.into_iter()
        .map(|(node, owner)| {
            Ok((
                crate::policy::model::NodeId(
                    u64::try_from(node).map_err(|_| MeshApiError::Storage)?,
                ),
                owner,
            ))
        })
        .collect()
}

/// Review the starter replacement under the same administrator check as the write.
pub(crate) async fn preview_starter(
    pool: &SqlitePool,
    store: &Store,
    actor: &str,
    session: Option<&str>,
    next: DefaultPolicy,
    cursor: Option<crate::api::MeshCursor>,
    continuation: Option<&str>,
) -> Result<Value, MeshApiError> {
    let mut tx = pool.begin().await.map_err(storage_sql_error)?;
    crate::api::require_starter_admin(&mut tx, actor).await?;
    let control = store.current_control_plane();
    let mut reply = store.preview_starter(&mut tx, next, cursor).await?;
    if store.current_control_plane() != control {
        return Err(MeshApiError::Conflict);
    }
    let revision = reply["revision"].as_u64().ok_or(MeshApiError::Storage)?;
    let subject = crate::review_receipt::Subject::Starter {
        next,
        revision,
        control,
    };
    crate::review_receipt::attach_page_receipt(
        &mut tx,
        actor,
        session,
        subject,
        cursor,
        continuation,
        &mut reply,
    )
    .await?;
    Ok(reply)
}

/// The owner's view of key rotation: the interval and each node's support, last rotation and current phase.
async fn get_rotation(pool: &SqlitePool, actor: &str) -> Result<Value, MeshApiError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| storage_sql_error(error))?;
    let owner: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND (owner=1 OR admin=1))",
    )
    .bind(actor)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| storage_sql_error(error))?;
    if !owner {
        return Err(MeshApiError::Denied);
    }
    let period: i64 =
        sqlx::query_scalar("SELECT rotation_period_secs FROM mesh_dataplane WHERE singleton=1")
            .fetch_one(&mut *tx)
            .await
            .map_err(|error| storage_sql_error(error))?;
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM mesh_state WHERE singleton=1")
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| storage_sql_error(error))?;
    if period <= 0 {
        return Err(storage_error("rotation period invalid"));
    }
    let rows = sqlx::query(
        "SELECT n.id,n.name,n.key_rotation_supported,r.last_rotation,r.rotation_phase FROM mesh_nodes AS n JOIN mesh_node_key_rotation AS r ON r.node_id=n.id ORDER BY n.id",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|error| storage_sql_error(error))?;
    let unsupported_peers: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM mesh_nodes WHERE key_rotation_supported=0)",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| storage_sql_error(error))?;
    let mut hosts = Vec::with_capacity(rows.len());
    for row in rows {
        let last: i64 = row
            .try_get("last_rotation")
            .map_err(|error| storage_sql_error(error))?;
        let next = (i128::from(last) + i128::from(period)).to_string();
        let supported: bool = row
            .try_get("key_rotation_supported")
            .map_err(|error| storage_sql_error(error))?;
        let deferred_reason = if !supported {
            Some("local_unsupported")
        } else if unsupported_peers {
            Some("peer_unsupported")
        } else {
            None
        };
        hosts.push(json!({
            "node_id": row.try_get::<i64, _>("id").map_err(|error| storage_sql_error(error))?,
            "name": row.try_get::<String, _>("name").map_err(|error| storage_sql_error(error))?,
            "last_rotation": last.to_string(),
            "next_rotation": next,
            "pending": row.try_get::<Option<String>, _>("rotation_phase").map_err(|error| storage_sql_error(error))?.is_some(),
            "deferred_reason": deferred_reason,
        }));
    }
    tx.commit()
        .await
        .map_err(|error| storage_sql_error(error))?;
    Ok(json!({
        "revision": revision,
        "rotation_period_secs": period,
        "hosts": hosts,
    }))
}

/// Change the rotation interval. Only the owner may, with a fresh passkey confirmation, and only from the revision
/// they saw.
async fn set_rotation_interval(
    pool: &SqlitePool,
    actor: &str,
    rotation_period_secs: u64,
    expected_revision: i64,
    now: i64,
    fresh: Option<(&str, &AdminWindow)>,
) -> Result<Value, MeshApiError> {
    let period = i64::try_from(rotation_period_secs).map_err(|_| MeshApiError::InvalidInput)?;
    if period <= 0 {
        return Err(MeshApiError::InvalidInput);
    }
    let mut tx = infraternal_plugin_api::storage::begin_immediate(pool)
        .await
        .map_err(|error| storage_sql_error(error))?;
    let owner: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND (owner=1 OR admin=1))",
    )
    .bind(actor)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| storage_sql_error(error))?;
    if !owner {
        return Err(MeshApiError::Denied);
    }
    if let Some((hash, window)) = fresh
        && !infraternal_plugin_api::fresh_session_tx(&mut tx, hash, actor, now, window.seconds())
            .await
            .map_err(|error| storage_sql_error(error))?
    {
        return Err(MeshApiError::FreshRequired);
    }
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM mesh_state WHERE singleton=1")
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| storage_sql_error(error))?;
    if revision != expected_revision {
        return Err(MeshApiError::Conflict);
    }
    let next = revision
        .checked_add(1)
        .ok_or_else(|| storage_error("revision exhausted"))?;
    sqlx::query("UPDATE mesh_dataplane SET rotation_period_secs=? WHERE singleton=1")
        .bind(period)
        .execute(&mut *tx)
        .await
        .map_err(|error| storage_sql_error(error))?;
    sqlx::query("UPDATE mesh_state SET revision=? WHERE singleton=1")
        .bind(next)
        .execute(&mut *tx)
        .await
        .map_err(|error| storage_sql_error(error))?;
    sqlx::query("INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) VALUES(?,'mesh.rotation.interval.set','mesh',?,?,?)")
        .bind(actor)
        .bind(next)
        .bind(now)
        .bind(serde_json::to_string(&rotation_period_secs).map_err(|_| storage_error("rotation period serialization failed"))?)
        .execute(&mut *tx)
        .await
        .map_err(|error| storage_sql_error(error))?;
    if let Some((hash, window)) = fresh
        && !infraternal_plugin_api::fresh_session_tx(&mut tx, hash, actor, now, window.seconds())
            .await
            .map_err(|error| storage_sql_error(error))?
    {
        return Err(MeshApiError::FreshRequired);
    }
    tx.commit()
        .await
        .map_err(|error| storage_sql_error(error))?;
    Ok(json!({
        "rotation_period_secs": rotation_period_secs,
        "revision": next,
    }))
}

// Keep the writer transaction and its two authority checks together. Preview
// pins the same revision; a concurrent membership/policy edit forces a new preview.
/// Replace the starter under the existing administrator proof.
async fn set_default(
    pool: &SqlitePool,
    store: &Store,
    actor: &str,
    default_policy: DefaultPolicy,
    expected_revision: i64,
    review: Option<&str>,
    now: i64,
    fresh: Option<(&str, &AdminWindow)>,
    session: Option<&str>,
) -> Result<Value, MeshApiError> {
    let mut tx = infraternal_plugin_api::storage::begin_immediate(pool)
        .await
        .map_err(|error| storage_sql_error(error))?;
    // Recheck after the writer wait, where rollback still fences authority.
    crate::api::require_starter_admin(&mut tx, actor).await?;
    if let Some(session) = session
        && fresh.map(|(hash, _)| hash) != Some(session)
    {
        return Err(MeshApiError::FreshRequired);
    }
    if let Some((hash, window)) = fresh
        && !infraternal_plugin_api::fresh_session_tx(&mut tx, hash, actor, now, window.seconds())
            .await
            .map_err(|error| storage_sql_error(error))?
    {
        return Err(MeshApiError::FreshRequired);
    }

    let revision: i64 = sqlx::query_scalar("SELECT revision FROM mesh_state WHERE singleton=1")
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| storage_sql_error(error))?;
    if revision != expected_revision {
        return Err(MeshApiError::Conflict);
    }
    let next = revision
        .checked_add(1)
        .ok_or_else(|| storage_error("revision exhausted"))?;
    let value = if default_policy == DefaultPolicy::Allow {
        "allow"
    } else {
        "deny"
    };
    sqlx::query("UPDATE mesh_dataplane SET default_policy=? WHERE singleton=1")
        .bind(value)
        .execute(&mut *tx)
        .await
        .map_err(|error| storage_sql_error(error))?;
    sqlx::query("UPDATE mesh_state SET revision=? WHERE singleton=1")
        .bind(next)
        .execute(&mut *tx)
        .await
        .map_err(|error| storage_sql_error(error))?;
    sqlx::query("INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) VALUES(?,'mesh.default.set','mesh',?,?,?)").bind(actor).bind(next).bind(now).bind(json!({"default_policy":default_policy}).to_string()).execute(&mut *tx).await.map_err(|error| storage_sql_error(error))?;
    if let Some(session) = session {
        let subject = crate::review_receipt::Subject::Starter {
            next: default_policy,
            revision: u64::try_from(revision).map_err(|_| MeshApiError::Storage)?,
            control: store.current_control_plane(),
        };
        crate::review_receipt::verify(&mut tx, actor, session, review, &subject).await?;
    }
    // Use SQLite's live clock again as the last check before persistence.
    if let Some((hash, window)) = fresh
        && !infraternal_plugin_api::fresh_session_tx(&mut tx, hash, actor, now, window.seconds())
            .await
            .map_err(|error| storage_sql_error(error))?
    {
        return Err(MeshApiError::FreshRequired);
    }
    tx.commit()
        .await
        .map_err(|error| storage_sql_error(error))?;
    Ok(json!({"default_policy":default_policy,"revision":next}))
}

/// Mesh settings parsing checks.
#[cfg(test)]
mod tests {
    use super::*;
    /// Settings requests are bounded and strict before they reach storage.
    #[test]
    fn settings_objects_are_bounded_and_strict_before_storage() {
        for action in [
            "mesh.default.get",
            "mesh.default.preview",
            "mesh.default.set",
            "mesh.rotation.get",
            "mesh.rotation.interval.set",
        ] {
            assert_eq!(parse_action(action, b"[]"), Err(MeshApiError::InvalidInput));
            assert_eq!(
                parse_action(action, b"null"),
                Err(MeshApiError::InvalidInput)
            );
            assert_eq!(
                parse_action(action, &vec![b' '; crate::api::MAX_MESH_FRAME_LEN + 1]),
                Err(MeshApiError::InvalidInput)
            );
        }
        for input in [
            br#"{"default_policy":"Deny","expected_revision":-1}"#.as_slice(),
            br#"{"default_policy":"Deny","expected_revision":0,"expected_revision":0}"#,
            br#"{"default_policy":"Deny","expected_revision":0,"unknown":true}"#,
        ] {
            assert_eq!(
                parse_action("mesh.default.set", input),
                Err(MeshApiError::InvalidInput)
            );
        }
        assert_eq!(
            parse_action(
                "mesh.default.set",
                br#"{"default_policy":"Deny","expected_revision":0}"#
            ),
            Ok(Request::Set {
                default_policy: DefaultPolicy::Deny,
                expected_revision: 0,
                review: None,
            })
        );
        for input in [
            br#"{"rotation_period_secs":0,"expected_revision":0}"#.as_slice(),
            br#"{"rotation_period_secs":9223372036854775808,"expected_revision":0}"#,
            br#"{"rotation_period_secs":604800,"expected_revision":-1}"#,
            br#"{"rotation_period_secs":604800,"expected_revision":0,"unexpected":true}"#,
            br#"{"rotation_period_secs":604800,"rotation_period_secs":604800,"expected_revision":0}"#,
        ] {
            assert_eq!(
                parse_action("mesh.rotation.interval.set", input),
                Err(MeshApiError::InvalidInput)
            );
        }
        assert_eq!(
            parse_action(
                "mesh.rotation.interval.set",
                br#"{"rotation_period_secs":604800,"expected_revision":0}"#
            ),
            Ok(Request::RotationIntervalSet {
                rotation_period_secs: 604_800,
                expected_revision: 0,
            })
        );
    }
}
