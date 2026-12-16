//! Read-only impact for login selectors and custom role assignments.

use super::{MeshApiError, MeshCursor, PAGE_ITEM_BYTES, map_sql_error};
use infraternal_plugin_api::login_access::{
    self, HostFacts, HostRef, Hosts, LoginGrant, Rule, Subject,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Sqlite, Transaction};
use std::collections::BTreeMap;

/// An unsaved login rule using the current login settings fields.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LoginDraft {
    /// Person ID. Omission selects everyone.
    pub subject: Option<String>,
    /// The saved account kind: own, any or named.
    pub account_kind: String,
    /// Exact account name for the named kind.
    pub account: Option<String>,
    /// Machine UUID, server, or omitted for all eligible machines.
    pub host: Option<String>,
}

impl LoginDraft {
    /// Validate both the host key and the account-kind shape.
    pub(super) fn validate(&self) -> Result<(), MeshApiError> {
        self.rule().map(|_| ())
    }

    /// Resolve storage selectors through the same decoder as enforcement.
    fn rule(&self) -> Result<Rule, MeshApiError> {
        let host = match self.host.as_deref() {
            None => None,
            Some("server") => Some(Vec::new()),
            Some(value) => Some(
                uuid::Uuid::parse_str(value)
                    .map_err(|_| MeshApiError::InvalidInput)?
                    .as_bytes()
                    .to_vec(),
            ),
        };
        if self
            .subject
            .as_ref()
            .is_some_and(|id| id.is_empty() || id.len() > 128)
            || self.account.as_ref().is_some_and(|name| {
                !(1..=32).contains(&name.chars().count()) || name.contains('\0')
            })
        {
            return Err(MeshApiError::InvalidInput);
        }
        Rule::from_storage(
            self.subject.clone(),
            &self.account_kind,
            self.account.clone(),
            host.as_deref(),
        )
        .ok_or(MeshApiError::InvalidInput)
    }
}

/// One valid stored selector with the identity needed for exclusion.
type LoginRow = (i64, Option<String>, String, Option<String>, Option<Vec<u8>>);

/// Host provenance and its name-matching flag from the same SQLite snapshot.
type HostRow = (Vec<u8>, String, Option<String>, bool);

/// Compare symbolic account access for each affected person and host. The
/// target infraternal agent still resolves local accounts and ordinary UIDs.
pub(super) async fn preview_login(
    tx: &mut Transaction<'_, Sqlite>,
    draft: Option<&LoginDraft>,
    removed: Option<i64>,
    cursor: Option<MeshCursor>,
    revision: i64,
    now: i64,
) -> Result<Value, MeshApiError> {
    let rows: Vec<LoginRow> = sqlx::query_as(
        "SELECT id,subject,account_kind,account,host_id FROM login_rules ORDER BY id",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sql_error)?;
    let rules: BTreeMap<_, _> = rows
        .into_iter()
        .filter_map(|(id, subject, kind, account, host)| {
            Rule::from_storage(subject, &kind, account, host.as_deref()).map(|rule| (id, rule))
        })
        .collect();
    let draft_rule = draft.map(LoginDraft::rule).transpose()?;
    let rule = if let Some(id) = removed {
        rules.get(&id).ok_or(MeshApiError::NotFound)?
    } else {
        draft_rule.as_ref().ok_or(MeshApiError::InvalidInput)?
    };
    let subject = match &rule.subject {
        Subject::Everyone => None,
        Subject::Person(id) => Some(id.as_str()),
    };
    let people: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT id,username,owner=1 FROM users WHERE removed_at IS NULL AND (?1 IS NULL OR id=?1) ORDER BY id",
    )
    .bind(subject)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sql_error)?;
    if subject.is_some() && people.is_empty() {
        return Err(MeshApiError::NotFound);
    }
    // The server's own device (#1116), named on the page so a person can see which device is the
    // server's. Rules for "the server" still mean only the server's own terminal: carrying them to
    // that device would reach accounts the unprivileged terminal never could (owner decision
    // pending). `None` while no device carries the mark.
    let marked: Option<Vec<u8>> = sqlx::query_scalar(concat!(
        "SELECT ",
        infraternal_plugin_api::marked_server_device_sql!()
    ))
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sql_error)?;
    let marked: Option<[u8; 16]> = marked
        .map(|id| id.try_into().map_err(|_| MeshApiError::Storage))
        .transpose()?;
    let mut hosts = Vec::new();
    if matches!(rule.hosts, Hosts::All | Hosts::Host(HostRef::Embedded)) {
        let matches: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM login_names_match WHERE host_id=X'')")
                .fetch_one(&mut **tx)
                .await
                .map_err(map_sql_error)?;
        hosts.push((HostRef::Embedded, "server".to_owned(), None, matches));
    }
    if !matches!(rule.hosts, Hosts::Host(HostRef::Embedded)) {
        let target = match rule.hosts {
            Hosts::Host(HostRef::Remote(id)) => Some(id.to_vec()),
            _ => None,
        };
        let rows: Vec<HostRow> = sqlx::query_as(
            "SELECT id,owner_id,hostname,EXISTS(SELECT 1 FROM login_names_match WHERE host_id=remote_hosts.id)
             FROM remote_hosts WHERE revoked_at IS NULL AND mode IN ('rootless','rootful') AND (?1 IS NULL OR id=?1) ORDER BY id",
        ).bind(target).fetch_all(&mut **tx).await.map_err(map_sql_error)?;
        for (id, owner, name, matches) in rows {
            let uuid = uuid::Uuid::from_slice(&id).map_err(|_| MeshApiError::Storage)?;
            hosts.push((
                HostRef::Remote(*uuid.as_bytes()),
                name.unwrap_or_else(|| uuid.to_string()),
                Some(owner),
                matches,
            ));
        }
    }
    if draft.is_some() && hosts.is_empty() {
        return Err(MeshApiError::NotFound);
    }
    // Login rules and host provenance have their own writes outside mesh_state.
    // Hash the exact ordered snapshot and proposal to prevent a stale page from
    // being silently continued. This is a paging stamp, never write authority.
    let login_revision: i64 = sqlx::query_scalar(
        "SELECT coalesce(max(id),0) FROM mesh_audit
         WHERE action IN ('mesh-ssh.login-rule-add','mesh-ssh.login-rule-remove','mesh-ssh.names-match')",
    ).fetch_one(&mut **tx).await.map_err(map_sql_error)?;
    let stamp = snapshot_stamp(&format!(
        "{revision}:{login_revision}:{rules:?}:{people:?}:{hosts:?}:{marked:?}:{removed:?}:{draft_rule:?}"
    ));
    let offset = review_offset(cursor, stamp)?;
    let mut index = BTreeMap::<_, Vec<Rule>>::new();
    for (id, value) in &rules {
        if Some(*id) == removed {
            continue;
        }
        let user = match &value.subject {
            Subject::Everyone => None,
            Subject::Person(id) => Some(id.as_str()),
        };
        let host = match value.hosts {
            Hosts::All => None,
            Hosts::Host(host) => Some(host),
        };
        index.entry((user, host)).or_default().push(value.clone());
    }
    let total = people.len().saturating_mul(hosts.len());
    if offset > total {
        return Err(MeshApiError::InvalidInput);
    }
    let mut pairs = Vec::new();
    let mut next = offset;
    let mut remaining = PAGE_ITEM_BYTES / 2;
    for (id, username, owner) in people
        .iter()
        .flat_map(|person| std::iter::repeat_n(person, hosts.len()))
        .skip(offset)
    {
        let (host, name, adder, matches) = &hosts[next % hosts.len()];
        let facts = HostFacts {
            host: *host,
            added_by_person: adder.as_ref().map_or(*owner, |person| person == id),
            names_match_people: *matches,
        };
        let mut relevant = Vec::new();
        for subject in [None, Some(id.as_str())] {
            for host in [None, Some(*host)] {
                if let Some(rules) = index.get(&(subject, host)) {
                    relevant.extend_from_slice(rules);
                }
            }
        }
        let without = grant_summary(login_access::grant(&relevant, id, username, &facts));
        let with = grant_summary(union_login(
            without.clone(),
            login_access::grant(std::slice::from_ref(rule), id, username, &facts),
        ));
        let (before, after) = if removed.is_some() {
            (with, without)
        } else {
            (without, with)
        };
        let host_id = match host {
            HostRef::Embedded => "server".to_owned(),
            HostRef::Remote(id) => uuid::Uuid::from_bytes(*id).to_string(),
        };
        let row = json!({"person":{"id":id,"name":username},"host":{"id":host_id,"name":name},"before":before,"after":after});
        if !push_page_row(&mut pairs, &mut remaining, row)? {
            break;
        }
        next += 1;
    }
    let mut page = impact_page(stamp, now, "login", &pairs, (next < total).then_some(next));
    // Which device is the server's own (#1116), or a waiting state until the owner adds the
    // server's computer as a device. Rules for the server do not reach it (see above).
    page["server_device"] = marked.map_or_else(
        || json!({"state":"waiting","message":"Waiting for the server's own device."}),
        |id| json!({"state":"added","id":uuid::Uuid::from_bytes(id).to_string()}),
    );
    if let Some(draft) = draft_rule.as_ref()
        && let Some((&id, _)) = rules.iter().find(|(_, rule)| *rule == draft)
    {
        existing_rule(&mut page, json!({"kind":"login","id":id}));
    }
    Ok(page)
}

/// The union of two canonical grants before projecting the account set.
fn union_login(mut a: LoginGrant, b: LoginGrant) -> LoginGrant {
    a.any_account |= b.any_account;
    a.accounts.extend(b.accounts);
    a.own_username = a.own_username.or(b.own_username);
    a
}

/// Remove redundant selectors for equality of effective account access.
fn grant_summary(mut grant: LoginGrant) -> LoginGrant {
    if grant.any_account {
        grant.accounts.clear();
        grant.own_username = None;
    } else if grant
        .own_username
        .as_ref()
        .is_some_and(|name| grant.accounts.contains(name))
    {
        grant.own_username = None;
    }
    grant
}

/// Fold a snapshot into an exact-in-JSON 53-bit stamp for paging. It cannot
/// authorize or bind a write.
pub(super) fn snapshot_stamp(snapshot: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    snapshot.hash(&mut hasher);
    hasher.finish() & ((1 << 53) - 1)
}

/// Reject a cursor from a different review snapshot.
fn review_offset(cursor: Option<MeshCursor>, stamp: u64) -> Result<usize, MeshApiError> {
    match cursor {
        Some(cursor) if cursor.revision == stamp => Ok(cursor.offset),
        Some(_) => Err(MeshApiError::Conflict),
        None => Ok(0),
    }
}

/// Bound the response using the same shared-socket budget as Mesh lists.
fn push_page_row(
    rows: &mut Vec<Value>,
    remaining: &mut usize,
    row: Value,
) -> Result<bool, MeshApiError> {
    let bytes = row.to_string().len() + 1;
    if bytes > *remaining || rows.len() == 32 {
        return if rows.is_empty() {
            Err(MeshApiError::InvalidInput)
        } else {
            Ok(false)
        };
    }
    *remaining -= bytes;
    rows.push(row);
    Ok(true)
}

/// Give clients the same selector the explain action accepts, once the
/// preview has checked that the caller can read it.
pub(super) fn existing_rule(page: &mut Value, selector: Value) {
    page["existing_rule"] = selector;
    let point = json!({"kind":"limit","text":"This rule already exists. Open the existing rule."});
    if let Some(points) = page["points"].as_array_mut() {
        points.insert(0, point);
    } else {
        page["points"] = json!([point]);
    }
}

/// Return an impact page with an explicit live-state gap.
fn impact_page(stamp: u64, now: i64, kind: &str, rows: &[Value], next: Option<usize>) -> Value {
    let mut page = json!({"revision":stamp,"evaluated_at":now,"kind":kind,"pairs":rows,"live_connections":"unavailable"});
    if let Some(offset) = next {
        page["next_cursor"] = json!(MeshCursor {
            revision: stamp,
            offset
        });
    }
    page
}
