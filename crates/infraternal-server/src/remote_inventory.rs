//! Adapts the existing enrollment ledger and transport registry to the removable admitted-host inventory [198], #194.
use crate::remote_runtime::RemoteHosts;
use infraternal_plugin_api::{
    Operation,
    host_name::{fallback_machine_name, machine_name},
};
use infraternal_plugin_remote::inventory::{Changes, Inventory};
use serde_json::{Value, json};
use sqlx::{FromRow, Row, SqlitePool};
use uuid::Uuid;

/// Name a host from its bootstrap address, retained hostname or OS fallback, in that order.
pub(crate) fn host_display_name(
    id: Uuid,
    address: &str,
    hostname: Option<&str>,
    os: Option<&str>,
) -> String {
    machine_name(address)
        .or_else(|| hostname.and_then(machine_name))
        .unwrap_or_else(|| fallback_machine_name(os, &id.simple().to_string()))
}

/// Public host facts, enrollment timestamps, server-agent marker and an optional server-owned
/// cleanup status, read together.
type AdmittedHostRow = (
    [u8; 16],
    String,
    Option<String>,
    Option<String>,
    String,
    Option<String>,
    i64,
    Option<i64>,
    bool,
);

#[cfg(test)]
#[path = "remote_inventory_name_tests.rs"]
mod name_tests;

/// The admitted-device inventory behind the remote plugin: it lists and reads
/// devices, and watches each one's census and session-ended reports.
pub(crate) struct Source {
    pub pool: SqlitePool,
    pub hosts: RemoteHosts,
    /// Sends "command finished" for sessions a device reports ended (#770,
    /// #893). `None` where no account can be notified (feature registries
    /// built without a server, tests).
    pub push: Option<crate::push::Push>,
    #[cfg(feature = "mesh")]
    pub mesh: Option<infraternal_plugin_mesh::api::MeshService>,
}
#[derive(Default)]
struct FactChanges {
    hostname: bool,
    any: bool,
}
impl Source {
    /// Read up to 128 decodable rows in bounded batches. Advance past failures
    /// internally so the public cursor always names a host the client received.
    async fn list_rows(
        &self,
        account: &str,
        after: Option<Uuid>,
    ) -> Result<(Vec<AdmittedHostRow>, bool), ()> {
        let mut cursor = after.map(|id| *id.as_bytes());
        let mut decoded = Vec::new();
        let mut skipped = 0;
        let has_more = loop {
            // Same authority predicate as websocket::terminal_actor. Require a
            // binary UUID so every admitted row has a canonical cursor.
            let after = cursor.as_ref().map(<[u8; 16]>::as_slice);
            let rows = sqlx::query(
                "SELECT h.id,COALESCE(b.address,''),COALESCE(b.os,h.reported_os,h.device_os),h.hostname,h.mode,CASE WHEN EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0) THEN CASE WHEN EXISTS(SELECT 1 FROM remote_certificates c WHERE c.host_id=h.id AND c.revoked_at IS NULL AND c.not_after>unixepoch()) THEN 'pending' ELSE 'retired-unreachable' END END,h.created_at,(SELECT MAX(s.last_seen) FROM terminal_sessions s WHERE s.remote_host_id=h.id),COALESCE(h.id=(SELECT server_agent_host_id FROM server_settings WHERE id=1),0) FROM remote_hosts h LEFT JOIN remote_host_bootstrap b ON b.host_id=h.id WHERE h.owner_id=? AND h.revoked_at IS NULL AND typeof(h.id)='blob' AND length(h.id)=16 AND EXISTS(SELECT 1 FROM remote_certificates c WHERE c.host_id=h.id) AND (? IS NULL OR h.id>?) ORDER BY h.id LIMIT 129")
                .bind(account).bind(after).bind(after).fetch_all(&self.pool).await
                .map_err(|error| tracing::warn!(%error, "host inventory query failed"))?;
            let remaining = 128 - decoded.len();
            for row in rows.iter().take(remaining) {
                match AdmittedHostRow::from_row(row) {
                    Ok(host) => decoded.push(host),
                    Err(error) => {
                        tracing::warn!(%error, "skipping undecodable host inventory row");
                        skipped += 1;
                    }
                }
            }
            let has_more = rows.len() > remaining;
            if !has_more || decoded.len() == 128 {
                break has_more;
            }
            cursor = Some(rows[remaining - 1].try_get(0).map_err(
                |error| tracing::warn!(%error, "host inventory cursor could not be decoded"),
            )?);
        };
        if skipped > 0 {
            tracing::warn!(skipped, "host inventory page omitted undecodable rows");
        }
        Ok((decoded, has_more))
    }

    /// Retain valid machine facts without allowing an older host to erase a name it cannot report.
    async fn save_facts(&self, id: Uuid, facts: &Value) -> FactChanges {
        let hostname = facts
            .get("hostname")
            .and_then(Value::as_str)
            .and_then(machine_name);
        let os = facts
            .get("os")
            .and_then(Value::as_str)
            .filter(|os| !os.is_empty() && os.len() <= 256);
        let Ok(mut tx) = self.pool.begin().await else {
            return FactChanges::default();
        };
        let mut changed = FactChanges::default();
        if let Some(hostname) = hostname
            && let Ok(result) = sqlx::query("UPDATE remote_hosts SET hostname=? WHERE id=? AND revoked_at IS NULL AND hostname IS NOT ?")
                .bind(&hostname)
                .bind(id.as_bytes().as_slice())
                .bind(&hostname)
                .execute(&mut *tx)
                .await
        {
            changed.hostname = result.rows_affected() > 0;
            changed.any |= changed.hostname;
        }
        if let Some(os) = os
            && let Ok(result) = sqlx::query("UPDATE remote_hosts SET device_os=? WHERE id=? AND device_approved=1 AND revoked_at IS NULL AND device_os IS NOT ?")
                .bind(os)
                .bind(id.as_bytes().as_slice())
                .bind(os)
                .execute(&mut *tx)
                .await
        {
            changed.any |= result.rows_affected() > 0;
        }
        if let Some(os) = os
            && let Ok(result) = sqlx::query("UPDATE remote_host_bootstrap SET os=? WHERE host_id=? AND os IS NOT ? AND EXISTS(SELECT 1 FROM remote_hosts WHERE id=host_id AND revoked_at IS NULL)")
                .bind(os)
                .bind(id.as_bytes().as_slice())
                .bind(os)
                .execute(&mut *tx)
                .await
        {
            changed.any |= result.rows_affected() > 0;
        }
        if tx.commit().await.is_err() {
            return FactChanges::default();
        }
        changed
    }

    /// Records the OS the host's infraternal agent named in its Hello (#146, D349).
    ///
    /// A host that joined by invitation has no SSH bootstrap row, so this is the
    /// only place its OS is known; the host list prefers the bootstrap's richer
    /// name when both exist. `os` is one of the fixed names from
    /// `infraternal_agent::host_os::reported_os`, never free text from the host.
    /// A storage failure only leaves the old value; the next link tries again.
    async fn save_reported_os(&self, id: Uuid, os: &'static str) {
        let _ = sqlx::query(
            "UPDATE remote_hosts SET reported_os=? WHERE id=? AND revoked_at IS NULL AND reported_os IS NOT ?",
        )
        .bind(os)
        .bind(id.as_bytes().as_slice())
        .bind(os)
        .execute(&self.pool)
        .await;
    }

    /// Publish retained facts and reconcile only when a hostname changes; old hosts may omit the field.
    async fn apply_facts(&self, id: Uuid, facts: &Value) -> bool {
        let changed = self.save_facts(id, facts).await;
        if changed.any {
            self.hosts.5.publish();
        }
        #[cfg(feature = "mesh")]
        if changed.hostname
            && let Some(mesh) = &self.mesh
        {
            mesh.refresh_host_name(&id.to_string()).await;
        }
        changed.any
    }
}
impl Inventory for Source {
    fn observe(
        &self,
        channel: std::sync::Arc<dyn infraternal_plugin_api::node_channel::NodeChannel>,
    ) -> Operation<'_, ()> {
        Box::pin(async move {
            let Ok(id) = Uuid::parse_str(channel.id()) else {
                return;
            };
            let Some(actor) = self.hosts.actor(id).await else {
                return;
            };
            let mut inventory = actor.session_inventory();
            // Sessions this device reports ended, already checked against its
            // census by the actor (#893, #770).
            let mut ends = actor.session_ends();
            let mut available = false;
            loop {
                // Created before the pass reads anything, so a reservation recorded
                // while the scan below is blocked or running wakes the next wait
                // (a future made after the scan would miss it).
                let reserved = crate::terminal_remote_gone::reservation_recorded();
                // Read the latest census under the same mutex as output admission:
                // a newer session cannot be removed by an older parked observation.
                let snapshot = {
                    let mut queries = self
                        .hosts
                        .6
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let snapshot = inventory.borrow_and_update().clone();
                    if let crate::embedded::SessionInventoryState::Available(ids) = &snapshot {
                        queries.reconcile(Some(id.into_bytes()), ids);
                    }
                    snapshot
                };
                // A direct permission records its row before the node makes the
                // shell; one nobody used would stay open forever. The host's own
                // census says which rows have no shell.
                let mut recheck = None;
                if let crate::embedded::SessionInventoryState::Available(ids) = &snapshot
                    && let Ok(now) = crate::runtime::unix_seconds()
                    && let Ok(expiry) =
                        crate::terminal_remote_gone::expire_unreported(&self.pool, id, ids, now)
                            .await
                {
                    if expiry.closed > 0 {
                        self.hosts.5.publish();
                    }
                    recheck = expiry.next.map(|at| {
                        std::time::Duration::from_secs(u64::try_from(at - now).unwrap_or(1).max(1))
                    });
                }
                let current = matches!(
                    snapshot,
                    crate::embedded::SessionInventoryState::Available(_)
                );
                if current != available {
                    available = current;
                    if current && let Some(os) = actor.reported_os() {
                        self.save_reported_os(id, os).await;
                    }
                    self.hosts.5.publish();
                    if current {
                        // Ends that failed while it was away are due now.
                        if let Ok(now) = crate::runtime::unix_seconds().map(i64::unsigned_abs) {
                            let _ = self.hosts.grant_keys().ends().host_reachable(id, now).await;
                        }
                        let facts = channel
                            .call("host.facts.read", br#"{"includeLive":false}"#.to_vec())
                            .await
                            .ok()
                            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
                        if let Some(facts) = facts {
                            self.apply_facts(id, &facts).await;
                        }
                    }
                }
                // A quiet host sends no census, so wake for the next reservation
                // that can age out; a new census wakes the loop sooner.
                let wait = async {
                    match recheck {
                        Some(after) => tokio::time::sleep(after).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    changed = inventory.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    end = ends.recv() => match end {
                        Ok(end) => {
                            if let Ok(now) = crate::runtime::unix_seconds()
                                && crate::terminal_device_end::record_and_notify(
                                    &self.pool,
                                    self.push.as_ref(),
                                    Some(id),
                                    end,
                                    now,
                                )
                                .await
                            {
                                self.hosts.5.publish();
                            }
                        }
                        // Lost reports cost notifications only; the census retires rows.
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                    () = wait => {}
                    () = reserved => {}
                }
            }
        })
    }
    /// Read live facts from the named host's own infraternal agent, never from the server's (#410).
    /// The host must pass the same authority predicate as `list`; a pending retirement is not a host to read.
    fn facts<'a>(
        &'a self,
        account: &'a str,
        host_id: &'a str,
    ) -> Operation<'a, Result<Value, &'static str>> {
        use infraternal_plugin_remote::inventory::{HOST_OFFLINE, HOST_UNAVAILABLE};
        Box::pin(async move {
            let id = Uuid::parse_str(host_id).map_err(|_| HOST_UNAVAILABLE)?;
            let admitted: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM remote_hosts h WHERE h.id=? AND h.owner_id=? AND h.revoked_at IS NULL AND h.mode IN ('rootless','rootful') AND EXISTS(SELECT 1 FROM remote_certificates c WHERE c.host_id=h.id) AND NOT EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0)")
                .bind(id.as_bytes().as_slice()).bind(account).fetch_optional(&self.pool).await.map_err(|_| HOST_UNAVAILABLE)?;
            if admitted.is_none() {
                return Err(HOST_UNAVAILABLE);
            }
            if !self.hosts.online(id).await {
                return Err(HOST_OFFLINE);
            }
            let actor = self.hosts.actor(id).await.ok_or(HOST_OFFLINE)?;
            let reply = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                actor.call(
                    "host.facts.read".into(),
                    br#"{"includeLive":true}"#.to_vec(),
                ),
            )
            .await
            .map_err(|_| HOST_OFFLINE)?
            .map_err(|_| HOST_OFFLINE)?;
            // The connection observer retains identity facts. A live panel read
            // needs no writer transaction or inventory invalidation every second.
            serde_json::from_slice(&reply).map_err(|_| HOST_UNAVAILABLE)
        })
    }
    fn changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.hosts.5.subscribe()
    }
    /// List account hosts, retaining undelivered denials as offline status rows.
    fn list<'a>(
        &'a self,
        account: &'a str,
        after: Option<&'a str>,
    ) -> Operation<'a, Result<Value, ()>> {
        Box::pin(async move {
            let after = after
                .map(|id| {
                    Uuid::parse_str(id).map_err(|_| ()).and_then(|parsed| {
                        if parsed.to_string() == id {
                            Ok(parsed)
                        } else {
                            Err(())
                        }
                    })
                })
                .transpose()?;
            let (rows, mut has_more) = self.list_rows(account, after).await?;
            let mut last = None;
            let mut hosts = Vec::with_capacity(rows.len());
            let mut bytes = 1024;
            for (id, address, os, hostname, mode, cleanup, created_at, last_seen, server_agent) in
                rows
            {
                let id = Uuid::from_bytes(id);
                let user = address.split_once('@').map(|(user, _)| user);
                let name = host_display_name(id, &address, hostname.as_deref(), os.as_deref());
                // A pending host may still have a draining actor, never usable
                // authority. Expiry is derived from the ledger without a timer
                // or a false durable receipt; renewal already refuses this row.
                let online = cleanup.is_none() && self.hosts.online(id).await;
                let mut value = json!({"id":id,"name":name,"user":if mode == "rootful" {Some("root")} else {user},"os":os,"address":if address.is_empty(){None}else{Some(&address)},"online":online});
                // A device (a phone, #580) is listed so the owner can see and remove it, and
                // marked so no screen offers a terminal or a login on it. Ordinary hosts
                // carry their install mode (`rootless` or `rootful`) so duplicate names can
                // be told apart in the palette (#628).
                if mode == "device" {
                    value["device"] = true.into();
                } else if mode == "rootless" || mode == "rootful" {
                    value["mode"] = mode.into();
                }
                if server_agent {
                    value["server_agent"] = true.into();
                }
                if created_at > 0 {
                    value["added_at"] = created_at.into();
                }
                if let Some(last_seen) = last_seen.filter(|&seen| seen > 0) {
                    value["last_seen"] = last_seen.into();
                }
                // `"direct": false` marks a live host whose enrollment has no
                // direct server address: it links over HTTPS only, so the
                // canvas asks for it to be added again before App Windows can
                // open (#146, D349). Absent otherwise, including for offline
                // hosts, whose Hello is not current.
                if online
                    && self
                        .hosts
                        .actor(id)
                        .await
                        .is_some_and(|actor| actor.lacks_direct_endpoint())
                {
                    value["direct"] = false.into();
                }
                if let Some(cleanup) = cleanup {
                    value["state"] = cleanup.into();
                }
                let size = serde_json::to_vec(&value).map_err(|_| ())?.len();
                if bytes + size > 60 * 1024 {
                    has_more = true;
                    break;
                }
                bytes += size;
                hosts.push(value);
                last = Some(id);
            }
            let next = last.filter(|_| has_more).map(|id| id.to_string());
            Ok(json!({"hosts":hosts,"next":next}))
        })
    }
}
/// A pure data notification source is shared with durable admission and revocation writers.
pub(crate) type InventoryChanges = Changes;

/// Tests inventory scoping and per-host facts against the real enrollment store.
#[cfg(test)]
mod tests {
    use super::*;
    /// Each account sees only its admitted hosts, including offline hosts, while revoked hosts are excluded.
    #[tokio::test]
    async fn admitted_hosts_are_account_scoped_offline_and_revocation_filtered() {
        let (store, pool, host) = crate::enrollment::authority::tests::enrolled().await;
        sqlx::query("INSERT INTO remote_host_bootstrap(host_id,address,os) VALUES(?,'operator@worker','Debian GNU/Linux')").bind(host.as_bytes().as_slice()).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES('other','Other',0,'fixture','other','Other')").execute(&pool).await.unwrap();
        let foreign = Uuid::from_u128(43);
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'other','rootless',1002,100)").bind(foreign.as_bytes().as_slice()).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,not_before,not_after,execution_uid) VALUES(?1,?2,?3, ?4,100,604900,(SELECT execution_uid FROM remote_hosts WHERE id=?2))").bind([2u8;32].as_slice()).bind(foreign.as_bytes().as_slice()).bind([3u8;32].as_slice()).bind([4u8;32].as_slice()).execute(&pool).await.unwrap();
        let source = Source {
            pool,
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };
        let owner = source.list("owner", None).await.unwrap();
        assert_eq!(owner["hosts"][0]["id"], host.to_string());
        assert_eq!(owner["hosts"][0]["name"], "worker");
        assert_eq!(owner["hosts"][0]["user"], "operator");
        assert_eq!(owner["hosts"][0]["os"], "Debian GNU/Linux");
        assert_eq!(owner["hosts"][0]["online"], false);
        assert_eq!(
            source.list("other", None).await.unwrap()["hosts"][0]["id"],
            foreign.to_string()
        );
        assert_eq!(owner["hosts"].as_array().unwrap().len(), 1);
        store.revoke("owner", host, 101).await.unwrap();
        assert_eq!(
            source.list("owner", None).await.unwrap()["hosts"],
            json!([])
        );
    }
    /// An invitation host has no SSH bootstrap row; the OS its agent named in
    /// the Hello is what the canvas sees, and a bootstrap name still wins (#146).
    #[tokio::test]
    async fn invitation_hosts_list_the_os_their_agent_reported() {
        let (_, pool, host) = crate::enrollment::authority::tests::enrolled().await;
        let source = Source {
            pool: pool.clone(),
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };
        assert_eq!(
            source.list("owner", None).await.unwrap()["hosts"][0]["os"],
            Value::Null
        );
        source.save_reported_os(host, "macOS").await;
        assert_eq!(
            source.list("owner", None).await.unwrap()["hosts"][0]["os"],
            "macOS"
        );
        sqlx::query("INSERT INTO remote_host_bootstrap(host_id,address,os) VALUES(?,'operator@worker','Debian GNU/Linux')").bind(host.as_bytes().as_slice()).execute(&pool).await.unwrap();
        assert_eq!(
            source.list("owner", None).await.unwrap()["hosts"][0]["os"],
            "Debian GNU/Linux"
        );
    }
    /// #337 (D339): an agent that reports no hostname still gets a name from the OS it reported, `<os>-<6 id
    /// characters>`, and `host-<id>` only when no OS was reported at all (an old agent).
    #[tokio::test]
    async fn an_agent_without_a_hostname_is_named_by_the_os_it_reported() {
        let (_, pool, host) = crate::enrollment::authority::tests::enrolled().await;
        let source = Source {
            pool,
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };
        let six: String = host.simple().to_string().chars().take(6).collect();
        assert_eq!(
            source.list("owner", None).await.unwrap()["hosts"][0]["name"],
            format!("host-{six}")
        );
        source.save_reported_os(host, "Linux").await;
        assert_eq!(
            source.list("owner", None).await.unwrap()["hosts"][0]["name"],
            format!("linux-{six}")
        );
    }

    /// A window's details name its own host (#410): an unknown or other account's host is `host unavailable`,
    /// and an admitted host whose agent is not connected is `host offline`. Neither answers with the server's facts.
    #[tokio::test]
    async fn host_facts_refuse_foreign_unknown_and_offline_hosts() {
        let (_, pool, host) = crate::enrollment::authority::tests::enrolled().await;
        let source = Source {
            pool,
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };
        let own = host.to_string();
        assert_eq!(source.facts("owner", &own).await, Err("host offline"));
        assert_eq!(source.facts("other", &own).await, Err("host unavailable"));
        assert_eq!(
            source.facts("owner", &Uuid::from_u128(9).to_string()).await,
            Err("host unavailable")
        );
        assert_eq!(
            source.facts("owner", "not-a-uuid").await,
            Err("host unavailable")
        );
    }
    /// #580: a device is listed, so its owner can see and remove it, marked `device`
    /// so no screen offers a terminal on it; its facts are refused as for any host with
    /// no agent, and an ordinary host carries no such mark.
    #[tokio::test]
    async fn a_device_is_listed_as_a_device_and_has_no_host_facts() {
        let (_, pool, device) = crate::enrollment::authority::tests::device_host().await;
        let ordinary = Uuid::from_u128(5);
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootless',1002,100)").bind(ordinary.as_bytes().as_slice()).execute(&pool).await.unwrap();
        for (host, algorithm, key, uid) in [
            (device, "p256", [[4_u8].as_slice(), &[3; 64]].concat(), None),
            (ordinary, "ed25519", vec![3; 32], Some(1002_i64)),
        ] {
            sqlx::query("INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,not_before,not_after,execution_uid,key_algorithm) VALUES(?,?,zeroblob(32),?,100,604900,?,?)")
                .bind(openssl::sha::sha256(host.as_bytes()).as_slice())
                .bind(host.as_bytes().as_slice())
                .bind(key)
                .bind(uid)
                .bind(algorithm)
                .execute(&pool)
                .await
                .unwrap();
        }
        let source = Source {
            pool,
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };
        let listed = source.list("owner", None).await.unwrap();
        let marks: Vec<(String, bool)> = listed["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["id"].as_str().unwrap().to_owned(),
                    row.get("device") == Some(&json!(true)),
                )
            })
            .collect();
        assert_eq!(marks.len(), 2);
        assert!(marks.contains(&(device.to_string(), true)));
        assert!(marks.contains(&(ordinary.to_string(), false)));
        let named = listed["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == device.to_string())
            .unwrap();
        assert_eq!(named["name"], "phone");
        assert_eq!(named["online"], false);
        assert_eq!(
            source.facts("owner", &device.to_string()).await,
            Err("host unavailable"),
            "a device is not a host with an agent to ask"
        );
        assert_eq!(
            source.facts("owner", &ordinary.to_string()).await,
            Err("host offline")
        );
    }
    /// A device whose invitation was never redeemed (no certificate) is not listed, and a
    /// cursor that is not a device's canonical id is refused.
    #[tokio::test]
    async fn unredeemed_invitations_are_not_admitted_and_cursors_are_canonical() {
        let (_, pool, host) = crate::enrollment::authority::tests::enrolled().await;
        sqlx::query("DELETE FROM remote_certificates")
            .execute(&pool)
            .await
            .unwrap();
        let source = Source {
            pool,
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };
        assert_eq!(
            source.list("owner", None).await.unwrap()["hosts"],
            json!([])
        );
        assert!(source.list("owner", Some("not-a-host")).await.is_err());
        assert!(
            source
                .list("owner", Some(&host.simple().to_string()))
                .await
                .is_err()
        );
    }

    /// Host inventory exposes install mode, enrollment time and last session activity so
    /// duplicate host names can be told apart in the palette (#628).
    #[tokio::test]
    async fn inventory_exposes_mode_added_at_and_last_seen_when_present() {
        let (_, pool, host) = crate::enrollment::authority::tests::enrolled().await;
        let source = Source {
            pool: pool.clone(),
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };
        let initial = source.list("owner", None).await.unwrap();
        let entry = &initial["hosts"][0];
        assert_eq!(entry["mode"], "rootless");
        assert!(entry["added_at"].as_i64().is_some_and(|ts| ts > 0));
        assert!(entry.get("last_seen").is_none());

        let s1 = Uuid::from_u128(1001);
        let s2 = Uuid::from_u128(1002);
        sqlx::query("INSERT INTO terminal_sessions(id,user_id,created_at,last_seen,remote_host_id) VALUES(?,'owner',200,450,?)")
            .bind(s1.as_bytes().as_slice())
            .bind(host.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO terminal_sessions(id,user_id,created_at,last_seen,remote_host_id) VALUES(?,'owner',300,725,?)")
            .bind(s2.as_bytes().as_slice())
            .bind(host.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();

        let with_sessions = source.list("owner", None).await.unwrap();
        assert_eq!(with_sessions["hosts"][0]["last_seen"], 725);
        assert_eq!(with_sessions["hosts"][0]["mode"], "rootless");
    }

    /// `remote.host.list` resolves `MAX(last_seen)` per host via a covering index seek on
    /// `terminal_sessions(remote_host_id, last_seen)` instead of scanning `terminal_sessions` (#628).
    #[tokio::test]
    async fn host_list_last_seen_uses_covering_index_without_scanning_sessions() {
        let (_, pool, _) = crate::enrollment::authority::tests::enrolled().await;
        let query = "EXPLAIN QUERY PLAN SELECT h.id,COALESCE(b.address,''),COALESCE(b.os,h.reported_os,h.device_os),h.hostname,h.mode,CASE WHEN EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0) THEN CASE WHEN EXISTS(SELECT 1 FROM remote_certificates c WHERE c.host_id=h.id AND c.revoked_at IS NULL AND c.not_after>unixepoch()) THEN 'pending' ELSE 'retired-unreachable' END END,h.created_at,(SELECT MAX(s.last_seen) FROM terminal_sessions s WHERE s.remote_host_id=h.id) FROM remote_hosts h LEFT JOIN remote_host_bootstrap b ON b.host_id=h.id WHERE h.owner_id=? AND h.revoked_at IS NULL AND typeof(h.id)='blob' AND length(h.id)=16 AND EXISTS(SELECT 1 FROM remote_certificates c WHERE c.host_id=h.id) AND (? IS NULL OR h.id>?) ORDER BY h.id LIMIT 129";
        let plan_rows: Vec<(i64, i64, i64, String)> = sqlx::query_as(query)
            .bind("owner")
            .bind(Option::<&[u8]>::None)
            .bind(Option::<&[u8]>::None)
            .fetch_all(&pool)
            .await
            .unwrap();
        let plan: String = plan_rows
            .iter()
            .map(|(_, _, _, detail)| detail.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            plan.contains("terminal_sessions_remote_host_seen"),
            "expected covering index seek in plan:\n{plan}"
        );
        assert!(
            !plan.contains("SCAN s"),
            "unexpected full scan of terminal_sessions in plan:\n{plan}"
        );
    }

    /// Measures `EXPLAIN QUERY PLAN` and wall-clock latency of `remote.host.list` before and after
    /// `terminal_sessions_remote_host_seen` on a seeded fixture of 50 hosts and 20,000 sessions (#628).
    #[tokio::test]
    #[ignore = "timing proof for #628: 50 hosts x 20,000 sessions before/after index"]
    async fn host_list_last_seen_timing_before_and_after_index() {
        let (_, pool, first_host) = crate::enrollment::authority::tests::enrolled().await;
        let mut tx = pool.begin().await.unwrap();
        let mut host_ids = vec![first_host];
        for i in 1_u128..50 {
            let id = Uuid::from_u128(10_000 + i);
            let mut fp = [0_u8; 32];
            fp[..16].copy_from_slice(id.as_bytes());
            sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootless',1002,100)")
                .bind(id.as_bytes().as_slice())
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,not_before,not_after,execution_uid) VALUES(?,?,zeroblob(32),zeroblob(32),100,604900,1002)")
                .bind(fp.as_slice())
                .bind(id.as_bytes().as_slice())
                .execute(&mut *tx)
                .await
                .unwrap();
            host_ids.push(id);
        }
        for s in 0_u128..20_000 {
            let sid = Uuid::from_u128(100_000 + s);
            let hid = host_ids[(s as usize) % host_ids.len()];
            let seen = 1_000 + i64::try_from(s).unwrap();
            let closed = if s % 5 == 0 { None } else { Some(seen) };
            sqlx::query("INSERT INTO terminal_sessions(id,user_id,created_at,last_seen,closed_at,remote_host_id) VALUES(?,'owner',1000,?,?,?)")
                .bind(sid.as_bytes().as_slice())
                .bind(seen)
                .bind(closed)
                .bind(hid.as_bytes().as_slice())
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();

        let source = Source {
            pool: pool.clone(),
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };
        let eqp_sql = "EXPLAIN QUERY PLAN SELECT h.id,COALESCE(b.address,''),COALESCE(b.os,h.reported_os,h.device_os),h.hostname,h.mode,CASE WHEN EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0) THEN CASE WHEN EXISTS(SELECT 1 FROM remote_certificates c WHERE c.host_id=h.id AND c.revoked_at IS NULL AND c.not_after>unixepoch()) THEN 'pending' ELSE 'retired-unreachable' END END,h.created_at,(SELECT MAX(s.last_seen) FROM terminal_sessions s WHERE s.remote_host_id=h.id) FROM remote_hosts h LEFT JOIN remote_host_bootstrap b ON b.host_id=h.id WHERE h.owner_id=? AND h.revoked_at IS NULL AND typeof(h.id)='blob' AND length(h.id)=16 AND EXISTS(SELECT 1 FROM remote_certificates c WHERE c.host_id=h.id) AND (? IS NULL OR h.id>?) ORDER BY h.id LIMIT 129";

        for (label, drop_first) in [("BEFORE (no index)", true), ("AFTER (with index)", false)] {
            if drop_first {
                sqlx::query("DROP INDEX IF EXISTS terminal_sessions_remote_host_seen")
                    .execute(&pool)
                    .await
                    .unwrap();
            } else {
                sqlx::query("CREATE INDEX IF NOT EXISTS terminal_sessions_remote_host_seen ON terminal_sessions(remote_host_id, last_seen)")
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            let plan_rows: Vec<(i64, i64, i64, String)> = sqlx::query_as(eqp_sql)
                .bind("owner")
                .bind(Option::<&[u8]>::None)
                .bind(Option::<&[u8]>::None)
                .fetch_all(&pool)
                .await
                .unwrap();
            println!("=== EXPLAIN QUERY PLAN {label} ===");
            for (_, _, _, detail) in &plan_rows {
                println!("  {detail}");
            }
            let mut times_ms = Vec::new();
            for _ in 0..5 {
                let t0 = std::time::Instant::now();
                let res = source.list("owner", None).await.unwrap();
                let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
                assert_eq!(res["hosts"].as_array().unwrap().len(), 50);
                times_ms.push(elapsed);
            }
            times_ms.sort_by(f64::total_cmp);
            println!(
                "TIMING {label}: median={:.3} ms min={:.3} ms max={:.3} ms all={:?}",
                times_ms[2], times_ms[0], times_ms[4], times_ms
            );
        }
    }
}

/// Inventory pages stay bounded with long destinations.
#[cfg(test)]
mod pagination_tests {
    use super::*;

    /// A whole page of wrongly typed OS facts still leads to the healthy host.
    #[tokio::test]
    async fn undecodable_rows_are_skipped_and_still_advance_the_cursor() {
        let (_, pool, enrolled) = crate::enrollment::authority::tests::enrolled().await;
        let mut tx = pool.begin().await.unwrap();
        for serial in 1_u128..=129 {
            let id = Uuid::from_u128(serial);
            if id != enrolled {
                sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootless',1002,100)")
                    .bind(id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
                sqlx::query("INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,not_before,not_after,execution_uid) VALUES(?1,?2,zeroblob(32),zeroblob(32),100,604900,1002)")
                    .bind([u8::try_from(serial + 1).unwrap(); 32]).bind(id.as_bytes().as_slice())
                    .execute(&mut *tx).await.unwrap();
            }
            if serial < 129 {
                // SQLite's TEXT affinity converts an integer write to text.
                // A blob stays wrongly typed when read by the SQLx row decoder.
                sqlx::query("UPDATE remote_hosts SET reported_os=x'00' WHERE id=?")
                    .bind(id.as_bytes().as_slice())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
        }
        tx.commit().await.unwrap();
        let source = Source {
            pool,
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };
        let page = source.list("owner", None).await.unwrap();
        assert_eq!(page["hosts"].as_array().unwrap().len(), 1);
        assert_eq!(page["hosts"][0]["id"], Uuid::from_u128(129).to_string());
        assert!(page["next"].is_null());
    }

    /// Every host appears on exactly one page, however long its address.
    #[tokio::test]
    async fn long_destinations_stay_bounded_and_all_pages_are_complete() {
        let (_, pool, _) = crate::enrollment::authority::tests::enrolled().await;
        let mut tx = pool.begin().await.unwrap();
        for serial in 100_u128..1100 {
            let id = Uuid::from_u128(serial);
            let mut fingerprint = vec![0_u8; 32];
            fingerprint[..16].copy_from_slice(id.as_bytes());
            sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootless',1002,100)").bind(id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
            sqlx::query("INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,not_before,not_after,execution_uid) VALUES(?1,?2,zeroblob(32),zeroblob(32),100,604900,(SELECT execution_uid FROM remote_hosts WHERE id=?2))").bind(fingerprint).bind(id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
            sqlx::query("INSERT INTO remote_host_bootstrap(host_id,address) VALUES(?,?)")
                .bind(id.as_bytes().as_slice())
                .bind(format!("user@{}", "x".repeat(1000)))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        let source = Source {
            pool,
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };
        let mut cursor = None;
        let mut found = std::collections::HashSet::new();
        loop {
            let page = source.list("owner", cursor.as_deref()).await.unwrap();
            assert!(serde_json::to_vec(&page).unwrap().len() < 64 * 1024);
            let hosts = page["hosts"].as_array().unwrap();
            assert!(hosts.len() <= 128);
            for host in hosts {
                assert!(found.insert(host["id"].as_str().unwrap().to_owned()));
            }
            cursor = page["next"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(found.len(), 1001);
    }
}

/// Pending denial remains visible without presenting a usable host. Certificate
/// expiry makes delivery permanently unreachable, including after store restart.
#[cfg(test)]
mod cleanup_status_tests {
    use super::*;

    /// Inventory distinguishes delivery waiting from exhausted certificate authority.
    #[tokio::test]
    async fn pending_cleanup_exposes_pending_then_retired_unreachable() {
        let (_, pool, host) = crate::enrollment::authority::tests::enrolled().await;
        let now = crate::runtime::unix_seconds().unwrap();
        sqlx::query("UPDATE remote_certificates SET not_before=?,not_after=?")
            .bind(now + 3600 - 604_800)
            .bind(now + 3600)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO remote_login_cleanup(host_id,person_id) VALUES(?,?)")
            .bind(host.as_bytes().as_slice())
            .bind(Uuid::new_v4().to_string())
            .execute(&pool)
            .await
            .unwrap();
        let source = Source {
            pool: pool.clone(),
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };
        let inventory = source.list("owner", None).await.unwrap();
        assert_eq!(inventory["hosts"][0]["state"], "pending");
        assert_eq!(inventory["hosts"][0]["online"], false);
        sqlx::query("UPDATE remote_certificates SET not_before=?,not_after=?")
            .bind(now - 604_800)
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
        let inventory = source.list("owner", None).await.unwrap();
        assert_eq!(inventory["hosts"][0]["state"], "retired-unreachable");
        assert_eq!(inventory["hosts"][0]["online"], false);
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT confirmed FROM remote_login_cleanup WHERE host_id=?"
            )
            .bind(host.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap(),
            0
        );
    }

    /// Inventory marks only the host recorded in `server_settings.server_agent_host_id` with
    /// `server_agent: true` (#901).
    #[tokio::test]
    async fn server_agent_flag_is_emitted_only_for_the_marked_host() {
        let (_, pool, host) = crate::enrollment::authority::tests::enrolled().await;
        let other = Uuid::from_u128(99);
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootless',1002,100)")
            .bind(other.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,not_before,not_after,execution_uid) VALUES(?1,?2,?3,?4,100,604900,(SELECT execution_uid FROM remote_hosts WHERE id=?2))")
            .bind([12u8; 32].as_slice())
            .bind(other.as_bytes().as_slice())
            .bind([13u8; 32].as_slice())
            .bind([14u8; 32].as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let source = Source {
            pool: pool.clone(),
            hosts: RemoteHosts::default(),
            push: None,
            #[cfg(feature = "mesh")]
            mesh: None,
        };

        let before = source.list("owner", None).await.unwrap();
        let before_hosts = before["hosts"].as_array().unwrap();
        assert_eq!(before_hosts.len(), 2);
        assert!(before_hosts.iter().all(|h| h.get("server_agent").is_none()));

        sqlx::query("UPDATE server_settings SET server_agent_host_id=? WHERE id=1")
            .bind(host.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let after = source.list("owner", None).await.unwrap();
        let after_hosts = after["hosts"].as_array().unwrap();
        assert_eq!(after_hosts.len(), 2);
        let marked = after_hosts
            .iter()
            .find(|h| h["id"] == host.to_string())
            .unwrap();
        let unmarked = after_hosts
            .iter()
            .find(|h| h["id"] == other.to_string())
            .unwrap();
        assert_eq!(marked["server_agent"], true);
        assert!(unmarked.get("server_agent").is_none());
    }
}
