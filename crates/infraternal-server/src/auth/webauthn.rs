//! Single-use registration/login ceremonies, verified metadata and writer-locked counters [24,28].
use super::{
    Auth, Authority, B64, CEREMONY, Engine, Error, Login, LoginState, Passkey, Pending,
    PublicKeyCredential, RegisterPublicKeyCredential, Registration, Result, Row, TapAction, Uuid,
    Value, Wrap, action_tap, constant_prf_input, hash, insert_session, json, passkey_domain,
    put_wrap, random, require_tap_tx, setup::valid_username,
};
use std::sync::Arc;
use webauthn_rs::prelude::Webauthn;

// The successful verifier retains its counter transaction until the caller
// publishes a session or commits a proof-only operation. Cancellation rolls it back.
struct VerifiedLogin {
    tx: sqlx::Transaction<'static, sqlx::Sqlite>,
    user: String,
    credential: String,
    expires: i64,
    action: Option<String>,
}

#[allow(clippy::missing_errors_doc)]
impl Auth {
    /// Start a passkey registration for `user` under `authority`, with the verifier of the current
    /// address, and return the options the browser passes to the authenticator.
    pub(super) async fn registration(
        &self,
        user: String,
        username: &str,
        display_name: &str,
        authority: Authority,
        rotate: bool,
        now: i64,
    ) -> Result<Value> {
        if !valid_username(username) || display_name.chars().count() > 64 {
            return Err(Error::Invalid);
        }
        let keys = self.passkeys(&user).await?;
        if matches!(authority, Authority::Add(_)) && self.current_passkey_count(&user).await? >= 2 {
            return Err(Error::Denied);
        }
        let addresses = self.addresses();
        let verifier = addresses.verifier.clone();
        let rp_id = addresses.rp_id.clone();
        let (options, state) = verifier
            .start_passkey_registration(
                Uuid::parse_str(&user).map_err(|_| Error::Invalid)?,
                username,
                display_name,
                Some(keys.iter().map(|k| k.cred_id().clone()).collect()),
            )
            .map_err(|_| Error::Webauthn)?;
        let mut options = serde_json::to_value(options)?;
        // Residence and PRF support are browser properties, not signed security claims.
        // UV, RP, origin, challenge, signature and counters are enforced by webauthn-rs.
        options["publicKey"]["authenticatorSelection"]["residentKey"] = json!("required");
        options["publicKey"]["authenticatorSelection"]["requireResidentKey"] = json!(true);
        options["publicKey"]["extensions"]["prf"] = json!({"eval":{"first":constant_prf_input()}});
        // Recovery entropy is generated only by the browser; the finish installs the hash of
        // its verifier. No ceremony creates words.
        let recovery_hash = None;
        let id = random();
        let mut pending = self.pending.lock().await;
        prune(&mut pending, now);
        make_room_for_person(&mut pending, &user);
        if identified_ceremonies(&pending) >= PENDING_CEREMONIES {
            return Err(Error::Denied);
        }
        let order = pending.start();
        pending.registrations.insert(
            id.clone(),
            Registration {
                state,
                verifier,
                rp_id,
                pins: self.pins_passkey_domain,
                user: user.clone(),
                username: username.into(),
                display_name: display_name.into(),
                authority,
                recovery_hash,
                rotate_recovery: rotate,
                expires: now + CEREMONY,
                binding: None,
                order,
            },
        );
        Ok(json!({"ceremony":id,"user_id":user,"options":options}))
    }

    /// Finish registration and atomically install mandatory passkey/recovery envelopes.
    pub async fn registration_finish(
        &self,
        id: &str,
        proof: Value,
        passkey_wrap: Wrap,
        recovery_wrap: Option<Wrap>,
        now: i64,
    ) -> Result<String> {
        self.registration_finish_with_verifier(id, proof, passkey_wrap, recovery_wrap, None, now)
            .await
    }

    /// Install only a browser authentication secret; recovery wrapping material stays local.
    pub async fn registration_finish_with_verifier(
        &self,
        id: &str,
        proof: Value,
        passkey_wrap: Wrap,
        recovery_wrap: Option<Wrap>,
        verifier: Option<String>,
        now: i64,
    ) -> Result<String> {
        self.registration_finish_clock(id, proof, passkey_wrap, recovery_wrap, verifier, || Ok(now))
            .await
    }

    // HTTP supplies live authority time; library callers keep deterministic clocks.
    /// Commit enrollment using a live clock at the transaction boundary.
    pub(super) async fn registration_finish_clock(
        &self,
        id: &str,
        proof: Value,
        passkey_wrap: Wrap,
        recovery_wrap: Option<Wrap>,
        verifier: Option<String>,
        clock: impl Fn() -> Result<i64>,
    ) -> Result<String> {
        let now = clock()?;
        let mut registration = self
            .pending
            .lock()
            .await
            .registrations
            .remove(id)
            .ok_or(Error::Denied)?;
        let setup_pending = matches!(&registration.authority, Authority::Setup(_));
        if registration.expires <= now {
            return Err(Error::Denied);
        }
        let (key, aaguid) = Self::validated_registration(
            &registration,
            proof,
            &passkey_wrap,
            recovery_wrap.as_ref(),
        )?;
        registration.install_verifier(&self.kdf, verifier).await?;
        // A move may have started or ended since this ceremony began (D478). Its passkey belongs
        // to the RP ID it was made for, and is stored as one of the current address only while
        // that is still the current RP ID. The read guard keeps the move's commit and its new
        // addresses together until this transaction ends.
        let _addresses_settled = self.address_change.read().await;
        let rp_id = registration.rp_id.clone();
        if *self.addresses().rp_id != *rp_id {
            return Err(Error::Conflict);
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        // Sessions this registration ends besides a recovery's: a replaced pending setup
        // account's (#1042). Committed with the transaction below.
        let mut ends = super::SessionEnds::new();
        // Hashing and writer contention can outlive any admission timestamp. Sample
        // again under the writer lock; SQLite also checks the consuming statement.
        let now: i64 = sqlx::query_scalar("SELECT MAX(?,unixepoch())")
            .bind(clock()?)
            .fetch_one(&mut *tx)
            .await?;
        if registration.expires <= now {
            return Err(Error::Denied);
        }
        match &registration.authority {
            Authority::Setup(token) => {
                // The token is not spent here: only the genesis finish spends it, together with
                // making this account the owner (D26 as amended by kayg on 2026-12-12, `setup.rs`).
                let live: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM setup WHERE token_hash=? AND expires>MAX(?,unixepoch()) AND ?>MAX(?,unixepoch()))")
                    .bind(token)
                    .bind(now)
                    .bind(registration.expires)
                    .bind(now)
                    .fetch_one(&mut *tx)
                    .await?;
                if !live {
                    return Err(Error::Denied);
                }
                // A second registration with the live token replaces the pending account, so a
                // retried setup can take the same username again.
                super::setup::purge_setup_pending(&mut tx, &mut ends, now, true).await?;
                let username_exists: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE username=?)")
                        .bind(&registration.username)
                        .fetch_one(&mut *tx)
                        .await?;
                if username_exists {
                    return Err(Error::Conflict);
                }
                // A plain account until the setup finishes: not owner, not admin, no owner
                // defaults. The genesis finish promotes it (`setup::finish_setup_tx`).
                sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name,recovery_version,recovery_wrap_version,joined_at) VALUES (?,?,0,?,?,?,?,?,?)")
                    .bind(&registration.user)
                    .bind(&registration.display_name)
                    .bind(registration.recovery_hash.as_ref().ok_or(Error::Invalid)?)
                    .bind(&registration.username)
                    .bind(&registration.display_name)
                    .bind(super::recovery::RECOVERY_FORMAT)
                    .bind(super::recovery::RECOVERY_FORMAT)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "INSERT INTO setup_pending(singleton,user_id,token_hash) VALUES (1,?,?)",
                )
                .bind(&registration.user)
                .bind(token)
                .execute(&mut *tx)
                .await?;
            }
            Authority::Invite(token) => {
                super::people::redeem(&mut tx, &registration, token, now).await?;
            }
            Authority::Add(session) => {
                // `add_start` spent this session's `passkey.add` tap; the new authenticator may
                // take longer than the tap window, so the finish checks the spend, not freshness.
                action_tap::tap_spent_on_tx(
                    &mut tx,
                    session,
                    &registration.user,
                    &TapAction::AddPasskey,
                    now,
                )
                .await?;
                // Old-address passkeys of an open move do not count (D478): the person makes
                // one for the new address while still holding up to two old ones.
                let count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM passkeys WHERE user_id=? AND rp_id IS NULL",
                )
                .bind(&registration.user)
                .fetch_one(&mut *tx)
                .await?;
                if count >= 2 {
                    return Err(Error::Denied);
                }
            }
            Authority::Recovery(token) => {
                super::recovery::complete(
                    self,
                    &mut tx,
                    &registration.user,
                    token,
                    registration.recovery_hash.as_ref().ok_or(Error::Invalid)?,
                    now,
                    registration.expires,
                )
                .await?;
            }
        }
        if registration.pins {
            passkey_domain::pin_first(&mut tx, &rp_id).await?;
        }
        let user = &registration.user;
        let key_id = store_passkey(&mut tx, user, &key, aaguid.as_deref()).await?;
        put_wrap(&mut tx, user, "passkey", &key_id, &passkey_wrap).await?;
        if let Some(w) = recovery_wrap {
            put_wrap(&mut tx, user, "recovery", "recovery", &w).await?;
        }
        let token = random();
        insert_session(&mut tx, &token, user, "enrollment", now, Some(&key_id)).await?;
        if setup_pending {
            // The pending setup account's session authenticates nothing but the setup ceremony's
            // own routes until the setup finishes (`setup::SETUP_ADDRESS`).
            sqlx::query("UPDATE sessions SET address=? WHERE token_hash=?")
                .bind(super::setup::SETUP_ADDRESS)
                .bind(hash(&token))
                .execute(&mut *tx)
                .await?;
        }
        if matches!(registration.authority, Authority::Recovery(_)) {
            // Only the setup arm purges, so a recovery records no other session ends.
            debug_assert!(
                ends.is_empty(),
                "a recovery registration ended other sessions"
            );
            // The recovery ended every sign-in of the person (`recovery::complete`). This
            // commit publishes that on `revocations` after the commit, under the recovery
            // completion barrier the sockets' teardown waits on (#1042: checked, not a gap).
            self.recovery_changes
                .commit(tx, user, Some(self.revocations.clone()))
                .await?;
            self.sessions_ended();
        } else {
            self.commit_session_ends(tx, ends).await?;
        }
        Ok(token)
    }

    /// Validate proof and envelope shapes before any database mutation, against the verifier
    /// the ceremony started with. Returns the passkey and its AAGUID.
    fn validated_registration(
        registration: &Registration,
        proof: Value,
        passkey_wrap: &Wrap,
        recovery_wrap: Option<&Wrap>,
    ) -> Result<(Passkey, Option<String>)> {
        reject_prf(&proof)?;
        passkey_wrap.validate()?;
        if let Some(w) = recovery_wrap {
            w.validate()?;
        }
        if registration.rotate_recovery != recovery_wrap.is_some() {
            return Err(Error::Invalid);
        }
        let proof: RegisterPublicKeyCredential = serde_json::from_value(proof)?;
        if proof.type_ != "public-key" {
            return Err(Error::Denied);
        }
        let key = registration
            .verifier
            .finish_passkey_registration(&proof, &registration.state)
            .map_err(|_| Error::Webauthn)?;
        // Metadata is projected only from a proof the verifier has already accepted.
        let aaguid = registration_aaguid(&proof)?;
        Ok((key, aaguid))
    }

    /// How many passkeys `user` has for the current address (old-address ones excluded).
    pub(super) async fn current_passkey_count(&self, user: &str) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id=? AND rp_id IS NULL")
                .bind(user)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub(super) async fn passkeys(&self, user: &str) -> Result<Vec<Passkey>> {
        sqlx::query_scalar::<_, String>("SELECT credential FROM passkeys WHERE user_id=?")
            .bind(user)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(|v| serde_json::from_str(&v).map_err(Error::from))
            .collect()
    }

    /// Begin a UV-required login, with no per-action authority.
    pub async fn login_start(&self, user: &str, now: i64) -> Result<Value> {
        self.login_start_for(user, None, now).await
    }

    /// Begin a UV-required login whose tap is also bound to `action` (`action_tap`, D336).
    pub(crate) async fn login_start_for(
        &self,
        user: &str,
        action: Option<&TapAction>,
        now: i64,
    ) -> Result<Value> {
        self.login_start_at(user, action, false, now).await
    }

    /// Begin an identified login. `previous` selects the old passkeys of an open move, used on
    /// the new address through Related Origin Requests (D478); otherwise the current ones.
    pub(crate) async fn login_start_at(
        &self,
        user: &str,
        action: Option<&TapAction>,
        previous: bool,
        now: i64,
    ) -> Result<Value> {
        let action = bound(action)?;
        let (verifier, rp) = self.login_verifier(previous)?;
        // One read binds each allowed credential to its wrapping input. Separate reads
        // could race enrollment/recovery and also add an unnecessary storage round trip.
        let inputs = sqlx::query(
            "SELECT id,credential,prf_input FROM passkeys WHERE user_id=? AND rp_id IS ?",
        )
        .bind(user)
        .bind(rp.as_deref())
        .fetch_all(&self.pool)
        .await?;
        let keys: Vec<Passkey> = inputs
            .iter()
            .map(|row| serde_json::from_str(row.get("credential")).map_err(Error::from))
            .collect::<Result<_>>()?;
        let (options, state) = verifier
            .start_passkey_authentication(&keys)
            .map_err(|_| Error::Denied)?;
        let mut options = serde_json::to_value(options)?;
        // Every passkey stores the input it was made with; there is no older unstored form.
        let evaluations: serde_json::Map<String, Value> = inputs
            .iter()
            .map(|row| {
                // sqlx decodes a NULL column into a String as "", so the input is read as an
                // Option: a row without one is refused instead of offering an empty input.
                let input = row
                    .try_get::<Option<String>, _>("prf_input")?
                    .ok_or(Error::Denied)?;
                Ok((row.get("id"), json!({"first":input})))
            })
            .collect::<Result<_>>()?;
        let first = evaluations.values().next().ok_or(Error::Denied)?;
        let prf = if evaluations.values().all(|input| input == first) {
            json!({"eval":first})
        } else {
            // With an identified allow-list WebAuthn permits credential-specific inputs.
            json!({"evalByCredential":evaluations})
        };
        options["publicKey"]["extensions"] = json!({"prf":prf});
        let id = random();
        let mut pending = self.pending.lock().await;
        prune(&mut pending, now);
        make_room_for_person(&mut pending, user);
        if identified_ceremonies(&pending) >= PENDING_CEREMONIES {
            return Err(Error::Denied);
        }
        let order = pending.start();
        pending.logins.insert(
            id.clone(),
            Login {
                state: LoginState::Identified(state, user.into()),
                expires: now + CEREMONY,
                binding: None,
                action,
                network: None,
                order,
                verifier,
                rp,
            },
        );
        Ok(json!({"ceremony":id,"options":options}))
    }

    /// Start identity-free UV authentication without publishing any credential list.
    pub async fn discoverable_login_start(&self, now: i64) -> Result<Value> {
        self.discoverable_login_start_from(now, None, None).await
    }

    /// Anonymous ceremonies have their own pool, so they can never refuse an
    /// identified ceremony (a signed-in owner's fresh tap or approval), and an
    /// HTTP caller's network holds at most [`ANONYMOUS_CEREMONIES_PER_NETWORK`]
    /// of it (#263, J145 P2-1). A full pool makes room from the network
    /// holding the most (see [`evict_from_heaviest_network`]), so filling it
    /// cannot refuse a sign-in from a network with fewer (#263, J161 P3-1).
    /// When `action` is given, the tap is also bound to that one action
    /// (`action_tap`, D336).
    pub(crate) async fn discoverable_login_start_from(
        &self,
        now: i64,
        source: Option<std::net::IpAddr>,
        action: Option<&TapAction>,
    ) -> Result<Value> {
        self.discoverable_login_start_at(now, source, action, false)
            .await
    }

    /// Like [`Self::discoverable_login_start_from`]; `previous` asks for an old passkey of an
    /// open move through Related Origin Requests (D478). The browser receives the old RP ID.
    pub(crate) async fn discoverable_login_start_at(
        &self,
        now: i64,
        source: Option<std::net::IpAddr>,
        action: Option<&TapAction>,
        previous: bool,
    ) -> Result<Value> {
        let action = bound(action)?;
        let (verifier, rp) = self.login_verifier(previous)?;
        let network = source.map(crate::runtime::browser_network);
        let (options, state) = verifier
            .start_discoverable_authentication()
            .map_err(|_| Error::Webauthn)?;
        let mut options = serde_json::to_value(options)?;
        // A button-triggered ceremony uses the normal browser prompt, not conditional UI.
        options
            .as_object_mut()
            .ok_or(Error::Json)?
            .remove("mediation");
        options["publicKey"]["allowCredentials"] = json!([]);
        options["publicKey"]["extensions"] = json!({"prf":{"eval":{"first":constant_prf_input()}}});
        let id = random();
        let mut pending = self.pending.lock().await;
        prune(&mut pending, now);
        let anonymous = pending
            .logins
            .values()
            .filter(|login| matches!(login.state, LoginState::Discoverable(_)));
        let (total, mine) = anonymous.fold((0, 0), |(total, mine), login| {
            (
                total + 1,
                mine + usize::from(network.is_some() && login.network == network),
            )
        });
        if mine >= ANONYMOUS_CEREMONIES_PER_NETWORK {
            return Err(Error::Throttled);
        }
        if total >= PENDING_CEREMONIES {
            evict_from_heaviest_network(&mut pending, mine)?;
        }
        let order = pending.start();
        pending.logins.insert(
            id.clone(),
            Login {
                state: LoginState::Discoverable(state),
                expires: now + CEREMONY,
                binding: None,
                action,
                network,
                order,
                verifier,
                rp,
            },
        );
        Ok(json!({"ceremony":id,"options":options}))
    }

    /// Validate a signature and counters before issuing a fresh opaque device session.
    pub async fn login_finish(
        &self,
        id: &str,
        proof: Value,
        device: &str,
        now: i64,
    ) -> Result<String> {
        self.finish_login(id, proof, device, now, false).await
    }

    /// HTTP login grants only envelope access until a successful local unwrap is confirmed.
    pub(super) async fn pending_login_finish(
        &self,
        id: &str,
        proof: Value,
        device: &str,
        now: i64,
    ) -> Result<String> {
        self.finish_login(id, proof, device, now, true).await
    }

    /// Checks a sign-in assertion and opens a new session on the primary address
    /// for its person. With `pending_unlock` the session starts locked and lives
    /// only for one ceremony until the local unlock is confirmed.
    async fn finish_login(
        &self,
        id: &str,
        proof: Value,
        device: &str,
        now: i64,
        pending_unlock: bool,
    ) -> Result<String> {
        let VerifiedLogin {
            mut tx,
            user,
            credential,
            action,
            ..
        } = self.verified_login(id, proof, device, now).await?;
        let token = random();
        insert_session(&mut tx, &token, &user, device, now, Some(&credential)).await?;
        if let Some(action) = action {
            // The new session carries the one action this tap was made for (D336).
            sqlx::query(concat!(
                "UPDATE sessions SET tap_action=? WHERE token_hash=? AND ",
                crate::auth::primary_address!()
            ))
            .bind(action)
            .bind(hash(&token))
            .execute(&mut *tx)
            .await?;
        }
        if pending_unlock {
            sqlx::query(concat!(
                "UPDATE sessions SET unlocked=0,expires=? WHERE token_hash=? AND ",
                crate::auth::primary_address!()
            ))
            .bind(now + CEREMONY)
            .bind(hash(&token))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(token)
    }

    /// Verify a sign-in proof without creating a browser session. Reuses exactly the
    /// signed-proof, registered-credential and monotone-counter checks; the caller keeps this
    /// writer transaction until committing its own resulting authority.
    async fn verified_login(
        &self,
        id: &str,
        proof: Value,
        device: &str,
        now: i64,
    ) -> Result<VerifiedLogin> {
        let login = self
            .pending
            .lock()
            .await
            .logins
            .remove(id)
            .ok_or(Error::Denied)?;
        if login.expires <= now || device.is_empty() || device.len() > 128 {
            return Err(Error::Denied);
        }
        reject_prf(&proof)?;
        let proof: PublicKeyCredential = serde_json::from_value(proof)?;
        if proof.type_ != "public-key" {
            return Err(Error::Denied);
        }
        let expires = login.expires;
        let action = login.action.clone();
        let user = match &login.state {
            LoginState::Identified(_, user) => {
                if proof.get_user_unique_id().is_some_and(|handle| {
                    Uuid::parse_str(user).map_or(true, |id| handle != id.as_bytes())
                }) {
                    return Err(Error::Denied);
                }
                user.clone()
            }
            LoginState::Discoverable(_) => login
                .verifier
                .identify_discoverable_authentication(&proof)
                .map_err(|_| Error::Denied)?
                .0
                .to_string(),
        };
        let mut tx = self.pool.begin().await?;
        // A same-value write takes the database writer lock before the checks below.
        sqlx::query("UPDATE users SET recovery_hash=recovery_hash WHERE id=?")
            .bind(&user)
            .execute(&mut *tx)
            .await?;
        // The unsigned handle selects a candidate only. Under the writer lock require
        // this exact credential to belong to that user before verifying its signature.
        // The credential must also belong to the address this ceremony is for (D478): an old
        // passkey never satisfies a current-address ceremony, nor the reverse.
        let row = sqlx::query(
            "SELECT id,credential FROM passkeys WHERE user_id=? AND id=? AND rp_id IS ?",
        )
        .bind(&user)
        .bind(B64.encode(proof.get_credential_id()))
        .bind(login.rp.as_deref())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Denied)?;
        let mut key: Passkey = serde_json::from_str(row.get("credential"))?;
        let verifier = login.verifier;
        let result = match login.state {
            LoginState::Identified(state, _) => {
                verifier.finish_passkey_authentication(&proof, &state)
            }
            LoginState::Discoverable(state) => {
                verifier.finish_discoverable_authentication(&proof, state, &[(&key).into()])
            }
        }
        .map_err(|_| Error::Denied)?;
        // Nonzero counters are monotonic; synced authenticators legitimately use zero.
        // The pinned verifier serializes this private counter under cred.counter; a schema
        // change fails closed here and must pass the stale-counter regression test.
        let previous = serde_json::to_value(&key)?;
        let counter = previous["cred"]["counter"].as_u64().ok_or(Error::Invalid)?;
        if (counter != 0 || result.counter() != 0) && u64::from(result.counter()) <= counter {
            return Err(Error::Denied);
        }
        // A setup that never finished leaves an account that may not sign in or prove anything
        // (D26 as amended by kayg on 2026-12-12); the page says to run the setup command again.
        // Only a proof that verified learns this: a junk assertion for a pending account's
        // credential is refused as any other (JSETUP review P3-1). The transaction drops with
        // the refusal, so the counter is not stored.
        let unfinished: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM setup_pending WHERE user_id=?)")
                .bind(&user)
                .fetch_one(&mut *tx)
                .await?;
        if unfinished {
            return Err(Error::SetupUnfinished);
        }
        key.update_credential(&result).ok_or(Error::Denied)?;
        sqlx::query("UPDATE passkeys SET credential=? WHERE id=?")
            .bind(serde_json::to_string(&key)?)
            .bind(row.get::<String, _>("id"))
            .execute(&mut *tx)
            .await?;
        let credential = row.get("id");
        Ok(VerifiedLogin {
            tx,
            user,
            credential,
            expires,
            action,
        })
    }

    /// Verify a real, single-use passkey proof without creating a browser session.
    /// The result grants no CA or role authority; callers recheck current policy
    /// and the registered credential under their own final writer transaction.
    /// # Errors
    /// Refuses invalid, expired or replayed proofs and stale credential counters.
    pub async fn verify_passkey(
        &self,
        id: &str,
        proof: Value,
        now: i64,
    ) -> Result<super::VerifiedPasskey> {
        self.verify_passkey_clock(id, proof, || {
            let wall = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|time| i64::try_from(time.as_secs()).ok())
                .ok_or(Error::Invalid)?;
            Ok(now.max(wall))
        })
        .await
    }

    // Re-read the clock after awaited writer admission; tests advance this same
    // boundary deterministically instead of waiting for a five-minute ceremony.
    pub(crate) async fn verify_passkey_clock(
        &self,
        id: &str,
        proof: Value,
        clock: impl Fn() -> Result<i64>,
    ) -> Result<super::VerifiedPasskey> {
        let initial = clock()?;
        let VerifiedLogin {
            tx,
            user,
            credential,
            expires,
            // A CA ceremony is started by `ca_administration` with no auth action; any
            // action on a login ceremony is spent only by `login_finish`.
            action: _,
        } = self
            .verified_login(id, proof, "passkey operation", initial)
            .await?;
        let verified_at = clock()?.max(initial);
        if expires <= verified_at {
            return Err(Error::Denied);
        }
        tx.commit().await?;
        Ok(super::VerifiedPasskey {
            user,
            credential,
            verified_at,
            expires,
        })
    }

    /// Enroll the optional second passkey; spends this session's `passkey.add` tap (D336).
    pub async fn add_start(&self, token: &str, now: i64) -> Result<Value> {
        let session = self.session(token, now).await?;
        let mut tx = self.pool.begin().await?;
        require_tap_tx(
            &mut tx,
            &hash(token),
            &session.user_id,
            &TapAction::AddPasskey,
            now,
        )
        .await?;
        tx.commit().await?;
        let identity = sqlx::query("SELECT username,display_name FROM users WHERE id=?")
            .bind(&session.user_id)
            .fetch_one(&self.pool)
            .await?;
        self.registration(
            session.user_id,
            identity.get("username"),
            identity.get("display_name"),
            Authority::Add(hash(token)),
            false,
            now,
        )
        .await
    }
}

impl Auth {
    /// The verifier and stored-passkey address for a new login ceremony. `previous` needs an
    /// open move; it is refused otherwise, so old passkeys stop working when the window ends.
    fn login_verifier(&self, previous: bool) -> Result<(Arc<Webauthn>, Option<Arc<str>>)> {
        let addresses = self.addresses();
        if previous {
            let old = addresses.previous.as_ref().ok_or(Error::Denied)?;
            Ok((old.verifier.clone(), Some(old.rp_id.clone())))
        } else {
            Ok((addresses.verifier.clone(), None))
        }
    }
}

/// Validate a ceremony's action and keep only its digest on the pending login.
fn bound(action: Option<&TapAction>) -> Result<Option<String>> {
    action
        .map(|action| action.validate().map(|()| action_tap::digest(action)))
        .transpose()
}

/// Most ceremonies of each pool (identified and registration; anonymous).
const PENDING_CEREMONIES: usize = 1024;
/// Most pending anonymous ceremonies one enclosing network (IPv6 /48, IPv4
/// /24) may hold. 32 such networks fill the anonymous pool, but a full pool
/// then gives newcomers the slots of the heaviest networks instead of
/// refusing them.
const ANONYMOUS_CEREMONIES_PER_NETWORK: usize = 32;

/// Make room in the full anonymous pool for a caller whose network holds
/// `mine` of it: drop the oldest waiting ceremony of the network holding the
/// most. A ceremony leaves the pool when its finish begins, so every entry
/// here is still waiting for a passkey.
///
/// A person signing in holds one ceremony for a few seconds, so their network
/// loses it only once every flooding network is down to one, which takes
/// about 1024 networks instead of 32. If the caller's network already holds
/// as many as any other, taking from a peer would only trade places, so the
/// caller is throttled (429 and Retry-After), not told its passkey failed.
/// Rejected: refusing at the cap (32 networks lock out every sign-in), and
/// evicting the globally oldest entry (a fast flood would displace a real
/// person's prompt before they tap). The count runs only on this full path.
fn evict_from_heaviest_network(p: &mut Pending, mine: usize) -> Result<()> {
    let mut counts: std::collections::HashMap<Option<std::net::IpAddr>, usize> =
        std::collections::HashMap::new();
    for login in p.logins.values() {
        if matches!(login.state, LoginState::Discoverable(_)) {
            *counts.entry(login.network).or_default() += 1;
        }
    }
    let Some((heaviest, most)) = counts.into_iter().max_by_key(|&(_, count)| count) else {
        return Err(Error::Throttled);
    };
    if most <= mine {
        return Err(Error::Throttled);
    }
    let oldest = p
        .logins
        .iter()
        .filter(|(_, login)| {
            matches!(login.state, LoginState::Discoverable(_)) && login.network == heaviest
        })
        .min_by_key(|(_, login)| login.order)
        .map(|(id, _)| id.clone())
        .ok_or(Error::Throttled)?;
    p.logins.remove(&oldest);
    Ok(())
}

/// Most ceremonies one person holds in each identified pool (registrations
/// with identified logins, and approval ceremonies). It is the innermost
/// source cap for pending approvals (one address or IPv6 /64 in
/// `devices::SOURCE_CAPS`): the number this server already allows for one
/// person retrying a few times. Filling a 1024 pool then takes 205 people.
pub(super) const PER_PERSON_CEREMONIES: usize = 5;

/// Keep `user` under [`PER_PERSON_CEREMONIES`] identified ceremonies by
/// dropping their own oldest, so one session (a page script, a stolen cookie,
/// a limited account) can never spend anybody else's slots, and a person
/// retrying never refuses themself (#263, J161 P3-2). Rejected: refusing the
/// person at their cap, which lets a stolen cookie keep the owner's own taps
/// refused for a whole ceremony lifetime.
fn make_room_for_person(p: &mut Pending, user: &str) {
    let registrations = p
        .registrations
        .iter()
        .filter(|(_, r)| r.user == user)
        .map(|(id, r)| (r.order, id, true));
    let logins = p
        .logins
        .iter()
        .filter(|(_, l)| matches!(&l.state, LoginState::Identified(_, who) if who == user))
        .map(|(id, l)| (l.order, id, false));
    let mut held: Vec<_> = registrations.chain(logins).collect();
    if held.len() < PER_PERSON_CEREMONIES {
        return;
    }
    held.sort_unstable();
    let excess = held.len() + 1 - PER_PERSON_CEREMONIES;
    let evict: Vec<_> = held[..excess]
        .iter()
        .map(|&(_, id, registration)| (id.clone(), registration))
        .collect();
    for (id, registration) in evict {
        if registration {
            p.registrations.remove(&id);
        } else {
            p.logins.remove(&id);
        }
    }
}

/// Registrations plus identified logins: the pool only signed-in people and
/// setup can start ceremonies in.
fn identified_ceremonies(p: &Pending) -> usize {
    p.registrations.len()
        + p.logins
            .values()
            .filter(|login| matches!(login.state, LoginState::Identified(..)))
            .count()
}

pub(super) fn prune(p: &mut Pending, now: i64) {
    p.registrations.retain(|_, r| r.expires > now);
    p.logins.retain(|_, l| l.expires > now);
}
pub(super) fn reject_prf(proof: &Value) -> Result<()> {
    let object = proof.as_object().ok_or(Error::Invalid)?;
    if object.keys().any(|k| {
        !matches!(
            k.as_str(),
            "id" | "rawId" | "type" | "response" | "extensions" | "clientExtensionResults"
        )
    }) {
        return Err(Error::Invalid);
    }
    let response = proof["response"].as_object().ok_or(Error::Invalid)?;
    if response.keys().any(|k| {
        !matches!(
            k.as_str(),
            "clientDataJSON"
                | "attestationObject"
                | "transports"
                | "authenticatorData"
                | "signature"
                | "userHandle"
        )
    }) {
        return Err(Error::Invalid);
    }
    for field in ["extensions", "clientExtensionResults"] {
        if let Some(e) = proof.get(field)
            && e.as_object()
                .ok_or(Error::Invalid)?
                .keys()
                .any(|k| !matches!(k.as_str(), "credProps" | "appid"))
        {
            return Err(Error::Invalid);
        }
    }
    // Finish requests must omit ALL PRF results, including base64-encoded output.
    if proof.get("extensions").and_then(|e| e.get("prf")).is_some()
        || proof
            .get("clientExtensionResults")
            .and_then(|e| e.get("prf"))
            .is_some()
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// Persist the verifier-owned credential and the exact input used to wrap its DEK.
async fn store_passkey(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user: &str,
    key: &Passkey,
    aaguid: Option<&str>,
) -> Result<String> {
    let id = B64.encode(key.cred_id().as_ref());
    sqlx::query("INSERT INTO passkeys(id,user_id,credential,prf_input,aaguid) VALUES (?,?,?,?,?)")
        .bind(&id)
        .bind(user)
        .bind(serde_json::to_string(key)?)
        .bind(constant_prf_input())
        .bind(aaguid)
        .execute(&mut **tx)
        .await?;
    Ok(id)
}

/// Extract only after webauthn-rs accepts the complete registration proof.
/// Passkey in pinned webauthn-rs 0.5.5 discards AAGUID for `none` attestation.
/// Zero values are privacy redaction, not a provider identity. This deliberately
/// reuses the existing CBOR engine instead of implementing another CBOR parser.
pub(super) fn registration_aaguid(proof: &RegisterPublicKeyCredential) -> Result<Option<String>> {
    let value: serde_cbor_2::Value =
        serde_cbor_2::from_slice(proof.response.attestation_object.as_ref())
            .map_err(|_| Error::Invalid)?;
    let serde_cbor_2::Value::Map(fields) = value else {
        return Err(Error::Invalid);
    };
    let Some(serde_cbor_2::Value::Bytes(data)) =
        fields.get(&serde_cbor_2::Value::Text("authData".into()))
    else {
        return Err(Error::Invalid);
    };
    // WebAuthn authData: rpIdHash[32], flags[1], signCount[4], AAGUID[16].
    // The verifier already validated AT, credential ID, COSE key and all lengths.
    if data.get(32).is_none_or(|flags| flags & 0x40 == 0) {
        return Err(Error::Invalid);
    }
    let id =
        Uuid::from_slice(data.get(37..53).ok_or(Error::Invalid)?).map_err(|_| Error::Invalid)?;
    Ok((!id.is_nil()).then(|| id.to_string()))
}

impl Registration {
    // Hash outside the writer lock; mandatory recovery envelopes require a verifier.
    /// Hash the browser's recovery verifier on `kdf` (the server's Argon2 budget). A ceremony that
    /// installs recovery (setup, invite, recovery) needs one; adding a passkey must send none.
    async fn install_verifier(
        &mut self,
        kdf: &super::crypto::KdfBudget,
        verifier: Option<String>,
    ) -> Result<()> {
        match (self.rotate_recovery, verifier) {
            (true, Some(verifier)) => {
                super::crypto::valid_secret(&verifier)?;
                self.recovery_hash = Some(kdf.recovery_hash(verifier).await?);
                Ok(())
            }
            (false, None) => Ok(()),
            _ => Err(Error::Invalid),
        }
    }
}
