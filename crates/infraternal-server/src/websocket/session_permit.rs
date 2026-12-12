//! `session.permit`: the coordinator allows a signed-in person's client to open or
//! attach a terminal directly on a node [D10 amended, D416], #580.
//!
//! The contract is contracts/node-service.md §5. The checks are those of a
//! terminal open has always had (ownership, upgrade admission, a fresh login
//! grant, the preferred account); only the bytes then go around the server.
//! The same checks serve the browser mesh lease ([`browser_terminal`]), which is
//! now the only way a browser opens a terminal (#893, D422 as amended).
//!
//! It runs on the signed-in browser socket only. API keys cannot open terminals,
//! so they cannot ask either.

use super::{WebSocketState, owns_remote_host, session_gone, session_host_id, unix_seconds};
use crate::embedded::AgentError;
use infraternal_plugin_api::admission::OpenRefusal;
use infraternal_plugin_api::login_access::LoginGrant;
use infraternal_plugin_remote::{
    node_permission::{Grant, MAX_LIFETIME, MAX_STREAM, Permission, Scope, Subject},
    node_transport,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

/// What the client asks for.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    /// The machine to reach.
    host_id: Uuid,
    /// The terminal to attach; absent or null asks for a new shell.
    #[serde(default)]
    session_id: Option<Uuid>,
    /// The client's Ed25519 public key, 64 hexadecimal characters.
    client_key: String,
}

/// The one refusal a person may see; it does not say which check failed.
const fn unavailable() -> AgentError {
    AgentError::OpenRefused(OpenRefusal::Unavailable)
}

/// Why [`terminal_grant`] or [`browser_terminal`] refused a terminal.
///
/// The browser mesh lease tells its caller which of these it was (#893, D422 as amended),
/// so a window can show "session ended" or "access can't be confirmed" instead of retrying
/// forever. `session.permit` answers exactly as before: [`From`] turns each one into the
/// [`AgentError`] it always gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GrantRefusal {
    /// The terminal to attach has ended, or this person never had it. Both look the same
    /// from outside, so nobody learns about another person's session.
    SessionGone,
    /// The terminal to attach has no recorded account (it started before accounts were
    /// recorded), and the person's rules reach only named accounts.
    AccountUnconfirmed,
    /// The person's rules do not allow the account, or give no login at all.
    Permission,
    /// Any other refusal, as `session.permit` reports it.
    Other(AgentError),
}

impl From<AgentError> for GrantRefusal {
    fn from(error: AgentError) -> Self {
        Self::Other(error)
    }
}

impl From<GrantRefusal> for AgentError {
    /// The answer `session.permit` has always given for each refusal.
    fn from(refusal: GrantRefusal) -> Self {
        match refusal {
            GrantRefusal::SessionGone => unavailable(),
            GrantRefusal::AccountUnconfirmed | GrantRefusal::Permission => {
                AgentError::OpenRefused(OpenRefusal::Permission)
            }
            GrantRefusal::Other(error) => error,
        }
    }
}

/// Who learns the account a new shell with no named account runs as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NewShellAccount {
    /// Only an any-account grant opens a shell with no named account (`session.permit`
    /// today): the coordinator could not otherwise record the account it runs as.
    NeedsAnyAccount,
    /// The device resolves the account, checks it against the person's rules itself and
    /// reports it before anything is recorded (the browser mesh lease, #893 plan r5 §1).
    DeviceReports,
}

/// Read exactly 32 bytes of hexadecimal text.
fn client_key(text: &str) -> Option<[u8; 32]> {
    let mut key = [0; 32];
    (text.len() == 64 && base16ct::mixed::decode(text.as_bytes(), &mut key).is_ok()).then_some(key)
}

/// Check the request as a terminal open would be checked, record a new session,
/// and answer with the signed permission and where to present it.
///
/// The caller holds the socket's sign-in authority for the whole call.
///
/// # Errors
/// Refuses a malformed request, and answers every other failed check with the
/// ordinary unavailable refusal.
pub(super) async fn permit(
    state: &WebSocketState,
    user: &str,
    token: &str,
    input: &[u8],
) -> Result<Vec<u8>, AgentError> {
    // Off until the permit's signature and the node listener's TLS meet D434
    // (post-quantum by default); see `infraternal_plugin_api::direct_lane_enabled`.
    if !infraternal_plugin_api::direct_lane_enabled() {
        return Err(unavailable());
    }
    let invalid = || AgentError::OpenRefused(OpenRefusal::Invalid);
    let request: Request = serde_json::from_slice(input).map_err(|_| invalid())?;
    let key = client_key(&request.client_key).ok_or_else(invalid)?;
    let person = Uuid::parse_str(user).map_err(|_| invalid())?;
    let host = request.host_id;
    // Ownership first, as on the server path: nobody learns about another
    // person's machine.
    // D421: who added the machine no longer decides who may use it. This check
    // stays only until the access-rules slice replaces it; add no other check on
    // `owner_id` here.
    owns_remote_host(state, user, host)
        .await
        .map_err(|()| unavailable())?;
    // The node's listener needs the mesh, which needs a root infraternal agent.
    let rootful: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM remote_hosts WHERE id=? AND mode='rootful' AND revoked_at IS NULL)",
    )
    .bind(host.as_bytes().as_slice())
    .fetch_one(&state.pool)
    .await
    .map_err(|_| unavailable())?;
    if !rootful {
        return Err(unavailable());
    }
    let mesh = infraternal_plugin_mesh::store::Store::new(state.pool.clone());
    let node = mesh
        .node_for_host(&host.to_string())
        .await
        .ok_or_else(unavailable)?;
    let addresses = mesh
        .config(node)
        .await
        .map_err(|_| unavailable())?
        .addresses;
    // Held until the new session is recorded, so a root upgrade cannot start in
    // between (D393).
    let _admission = state
        .remote_hosts
        .admit_terminal_open(host)
        .map_err(|refused| {
            AgentError::OpenRefused(match refused {
                crate::remote_runtime::AdmissionRefused::Upgrading => OpenRefusal::HostUpgrading,
                crate::remote_runtime::AdmissionRefused::Unavailable => OpenRefusal::Unavailable,
            })
        })?;
    // The committed rule revision, read before the grant: the permission is
    // recorded only if the rules did not change in between, so a rule commit is
    // never missed by the engine that cuts sessions the rules no longer allow.
    let revision = state
        .remote_hosts
        .grant_keys()
        .ends()
        .revision()
        .await
        .map_err(|_| unavailable())?;
    let hash = crate::auth::hash(token);
    let (login, shell_account, grant) = terminal_grant(
        state,
        user,
        &hash,
        host,
        request.session_id,
        NewShellAccount::NeedsAnyAccount,
    )
    .await?;
    let session = grant.terminal_session().ok_or_else(unavailable)?;
    let now = unix_seconds().map_err(|()| unavailable())?;
    // A permission never outlives the sign-in session that asked for it.
    // A removed person's sign-in is gone already; the join makes that explicit.
    let signed_in_until: i64 = sqlx::query_scalar(
        concat!("SELECT s.expires FROM sessions s JOIN users u ON u.id=s.user_id \
         WHERE s.token_hash=? AND s.user_id=? AND s.unlocked=1 AND s.expires>? AND u.removed_at IS NULL AND ", crate::auth::primary_address!("s")),
    )
    .bind(&hash)
    .bind(user)
    .bind(now)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(unavailable)?;
    let issued_at = u64::try_from(now).map_err(|_| unavailable())?;
    let expires_at = u64::try_from(signed_in_until)
        .map_err(|_| unavailable())?
        .min(issued_at.saturating_add(MAX_LIFETIME));
    // How long a connection admitted on it may run: seven days, but never past
    // the sign-in's current end (`sessions.expires`, which slides while the
    // person is active) or, once signed, the grant key certificate's end.
    let stream_until = u64::try_from(signed_in_until)
        .map_err(|_| unavailable())?
        .min(issued_at.saturating_add(MAX_STREAM));
    let opens = matches!(grant, Grant::TerminalOpen { .. });
    let sign_in = crate::node_sign_in::sign_in_id(&hash);
    // Recorded and signed in one transaction, so a permission that exists is
    // always on record under its generation, a failed signature records nothing
    // and leaves an older permission's row alone, and a full record refuses the
    // permission instead of dropping a row.
    let ends = state.remote_hosts.grant_keys().ends();
    let signed = ends
        .issue(
            &crate::node_sign_in::Authorization {
                sign_in,
                session,
                host,
                person: user,
                session_hash: &hash,
                account: shell_account.as_deref(),
                grant: &login,
                opens,
                stream_until,
            },
            revision,
            issued_at,
            |generation| {
                state.remote_hosts.grant_keys().sign(
                    Permission::new(
                        Subject::Person(person),
                        host,
                        grant,
                        vec![Scope::Read, Scope::Write],
                        key,
                        issued_at,
                        expires_at,
                    )
                    .under_sign_in(sign_in)
                    .at_generation(generation)
                    .with_stream_until(stream_until),
                )
            },
        )
        .await
        .map_err(|_| unavailable())?;
    let roots = signed
        .roots
        .iter()
        .map(|root| {
            root.to_der()
                .map(|der| format!("{:x}", base16ct::HexDisplay(&der)))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| unavailable())?;
    if opens {
        // Recorded before the node creates it, so the server path can attach to
        // it too. It is listed once the node's census reports its shell.
        record_open(state, user, &hash, session, host, now).await?;
    }
    let response = serde_json::to_vec(&json!({
        "session_id": session,
        "permission": format!("{:x}", base16ct::HexDisplay(&signed.bytes)),
        "expires_at": signed.expires_at,
        "node": {
            "host_id": host,
            "addresses": [
                std::net::IpAddr::V4(addresses.ipv4),
                std::net::IpAddr::V6(addresses.ipv6),
            ],
            "port": node_transport::PORT,
            "roots": roots,
        },
    }))
    .map_err(|_| AgentError::Unavailable)?;
    ends.audit_admission(
        sign_in,
        session,
        host,
        signed.generation,
        opens,
        crate::node_sign_in::unix_now(),
    )
    .await
    .map_err(|_| unavailable())?;
    Ok(response)
}

/// The checks a terminal open or attach on `host` gets after ownership and upgrade admission,
/// shared by `session.permit` and the browser mesh lease (`crate::browser_mesh`, #580): a fresh
/// login grant, then for an attach the session's owner, liveness and account, or for a new
/// shell the preferred account. Returns the login grant, the account the shell runs as, and the
/// grant (a new session id for an open). `new_shell` says what happens when a new shell has no
/// named account and the rules are not any-account.
///
/// # Errors
/// Answers every failed check with a [`GrantRefusal`].
pub(super) async fn terminal_grant(
    state: &WebSocketState,
    user: &str,
    token_hash: &str,
    host: Uuid,
    session_id: Option<Uuid>,
    new_shell: NewShellAccount,
) -> Result<(LoginGrant, Option<String>, Grant), GrantRefusal> {
    // Login access (D235 Q14), fresh for every permission: a person who lost
    // it gets no new one.
    let login = crate::login_access::grant(&state.pool, user, Some(host))
        .await
        .map_err(|_| unavailable())?;
    if login == LoginGrant::default() {
        return Err(GrantRefusal::Permission);
    }
    // The account the terminal runs as, once it is known (`None`: the node's default).
    let mut shell_account: Option<String> = None;
    let grant = if let Some(session) = session_id {
        let id = session.into_bytes();
        // No row for this person, or a row that ended: the session is gone. A row whose
        // device is not yet known (the census has not reported a fresh shell) or is another
        // device, and a failed read, are only unavailable, so the caller may ask again.
        match session_host_id(&state.pool, user, &id).await {
            Ok(None) => return Err(GrantRefusal::SessionGone),
            Ok(Some(Some(found))) if found == host => {}
            _ => return Err(unavailable().into()),
        }
        match session_gone(&state.pool, user, &id).await {
            Ok(false) => {}
            Ok(true) => return Err(GrantRefusal::SessionGone),
            Err(()) => return Err(unavailable().into()),
        }
        // An attach runs as the account the shell already runs as, and the person's
        // rules must allow that account now. A shell with no recorded account (or
        // the node's default one, the host's execution account) is not known to be
        // any account the person may use, so it needs any-account: unknown fails
        // closed.
        let recorded = state
            .remote_hosts
            .grant_keys()
            .ends()
            .shell_account(session)
            .await
            .map_err(|()| unavailable())?
            .flatten();
        if !crate::node_sign_in::allows_account(&login, recorded.as_deref()) {
            return Err(if recorded.is_none() {
                GrantRefusal::AccountUnconfirmed
            } else {
                GrantRefusal::Permission
            });
        }
        shell_account = recorded;
        Grant::TerminalAttach { session }
    } else {
        #[cfg(feature = "ssh")]
        let account = crate::preferred_accounts::resolve(&state.pool, user, token_hash, Some(host))
            .await
            .map_err(|_| unavailable())?;
        // Without ssh there are no preferred accounts, so the sign-in's hash goes unused.
        #[cfg(not(feature = "ssh"))]
        let account = {
            let _ = token_hash;
            None
        };
        // A new shell with no named account runs as the node's execution account,
        // whose name only the node knows. The coordinator's record must hold the
        // account the shell really runs as, or a later rule that still allows that
        // account could cut it (an unknown account needs any-account). Until a
        // trusted report from the node binds the resolved account to the
        // generation, a direct open without a known account is therefore asked of
        // the server route, which records the node's reported account; only an
        // any-account grant, which allows every account, opens it directly. The browser
        // mesh lease has that trusted report: the device resolves the account, checks it,
        // and names it before the coordinator records anything (#893).
        if account.is_none() && !login.any_account && new_shell == NewShellAccount::NeedsAnyAccount
        {
            return Err(unavailable().into());
        }
        shell_account.clone_from(&account);
        Grant::TerminalOpen {
            session: Uuid::new_v4(),
            account,
            login: login.clone(),
        }
    };
    Ok((login, shell_account, grant))
}

/// Record a new shell, so a later attach is checked against its row and the inventory lists
/// it once the node's census reports it. `session.permit` records before the node creates the
/// shell; the browser mesh lease records after (`record_browser_open`).
///
/// # Errors
/// Refuses when the record cannot be written.
pub(super) async fn record_open(
    state: &WebSocketState,
    user: &str,
    token_hash: &str,
    session: Uuid,
    host: Uuid,
    now: i64,
) -> Result<(), AgentError> {
    let recorded = crate::terminal_session_record::record(
        &state.auth,
        &state.pool,
        crate::terminal_session_record::NewSession {
            session_id: session.into_bytes(),
            user_id: user,
            host: Some(host.as_bytes().to_vec()),
            session_token_hash: token_hash,
            now,
        },
    )
    .await;
    if !recorded {
        return Err(unavailable());
    }
    state.sessions_changed();
    // A quiet host's observer is asleep: wake it to arm this row's deadline.
    crate::terminal_remote_gone::reserved();
    Ok(())
}

/// What a browser mesh lease grants one browser on one host (`crate::browser_mesh`, #580),
/// once [`browser_terminal`] has checked it. It holds the device's upgrade admission until it
/// is dropped, so a root upgrade cannot start between the checks and the record (D393).
pub(crate) struct BrowserTerminal {
    /// The signed-in person.
    pub(crate) person: Uuid,
    /// The one session the link may open (a new id the coordinator chose) or attach (an
    /// existing one).
    pub(crate) session: Uuid,
    /// The account the shell runs as, when the coordinator knows it: the recorded one for an
    /// attach, the person's preferred one for a new shell. `None` for a new shell means the
    /// device resolves it and reports it back.
    pub(crate) account: Option<String>,
    /// The person's login access on the device, checked again by the device.
    pub(crate) login: LoginGrant,
    /// Whether the link opens a new shell rather than attaching an existing one.
    pub(crate) opens: bool,
    /// The device the checks were made for.
    host: Uuid,
    /// Whether, when it was checked, the device still owed this person's one-time login
    /// restore (a new, passkey-approved system enrollment). Only a hint that saves a lock
    /// and a read on every other lease: [`BrowserTerminal::spend_login_restore`] reads the
    /// flag again under the device's restore lock before it spends anything. It must stay
    /// the owner's own: today `owns_remote_host` admits only the owner, so it is. When access
    /// rules let other people open shells (D421), a non-owner's hint must read false, or the
    /// owner-bound restore would refuse that person's every new shell.
    restore_pending: bool,
    /// Held until the lease is answered (D393). Its restore lock also makes two leases that
    /// race to spend the same restore spend it once.
    admission: crate::remote_runtime::TerminalOpenGuard,
}

impl BrowserTerminal {
    /// Spend the device's pending one-time login restore before a new shell opens there.
    ///
    /// The server-side terminal open used to do this; since D422 and D491 the browser mesh
    /// lease is the only open, so without this a new enrollment's restore would stay pending
    /// for good (#893). Only a lease that opens a new shell spends it: an attach never did.
    /// The restore goes to `agent`, the device's infraternal agent on its authenticated leg
    /// B, for the person and device this check was made for, never ones the caller names.
    /// The flag is cleared only after the device answers that it restored the login (see
    /// `TerminalOpenGuard::restore_approved_login`), and the device's restore lock makes
    /// concurrent leases spend it once. The restore runs to completion even when the browser
    /// goes away mid-call, so a dropped lease cannot leave a confirmed restore owed.
    ///
    /// # Errors
    /// The same "unavailable" refusal as every other failed check, so a refusal never says
    /// whether a restore was pending.
    pub(crate) async fn spend_login_restore(
        &self,
        state: &WebSocketState,
        agent: &crate::embedded::EmbeddedAgent,
    ) -> Result<(), AgentError> {
        if !self.opens || !self.restore_pending {
            return Ok(());
        }
        self.admission
            .restore_approved_login_to_completion(&state.pool, self.host, self.person, agent)
            .await
            .map_err(|_| unavailable())
    }
}

/// Check a browser mesh terminal as a terminal open has always been checked: ownership,
/// upgrade admission, a fresh login grant, the account, and an unlocked sign-in. Nothing is
/// recorded here: a new shell is recorded by [`record_browser_open`] only after its device
/// opened it (#893 plan r5 §1). No permission is signed: the coordinator hands the grant to
/// the device over its authenticated leg B, so there is no classical-only signature on this
/// path (D434).
///
/// The caller holds the browser's sign-in authority for the whole call. `token_hash` is the
/// sign-in's hash (`crate::auth::hash` of its cookie), not the cookie: a terminal opened through
/// the browser extension is checked against the web session that approved the extension, whose
/// cookie the server never keeps.
///
/// # Errors
/// Answers every failed check with a [`GrantRefusal`].
pub(crate) async fn browser_terminal(
    state: &WebSocketState,
    user: &str,
    token_hash: &str,
    host: Uuid,
    session_id: Option<Uuid>,
) -> Result<BrowserTerminal, GrantRefusal> {
    let person =
        Uuid::parse_str(user).map_err(|_| AgentError::OpenRefused(OpenRefusal::Invalid))?;
    let restore_pending = owns_remote_host(state, user, host)
        .await
        .map_err(|()| unavailable())?;
    let admission = state
        .remote_hosts
        .admit_terminal_open(host)
        .map_err(|refused| {
            AgentError::OpenRefused(match refused {
                crate::remote_runtime::AdmissionRefused::Upgrading => OpenRefusal::HostUpgrading,
                crate::remote_runtime::AdmissionRefused::Unavailable => OpenRefusal::Unavailable,
            })
        })?;
    let (login, account, grant) = terminal_grant(
        state,
        user,
        token_hash,
        host,
        session_id,
        NewShellAccount::DeviceReports,
    )
    .await?;
    let session = grant.terminal_session().ok_or_else(unavailable)?;
    let now = unix_seconds().map_err(|()| unavailable())?;
    // A browser link needs the same unlocked, live sign-in a permission does.
    // An old address's session during a move is not a sign-in (D478).
    let signed_in: bool = sqlx::query_scalar(concat!(
        "SELECT EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id \
         WHERE s.token_hash=? AND s.user_id=? AND s.unlocked=1 AND s.expires>? AND u.removed_at IS NULL AND ",
        crate::auth::primary_address!("s"),
        ")",
    ))
    .bind(token_hash)
    .bind(user)
    .bind(now)
    .fetch_one(&state.pool)
    .await
    .map_err(|_| unavailable())?;
    if !signed_in {
        return Err(unavailable().into());
    }
    Ok(BrowserTerminal {
        person,
        session,
        account,
        login,
        opens: matches!(grant, Grant::TerminalOpen { .. }),
        host,
        restore_pending,
        admission,
    })
}

/// Record a new shell that its device has opened, as the account the device reported
/// (`resolved`), while `terminal` still holds the upgrade admission (#893 plan r5 §1).
///
/// The coordinator checks the account again first: the person's rules must allow it, and
/// when the person asked for a named account the device must have opened exactly that one.
/// The account goes on record (`note_shell`) so a later attach or wake is checked against it,
/// then the session row is written (`record_open`). The caller ends the shell on its device
/// when this fails, so a refused shell never outlives the lease.
///
/// # Errors
/// [`GrantRefusal::Permission`] for an account the rules do not allow, or one other than the
/// one asked for; [`GrantRefusal::Other`] when the record cannot be written.
pub(crate) async fn record_browser_open(
    state: &WebSocketState,
    user: &str,
    token_hash: &str,
    host: Uuid,
    terminal: &BrowserTerminal,
    resolved: &str,
) -> Result<(), GrantRefusal> {
    if !crate::node_sign_in::allows_account(&terminal.login, Some(resolved))
        || terminal
            .account
            .as_deref()
            .is_some_and(|asked| asked != resolved)
    {
        return Err(GrantRefusal::Permission);
    }
    let now = unix_seconds().map_err(|()| unavailable())?;
    state
        .remote_hosts
        .grant_keys()
        .ends()
        .note_shell(
            terminal.session,
            host,
            user,
            Some(resolved),
            u64::try_from(now).unwrap_or(0),
        )
        .await;
    record_open(state, user, token_hash, terminal.session, host, now).await?;
    Ok(())
}

/// Tests of `session.permit`.
#[cfg(test)]
#[path = "session_permit_tests.rs"]
mod tests;
