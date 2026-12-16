//! The terminal service of the node listener: a new shell or an existing one, for
//! a client connected directly to this node [D10 amended, D416], #580.
//!
//! The contract is contracts/node-service.md §4. [`crate::node_service`] has
//! already checked the permission, the proof and the person's login refusal.
//! This handler opens the shell through the server path's own ordered login
//! admission and then serves the connection with the ordinary terminal relay, so
//! resume, flow control, repaint and ending behave as on the server path. It
//! makes no call to the coordinator.

use crate::{
    daemon::{self, Viewer},
    node_service::{Admitted, Handler, Served},
    reply_arbiter::DirectViewer,
    sessions,
};
use infraternal_plugin_api::{
    admission::{NodeContext, OpenRefusal},
    login_access::LoginGrant,
};
use infraternal_plugin_remote::node_permission::{Grant, Scope, Subject};
use infraternal_protocol::Frame;
use openssl::sha::Sha256;
use serde::Deserialize;
use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};
use tokio::sync::OnceCell;
use uuid::Uuid;

/// Domain separation for the shim writer identity of a direct attachment.
const WRITER_DOMAIN: &[u8] = b"infraternal.session-writer.v1\0";

/// What a terminal client asks for: the size of a new shell.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Size {
    cols: u16,
    rows: u16,
}

/// One `terminal_open` permission's shell: filled once it exists, forgotten when
/// the permission has expired.
struct Opening {
    done: Arc<OnceCell<()>>,
    expires_at: u64,
}

/// The stages of one new shell, in the order an open passes them. A caller that gives up on a
/// slow open (the browser path's `OPEN_BOUND`) logs the stage the open had reached, so a load
/// stall reads apart from a real resource failure (#1096, #562).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpenStage {
    /// The host checks: an ended shell never reopens, component admission, the account exists.
    Admission,
    /// Finding the login backend (the service manager probe) the shell starts under.
    LoginBackend,
    /// Starting the login and the shim, until the shim answers its launcher.
    Spawn,
    /// Reading the new shim's identity back for the census (`crate::browser_peers` only).
    ReadBack,
}

impl OpenStage {
    /// The stage's name in a log line. It names a step of this device's own code and nothing
    /// the client sent.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Admission => "admission",
            Self::LoginBackend => "login backend",
            Self::Spawn => "spawn",
            Self::ReadBack => "read back",
        }
    }
}

/// How far one new shell got, and since when: written by the open as it passes each
/// [`OpenStage`], read by the caller that bounds it. Starts at [`OpenStage::Admission`].
///
/// A plain mutex: it is written three or four times per open and read at most once, never
/// held across an await.
pub(crate) struct OpenProgress(Mutex<(OpenStage, tokio::time::Instant)>);

impl OpenProgress {
    /// A new open, at [`OpenStage::Admission`] from now.
    pub(crate) fn new() -> Self {
        Self(Mutex::new((
            OpenStage::Admission,
            tokio::time::Instant::now(),
        )))
    }

    /// Record that the open has reached `stage`, now.
    pub(crate) fn reach(&self, stage: OpenStage) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) =
            (stage, tokio::time::Instant::now());
    }

    /// The stage the open last reached and when it reached it.
    pub(crate) fn stage(&self) -> (OpenStage, tokio::time::Instant) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The terminal handler; one per infraternal agent process.
pub struct Terminals {
    state: PathBuf,
    executable: PathBuf,
    /// The host's component admission, which every terminal open passes.
    plugins: Option<crate::plugin_control::Registry>,
    /// Opens in progress or done, so a repeated admission gives the same shell.
    opening: Mutex<HashMap<Uuid, Opening>>,
    /// The login backend detection every open here shares. A browser link's opens share the
    /// cell its channel loop already warmed ([`Terminals::with_manager`]), so the first
    /// private-path shell does not probe the manager again (#893).
    manager: Arc<OnceCell<crate::sessions::Manager>>,
    /// Tests count the opens that reached shell creation.
    #[cfg(test)]
    attempted_opens: std::sync::atomic::AtomicUsize,
}

/// The shim writer identity of `client_key`'s attachment to `session`.
///
/// It is odd, and the server only ever assigns even identities (wire.md §5), so
/// a direct writer never takes over a server path writer's input cursor. It
/// depends only on the key and the session, so a reconnect resumes the same
/// cursor on any node build, with nothing stored.
#[must_use]
pub fn writer_id(client_key: &[u8; 32], session: Uuid) -> u32 {
    let mut digest = Sha256::new();
    digest.update(WRITER_DOMAIN);
    digest.update(client_key);
    digest.update(session.as_bytes());
    let digest = digest.finish();
    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) | 1
}

/// A fixed refusal that is also logged: it carries nothing the client sent.
fn refused(reason: &'static str) -> io::Error {
    infraternal_plugin_api::log_line!("Direct terminal refused: {reason}");
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

/// A shell that is not here: the session has no socket, or it has ended. Its kind is
/// `NotFound`, so a browser mesh link can tell "this session is gone" apart from a passing
/// failure (#893). Logged like [`refused`]; it carries nothing the client sent.
fn gone(reason: &'static str) -> io::Error {
    infraternal_plugin_api::log_line!("Direct terminal refused: {reason}");
    io::Error::new(io::ErrorKind::NotFound, reason)
}

/// This device's component admission refused a new shell, with its reason kept inside the
/// `io::Error`, so a browser mesh open can report it (for example "host memory low") instead
/// of a bare permission error. Read it back with [`admission_refusal`].
#[derive(Debug)]
struct AdmissionRefused(OpenRefusal);

impl std::fmt::Display for AdmissionRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("this device refused a new terminal")
    }
}

impl std::error::Error for AdmissionRefused {}

/// The component admission refusal inside `error`, when that is why a shell did not open.
pub(crate) fn admission_refusal(error: &io::Error) -> Option<OpenRefusal> {
    error
        .get_ref()?
        .downcast_ref::<AdmissionRefused>()
        .map(|inner| inner.0)
}

/// Whether the shell at `socket` has already ended on this host.
fn ended(socket: &Path) -> io::Result<bool> {
    Ok(infraternal_shim::ended::read(socket)?.is_some())
}

impl Terminals {
    /// A handler that keeps sessions under `state` and starts shims from the
    /// `executable` image.
    #[must_use]
    pub fn new(state: PathBuf, executable: PathBuf) -> Self {
        Self {
            state,
            executable,
            plugins: None,
            opening: Mutex::default(),
            manager: Arc::default(),
            #[cfg(test)]
            attempted_opens: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Pass every new shell through this host's component admission.
    #[must_use]
    pub(crate) fn with_plugins(mut self, plugins: crate::plugin_control::Registry) -> Self {
        self.plugins = Some(plugins);
        self
    }

    /// Share `manager`, a login backend detection cell already in use (normally warmed by the
    /// channel loop), instead of detecting the backend again on the first open.
    #[must_use]
    pub(crate) fn with_manager(mut self, manager: Arc<OnceCell<crate::sessions::Manager>>) -> Self {
        self.manager = manager;
        self
    }

    /// The cell that serialises opens of `session` until `expires_at`.
    fn opening(&self, session: Uuid, expires_at: u64, now: u64) -> Arc<OnceCell<()>> {
        let mut opening = self.opening.lock().unwrap_or_else(PoisonError::into_inner);
        // Bounded by the permissions that can still be presented.
        opening.retain(|_, entry| {
            entry
                .expires_at
                .saturating_add(infraternal_plugin_remote::node_permission::CLOCK_SKEW)
                > now
        });
        Arc::clone(
            &opening
                .entry(session)
                .or_insert_with(|| Opening {
                    done: Arc::default(),
                    expires_at,
                })
                .done,
        )
    }

    /// Open the shell a `terminal_open` permission names, or find it already
    /// open. A shell that ended is never opened again under the same id.
    ///
    /// The open marks each [`OpenStage`] it reaches on `progress`. It starts at
    /// [`OpenStage::Admission`], which also covers waiting for another open of the same session.
    async fn open(
        &self,
        expires_at: u64,
        person: Uuid,
        session: Uuid,
        account: Option<String>,
        login: LoginGrant,
        size: Size,
        progress: &OpenProgress,
    ) -> io::Result<()> {
        #[cfg(test)]
        self.attempted_opens
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let socket = sessions::rendezvous(&self.state, session.into_bytes());
        let cell = self.opening(session, expires_at, crate::node_service::now());
        cell.get_or_try_init(|| async {
            if ended(&socket)? {
                return Err(refused("the session has ended"));
            }
            // A live shim: a lost reply, or this agent restarted since.
            if socket.try_exists()? {
                return Ok(());
            }
            if let Some(plugins) = &self.plugins {
                let session_count =
                    std::fs::read_dir(infraternal_shim::runtime_dir::session_dir(&self.state))?
                        .filter_map(Result::ok)
                        .filter(|entry| entry.path().extension().is_some_and(|kind| kind == "sock"))
                        .count();
                plugins
                    .admit(
                        "terminal.open",
                        NodeContext {
                            session_count,
                            background_session_count: 0,
                        },
                    )
                    .await
                    .map_err(|refusal| {
                        infraternal_plugin_api::log_line!(
                            "Direct terminal refused: this device refused a new terminal"
                        );
                        io::Error::new(io::ErrorKind::PermissionDenied, AdmissionRefused(refusal))
                    })?;
            }
            // The coordinator recorded this account as the one the shell runs as, and
            // authorizes later attaches against it. A host that does not have the
            // account would fall back to root, a different account than recorded, so
            // a direct open refuses instead.
            if let Some(name) = &account
                && crate::logins::account_uid(name).is_none()
            {
                return Err(refused("this host has no such account"));
            }
            daemon::open_direct_shell(
                &self.executable,
                &self.state,
                &self.manager,
                person,
                account,
                login,
                session,
                size.cols,
                size.rows,
                progress,
            )
            .await
            .inspect_err(|error| {
                infraternal_plugin_api::log_line!(
                    "Direct terminal open failed: {:?}",
                    error.kind()
                );
            })
        })
        .await?;
        if ended(&socket)? {
            return Err(refused("the session has ended"));
        }
        Ok(())
    }

    /// Open the one new shell a browser mesh link's grant names, or find it already open
    /// (`crate::browser_peers`). The coordinator checked ownership, upgrade admission, the login
    /// grant and the account when it opened the link, exactly as for a `terminal_open`
    /// permission; this passes the same host checks (component admission, the account exists,
    /// an ended shell never reopens).
    ///
    /// The open marks each [`OpenStage`] it reaches on `progress`, so the browser path can say
    /// where an open it gave up on had got to (#1096).
    ///
    /// # Errors
    /// Refuses as a direct open does.
    #[cfg(feature = "remote")]
    pub(crate) async fn open_for_browser(
        &self,
        person: Uuid,
        session: Uuid,
        account: Option<String>,
        login: LoginGrant,
        cols: u16,
        rows: u16,
        progress: &OpenProgress,
    ) -> io::Result<()> {
        // The opening cell lives as long as a permission would: the link exists only while the
        // coordinator keeps it, so the longest permission lifetime bounds the entry.
        let expires_at = crate::node_service::now()
            .saturating_add(infraternal_plugin_remote::node_permission::MAX_LIFETIME);
        self.open(
            expires_at,
            person,
            session,
            account,
            login,
            Size { cols, rows },
            progress,
        )
        .await
    }

    /// Check an attach-only browser mesh grant (`crate::browser_peers`): the shell of `session`
    /// must already run here and not have ended, as for a signed `TerminalAttach` permission.
    /// It never starts a shell.
    ///
    /// # Errors
    /// Refuses as a direct attach does.
    #[cfg(feature = "remote")]
    pub(crate) fn attach_for_browser(&self, session: Uuid) -> io::Result<()> {
        self.require_live(session)
    }

    /// Refuse unless the shell of `session` is running on this host and has not ended.
    ///
    /// # Errors
    /// `NotFound` when the session has no socket or has ended (it is gone for good); any other
    /// kind is a failure to look, which may pass (#893).
    fn require_live(&self, session: Uuid) -> io::Result<()> {
        let socket = sessions::rendezvous(&self.state, session.into_bytes());
        if !socket.try_exists()? {
            return Err(gone("there is no such terminal on this host"));
        }
        if ended(&socket)? {
            return Err(gone("the session has ended"));
        }
        Ok(())
    }

    /// Serve one admitted terminal connection until it detaches.
    async fn run(&self, admitted: Admitted) -> io::Result<()> {
        let Subject::Person(person) = admitted.permission.subject else {
            return Err(refused("terminals admit people only"));
        };
        if !admitted.permission.allows(Scope::Read) {
            return Err(refused("the permission does not allow viewing"));
        }
        // Everything that spends authority (finding or creating the shell and
        // accepting the connection) runs against the connection's cut and bound: the
        // moment either resolves, the work stops and nothing more is admitted or
        // created. The same watcher then guards the served connection below.
        let setup = async {
            let session = match &admitted.permission.grant {
                Grant::TerminalAttach { session } => {
                    // An attach needs a shell that is alive and not ended; the
                    // coordinator signed the permission only for its owner.
                    self.require_live(*session)?;
                    *session
                }
                Grant::LogsDeliver { .. } | Grant::LogsRead { .. } => {
                    return Err(refused("this permission does not open a terminal"));
                }
                Grant::TerminalOpen { session, .. } if admitted.resumed => {
                    // A permission that expired may only reconnect to the shell it
                    // opened. It never creates one, so an expired open cannot start a
                    // shell that was never started or that has ended.
                    self.require_live(*session)?;
                    *session
                }
                Grant::TerminalOpen {
                    session,
                    account,
                    login,
                } => {
                    let size = serde_json::from_value(admitted.request.clone())
                        .map_err(|_| refused("a new terminal needs its size"))?;
                    self.open(
                        admitted.permission.expires_at,
                        person,
                        *session,
                        account.clone(),
                        login.clone(),
                        size,
                        // A direct open is bounded by its connection, which logs its own end;
                        // nothing reads where it got to.
                        &OpenProgress::new(),
                    )
                    .await?;
                    *session
                }
            };
            admitted
                .accept(&serde_json::json!({ "session_id": session }))
                .await?;
            io::Result::Ok(session)
        };
        let session = match admitted.signed_out.clone() {
            Some(mut watch) => {
                // Biased: a cut or an elapsed bound that is already known is looked at
                // first on every poll, so setup is never given another turn (no shell
                // found or created, no connection accepted) once access has ended.
                tokio::select! { biased;
                    _ = watch.ended() => return Err(refused("access ended, sign in again")),
                    result = setup => result?,
                }
            }
            None => setup.await?,
        };
        let Admitted {
            permission,
            mut connection,
            receive,
            signed_out,
            ..
        } = admitted;
        let writer = writer_id(&permission.client_key, session);
        connection.bind(writer);
        let id = session.into_bytes();
        // Query replies are arbitrated from the output this viewer is sent.
        let viewer = DirectViewer::new(id);
        connection.tap(move |frame| {
            if let &Frame::Output { out_seq, bytes } = frame {
                viewer.observe(out_seq, bytes);
            }
        });
        let served = daemon::run_bound_terminal_mode(
            &connection,
            Some(self.state.clone()),
            false,
            receive,
            #[cfg(any(test, feature = "native-streams"))]
            None,
            Viewer::Direct {
                session: id,
                writer,
                input: permission.allows(Scope::Write),
            },
        );
        // When a cut or the connection's bound ends it, the person is told the
        // truth (access ended, sign in again), not that the session ended: the shell
        // keeps running on the machine.
        let Some(mut signed_out) = signed_out else {
            return served.await;
        };
        // The relay stays alive (pinned, not dropped) while the goodbye is written:
        // dropping it closes the connection first.
        tokio::pin!(served);
        // Biased for the same reason: once access has ended, the served connection
        // is not polled again (no input, no output). The goodbye below only writes
        // the final close; it spends no authority.
        tokio::select! { biased;
            ended = signed_out.ended() => {
                let mut bytes = Vec::new();
                if infraternal_protocol::encode_frame_into(
                    &Frame::Close { code: infraternal_protocol::CLOSE_ACCESS_ENDED, reason: ended.reason() },
                    &mut bytes,
                )
                .is_ok()
                {
                    let _ = crate::channel::Channel::write(&connection, &bytes).await;
                }
                Ok(())
            }
            result = &mut served => result,
        }
    }
}

#[cfg(test)]
impl Terminals {
    /// How many opens reached shell creation, for tests.
    pub(crate) fn attempted_opens(&self) -> usize {
        self.attempted_opens
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Handler for Terminals {
    fn serves(&self, grant: &Grant) -> bool {
        matches!(
            grant,
            Grant::TerminalOpen { .. } | Grant::TerminalAttach { .. }
        )
    }

    fn serve(self: Arc<Self>, admitted: Admitted) -> Served {
        Box::pin(async move { self.run(admitted).await })
    }
}

#[cfg(test)]
mod tests {
    //! Direct writer identities never collide with the server's.
    use super::writer_id;
    use uuid::Uuid;

    /// A direct writer identity is odd stable and per key and session.
    #[test]
    fn a_direct_writer_identity_is_odd_stable_and_per_key_and_session() {
        let session = Uuid::from_bytes([3; 16]);
        let writer = writer_id(&[1; 32], session);
        assert_eq!(writer & 1, 1);
        assert_eq!(writer, writer_id(&[1; 32], session));
        assert_ne!(writer, writer_id(&[2; 32], session));
        assert_ne!(writer, writer_id(&[1; 32], Uuid::from_bytes([4; 16])));
    }
}
