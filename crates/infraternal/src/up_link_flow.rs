//! `up`'s join link on Linux and on a Mac, end to end (#801 L1, #876, D498, D532;
//! `contracts/join-link.md` §7).
//!
//! Two processes take part, and this module holds both halves:
//!
//! - **`up`, as the person's account** ([`join`]): checks the terminal, starts the root helper,
//!   draws `s`, sends the start request with the offer and `tag_machine`, shows the link and
//!   its QR code on the controlling terminal only, waits for the approver's answer
//!   (`up_link_wait`), then redeems the approved request.
//! - **The root helper** ([`helper`]): holds the identity key, answers the offer and each
//!   possession proof (`up_link_helper`), and then installs a fresh device (pinning its roster
//!   right before the service first starts, `up_link_helper::activate_settled`) or pins the roster of an
//!   installed one, inside the durable re-joining state (§7 "Re-joining").
//!
//! The server's join-link routes are reached through [`HttpLinkServer`]. Its words for the
//! person say "device", never "host" (D469).
//!
//! A Mac in user mode has no root helper: its agent and key belong to the person, so a thread
//! of `up` holds the key over the same frames (`Link::in_process`, `user_link`,
//! `rejoin_in_process`), and `up` still never touches the key nor the thread `s`.
//!
//! Both systems run the same steps. What differs is only where things are: the pending join
//! (`up_link_helper::JOIN_DATA`), the agent's folder (`SERVICE_DATA`), the running agent's
//! control folder ([`agent_control`]) and the service the person restarts ([`SERVICE_NAME`]).
//! The installers differ too, and each starts its service through
//! `up_link_helper::activate_settled`.

use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use infraternal_agent::host_roster;
use infraternal_agent::node_identity::IdentityHome;
use infraternal_sign_in::join_link::{
    LinkCheckpoint, LinkCheckpointRequest, LinkSubjectReply, LinkSubjectRequest, LinkWait,
    LinkWaitRequest,
};
use url::Url;
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
use super::install::manual::Rerun;
#[cfg(target_os = "macos")]
use super::macos::manual::Rerun;
use super::{Failure, JoinRefusalReason, LinkFlags, Machine, SERVICE_DATA, SERVICE_NAME};
#[cfg(target_os = "linux")]
use crate::up_link_helper::recover;
use crate::up_link_helper::{
    self as pipe, InstallState, JOIN_DATA, Recovered, SETTLING, Served, Started, serve,
    write_started,
};
use crate::up_link_wait::{LinkServer, WireFailure};

/// The shortest time between two `link-wait` calls. The server holds a call open for up to ten
/// seconds when nothing is new, so this only paces answers it gives at once (a committed
/// change the key holder refused, or a passing error).
const MIN_WAIT_GAP: Duration = Duration::from_secs(1);

/// The longest JSON reply the small join-link routes send.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// The longest `link-checkpoint` reply: the largest snapshot a verifier reads, in unpadded
/// base64url, plus the JSON around it.
const MAX_CHECKPOINT_REPLY_BYTES: usize =
    infraternal_roster::limits::MAX_SNAPSHOT_BYTES.div_ceil(3) * 4 + 64;

/// How long one join-link call may take, beyond the server's own ten-second wait.
const CALL_TIMEOUT: Duration = Duration::from_secs(20);

/// The server's join-link routes for one request, with its poll token.
pub(super) struct HttpLinkServer<'a> {
    /// The configured server.
    server: &'a Url,
    /// The poll token from the start reply.
    token: &'a str,
    /// When the last `link-wait` call started.
    last_wait: Option<Instant>,
}

impl<'a> HttpLinkServer<'a> {
    /// The routes of `server` for the request whose poll token is `token`.
    pub(super) const fn new(server: &'a Url, token: &'a str) -> Self {
        Self {
            server,
            token,
            last_wait: None,
        }
    }

    /// POST `body` to `path` and read at most `max` bytes back.
    async fn post(
        &self,
        path: &'static str,
        body: &impl serde::Serialize,
        preference: Option<&str>,
        max: usize,
    ) -> Result<(hyper::StatusCode, Zeroizing<Vec<u8>>), WireFailure> {
        let body = Zeroizing::new(serde_json::to_vec(body).map_err(|_| WireFailure::Transient)?);
        let mut started = false;
        match tokio::time::timeout(
            CALL_TIMEOUT,
            crate::remote::post_json(
                self.server,
                path,
                bytes::Bytes::copy_from_slice(&body),
                None,
                max,
                &mut started,
                preference,
            ),
        )
        .await
        {
            Ok(Ok(response)) => Ok((response.status, response.body)),
            Ok(Err(_)) | Err(_) => Err(WireFailure::Transient),
        }
    }
}

/// What a refused call means for the wait: an unknown poll token is a request that is over;
/// anything else is passing.
fn refused(status: hyper::StatusCode) -> WireFailure {
    match status {
        hyper::StatusCode::UNAUTHORIZED
        | hyper::StatusCode::FORBIDDEN
        | hyper::StatusCode::NOT_FOUND
        | hyper::StatusCode::GONE => WireFailure::Gone,
        _ => WireFailure::Transient,
    }
}

impl LinkServer for HttpLinkServer<'_> {
    async fn wait(&mut self, after: u32) -> Result<LinkWait, WireFailure> {
        if let Some(last) = self.last_wait {
            tokio::time::sleep_until((last + MIN_WAIT_GAP).into()).await;
        }
        self.last_wait = Some(Instant::now());
        let request = LinkWaitRequest {
            token: self.token.to_owned(),
            after,
        };
        let (status, body) = self
            .post(
                "/auth/link-wait",
                &request,
                Some("wait=10"),
                MAX_ANSWER_BYTES,
            )
            .await?;
        if status != hyper::StatusCode::OK {
            return Err(refused(status));
        }
        serde_json::from_slice(&body).map_err(|_| WireFailure::Transient)
    }

    async fn checkpoint(&mut self, pin: &str) -> Result<Vec<u8>, WireFailure> {
        let request = LinkCheckpointRequest {
            token: self.token.to_owned(),
            pin: pin.to_owned(),
        };
        let (status, body) = self
            .post(
                "/auth/link-checkpoint",
                &request,
                None,
                MAX_CHECKPOINT_REPLY_BYTES,
            )
            .await?;
        // A checkpoint the server no longer has makes the answer stale: keep waiting for the
        // next one, never end the request on it.
        if status != hyper::StatusCode::OK {
            return Err(WireFailure::Transient);
        }
        let reply: LinkCheckpoint =
            serde_json::from_slice(&body).map_err(|_| WireFailure::Transient)?;
        URL_SAFE_NO_PAD
            .decode(reply.checkpoint)
            .map_err(|_| WireFailure::Transient)
    }

    async fn subject(
        &mut self,
        seq: u32,
        subject_sig: &str,
    ) -> Result<LinkSubjectReply, WireFailure> {
        let request = LinkSubjectRequest {
            token: self.token.to_owned(),
            seq,
            subject_sig: subject_sig.to_owned(),
        };
        let (status, body) = self
            .post("/auth/link-subject", &request, None, MAX_ANSWER_BYTES)
            .await?;
        if status != hyper::StatusCode::OK {
            return Err(refused(status));
        }
        serde_json::from_slice(&body).map_err(|_| WireFailure::Transient)
    }
}

/// A Mac's settle recovery before the join link starts (#876, #801 L1): under the lifecycle
/// lock, with the job an unfinished install left loaded stopped first
/// (`macos::hold_for_recovery`), the settle is reconciled (`up_link_helper::recover_mac`), and
/// that install's leftovers are removed with its journal. A Mac's paths are fixed: it has no
/// scratch root. The caller holds the pending join's lock, taken before the lifecycle lock.
///
/// With neither a marker nor a journal, nothing is held or read again. Without a marker, a
/// journal means a settle that never began or an undo that finished: the keys are in the
/// pending join, and only the install's leftovers remain to remove. A committed journal there
/// is what a finished join left; only the journal goes. With `start_over`, a device that must
/// start over also loses what the unfinished install kept of its approved keys, as its
/// pending join does.
///
/// An agent folder no install journal records is set aside as on Linux (#901)
/// only when it holds this join's own identity ([`Recovered::Orphaned`]) and
/// `start_over` asks, through [`set_aside_mac`]. One holding an identity this join did not
/// make is never moved: `up` prints the commands that move it aside (D545). Returns what was
/// recovered and what the journal said about the install.
///
/// # Errors
/// `ForeignAgentFolder` for an agent folder this join did not make, and `AgentInstalled` for a
/// loaded launchd job no journal records, which `up` never stops, both with the commands that
/// move the install aside printed; `UnknownAgentUnit` instead when a launchd job `up` didn't
/// make is in the way, named with no command ([`refuse_with_steps`]); what [`set_aside_mac`]
/// refuses; [`Failure::LocalState`] for what the hold, the recovery or a removal refused. The
/// marker and the journal then stay.
#[cfg(target_os = "macos")]
fn recover_mac_join(start_over: bool) -> Result<(Recovered, InstallState), Failure> {
    use crate::up_link::LinkRefusal;
    let local = |error: io::Error| {
        eprintln!("infraternal up: {error}");
        Failure::LocalState
    };
    let join = Path::new(JOIN_DATA);
    let marked_or_journaled = settle_marker_seen(Path::new("/"));
    if !marked_or_journaled {
        return Ok((Recovered::Nothing, InstallState::Absent));
    }
    let hold = super::macos::hold_for_recovery(join).map_err(|error| {
        if super::macos::unrecorded_job(&error) {
            // A loaded job no journal records: an install `up` didn't make (D545).
            refuse_with_steps(
                true,
                Rerun::Same,
                LinkRefusal::AgentInstalled,
                LinkRefusal::AgentRunning,
            )
        } else {
            local(error)
        }
    })?;
    // Read again under the lock: a probe that failed above may have been no marker at all.
    let marked = maybe_there(&join.join(SETTLING));
    let install = hold.state();
    let unfinished = hold.journal().filter(|journal| !journal.committed());
    let agent = Path::new(SERVICE_DATA);
    let state = Path::new(infraternal_plugin_mesh::macos_service::MACHINE_STATE);
    let recovered = if marked {
        let found = pipe::recover_mac(
            join,
            agent,
            state,
            install,
            hold.journal().map(pipe::mac_install::Journal::offer),
            &mut || match unfinished {
                Some(journal) => super::macos::remove_half_install(join, journal, false),
                None => Ok(()),
            },
        );
        match found {
            Ok(Recovered::Orphaned) if start_over => {
                set_aside_mac(&hold)?;
                Recovered::StartOver
            }
            Ok(Recovered::Orphaned) => Recovered::StartOver,
            Ok(recovered) => recovered,
            Err(error) if pipe::foreign_agent_folder(&error) => {
                // Once the commands move the foreign folder, this join's settle marker is all
                // that is left, which only `--start-over` goes on from (#901, as on Linux).
                let rerun = if start_over {
                    Rerun::Same
                } else {
                    Rerun::StartOver
                };
                return Err(refuse_with_steps(
                    false,
                    rerun,
                    LinkRefusal::ForeignAgentFolder,
                    LinkRefusal::ForeignAgentFolder,
                ));
            }
            Err(error) => return Err(local(error)),
        }
    } else {
        // With no marker, removing the install's leftovers is still a removal, so the
        // identity's agent folders are checked first, as `recover_mac` does (#801 L1).
        pipe::check_mac_identities(join, agent).map_err(local)?;
        match hold.journal() {
            Some(journal) if !journal.committed() => {
                super::macos::remove_half_install(join, journal, false).map_err(local)?;
            }
            Some(_) => pipe::mac_install::remove(join).map_err(local)?,
            // An unreadable journal stays: it is the only record of what may be left.
            None => {}
        }
        Recovered::Nothing
    };
    if recovered == Recovered::StartOver
        && start_over
        && let Some(journal) = unfinished
    {
        super::macos::remove_half_install(join, journal, true).map_err(local)?;
    }
    drop(hold);
    Ok((recovered, install))
}

/// The Linux `set_aside` on a Mac (#876, #901): set
/// this join's own agent data, which no install journal records, aside into the pending join,
/// under the recovery's lifecycle lock (the hold, taken only to prove it is held), with every
/// proof `macos::set_aside` makes first: trusted folders held open, no install file beside it,
/// no launchd property list `up` didn't write, the job shown stopped. It runs only in the root helper. `up` then says where
/// it went, on standard error, which the person sees and which a JSON result never mixes with.
/// When something `up` didn't make is in the way, it moves nothing and prints the commands that
/// move it aside, or names what it can't move ([`refuse_with_steps`], D545).
///
/// # Errors
/// [`Failure::Link`] with [`AgentRunning`](crate::up_link::LinkRefusal::AgentRunning)
/// (launchd shows the job loaded or running),
/// [`AgentInstalled`](crate::up_link::LinkRefusal::AgentInstalled) (install files beside it,
/// with their commands printed), or
/// [`UnknownAgentUnit`](crate::up_link::LinkRefusal::UnknownAgentUnit) (a launchd job `up`
/// didn't make, named); [`Failure::LocalState`] for anything else. Nothing moved.
#[cfg(target_os = "macos")]
fn set_aside_mac(_hold: &super::macos::RecoveryHold) -> Result<(), Failure> {
    use super::macos::set_aside::{Job, Refused, set_aside};
    use crate::up_link::LinkRefusal;
    use infraternal_plugin_mesh::{macos_service, macos_user_mode};
    let done = set_aside(
        Path::new("/"),
        0,
        macos_service::is_written_machine_plist,
        &mut Job {
            label: macos_service::LABEL,
            leave: &[macos_user_mode::HELPER_LABEL],
            stopped: &mut super::macos::agent_job_stopped,
        },
    );
    match done {
        Ok(Some(done)) => {
            eprintln!("{}", set_aside_text(&done.retired));
            if let Some(text) = kept_text(&done.kept, &done.retired) {
                eprintln!("{text}");
            }
            Ok(())
        }
        Ok(None) => Ok(()),
        // Only this join's own data is there, so `up` sets it aside itself once the job is
        // stopped: no commands, only the stop.
        Err(Refused::Running) => Err(Failure::Link(LinkRefusal::AgentRunning)),
        Err(Refused::Installed) => Err(refuse_with_steps(
            false,
            Rerun::Same,
            LinkRefusal::AgentInstalled,
            LinkRefusal::AgentInstalled,
        )),
        // `refuse_with_steps` names it, with every other one.
        Err(Refused::UnknownJob(_)) => Err(refuse_with_steps(
            false,
            Rerun::Same,
            LinkRefusal::AgentInstalled,
            LinkRefusal::UnknownAgentUnit,
        )),
        Err(Refused::Failed(error)) => {
            eprintln!("infraternal up: {error}");
            Err(Failure::LocalState)
        }
    }
}

/// Print what `up` says about a Mac system install it didn't make (D545, #876), and return
/// the refusal that goes with it: the commands that move it aside, ending in `with_steps`;
/// the launchd jobs it can't move, each named with no command, ending in `UnknownAgentUnit`;
/// or, when nothing of an install is there, `without`. `loaded` says launchd shows the job
/// loaded, so the commands unload it first; `rerun` is how `up` goes on after them. Runs as root, in the root helper.
#[cfg(target_os = "macos")]
fn refuse_with_steps(
    loaded: bool,
    rerun: Rerun,
    with_steps: crate::up_link::LinkRefusal,
    without: crate::up_link::LinkRefusal,
) -> Failure {
    use super::macos::manual::{Launchd, Manual, manual};
    use crate::up_link::LinkRefusal;
    use infraternal_plugin_mesh::{macos_service, macos_user_mode};
    // Where the program running `up` is now, so the text sends the person to a fresh
    // download when it moves (`macos::manual::REINSTALL_COMMANDS`).
    let running = super::own_image()
        .and_then(super::macos::set_aside::held_path)
        .ok();
    let found = manual(
        Path::new("/"),
        &Launchd {
            label: macos_service::LABEL,
            leave: &[macos_user_mode::HELPER_LABEL],
            ours: macos_service::is_written_machine_plist,
            loaded,
            owner: 0,
        },
        running.as_deref(),
        rerun,
    );
    match found {
        Ok(Some(Manual::Steps(text))) => {
            eprintln!("infraternal up: {text}");
            Failure::Link(with_steps)
        }
        Ok(Some(Manual::Other(text))) => {
            eprintln!("infraternal up: {text}");
            Failure::Link(LinkRefusal::UnknownAgentUnit)
        }
        Ok(None) => Failure::Link(without),
        Err(error) => {
            eprintln!("infraternal up: {error}");
            Failure::LocalState
        }
    }
}

/// The root helper's whole join link: see the module docs. `input` is the helper's stdin right
/// after the start frame's tag; the frames go out on stdout, and today's text markers follow
/// them once the link phase ends.
///
/// # Errors
/// The [`Failure`] the run ends with; `up` has already been told why when it can be.
pub(super) fn helper(machine: &Machine, origin: &str, input: &mut dyn Read) -> Result<(), Failure> {
    let invalid = || Failure::Refused(JoinRefusalReason::HandoffInvalid);
    let mut length = [0; 4];
    input.read_exact(&mut length).map_err(|_| invalid())?;
    let length = usize::try_from(u32::from_be_bytes(length)).map_err(|_| invalid())?;
    if length > 1 + 128 {
        return Err(invalid());
    }
    let mut payload = vec![0; length];
    input.read_exact(&mut payload).map_err(|_| invalid())?;
    let pipe::Start {
        rejoin,
        abort,
        start_over,
        name,
    } = pipe::parse_start(&payload).map_err(|_| invalid())?;
    let mut output = io::stdout();
    let tell = |output: &mut io::Stdout, failure: Failure| {
        // The person reads the reason from `up`; a broken pipe here changes nothing. A refusal
        // with its own next step goes by name, so `up` prints that step (#901).
        let started = match failure {
            Failure::Link(refusal) => Started::Refused(refusal.code()),
            Failure::InstallConflict => Started::Refused(pipe::PREFLIGHT_REFUSED),
            Failure::LocalState => Started::Refused(pipe::LOCAL_STATE),
            _ => Started::Failed(failure.exit_code()),
        };
        let _ = write_started(output, &started);
        failure
    };
    // This run owns the pending join until it returns: recovery, the offer, a start-over,
    // the wait for the approval and the settle all happen under one lock, taken before the
    // install journal's (#901).
    let lock = pipe::lock_join(&join_lock_root(machine)).map_err(|error| {
        eprintln!("infraternal up: {error}");
        tell(&mut output, Failure::LocalState)
    })?;
    if abort {
        // §7 "Re-joining" step 5: back to the set in force (no anchor for a device that never
        // had one). A device with no install has nothing to leave.
        let installed =
            installed_home(machine).map_err(|_| tell(&mut output, Failure::LocalState))?;
        if let Some(home) = &installed {
            abort_rejoin(home, agent_control()).map_err(|error| {
                eprintln!("infraternal up: {error}");
                tell(&mut output, Failure::LocalState)
            })?;
        }
        return write_started(&mut output, &Started::Aborted).map_err(|_| Failure::Failed);
    }
    // A settle a crash or a failed undo left behind is reconciled before anything else, so a
    // half-finished install is never taken for a joined device and `--start-over` never
    // discards keys this could recover (#901; `up_link_helper::recover`).
    let (recovered, install) = match recover_settle(machine, start_over, &lock) {
        Ok(found) => found,
        Err(Failure::Link(crate::up_link::LinkRefusal::StartOver)) => {
            let _ = write_started(&mut output, &Started::StartOver);
            return Err(Failure::Link(crate::up_link::LinkRefusal::StartOver));
        }
        Err(failure) => return Err(tell(&mut output, failure)),
    };
    // Tests stop here, past the recovery, the set aside and (below) the preflight, before an
    // offer would start a link the test cannot finish.
    #[cfg(test)]
    let stop_before_offer = TEST_STOP_BEFORE_OFFER.get();
    // An unfinished install is no installed device, whatever its folder holds: the fresh path
    // runs, and the installer's rollback removes the half install before it begins again.
    let installed = if install == InstallState::Unfinished {
        if rejoin {
            eprintln!(
                "infraternal up: an earlier install of this device didn't finish. Run infraternal up without --rejoin to finish joining."
            );
            return Err(tell(&mut output, Failure::LocalState));
        }
        None
    } else {
        installed_home(machine).map_err(|_| tell(&mut output, Failure::LocalState))?
    };
    match installed {
        None => {
            super::install_preflight(machine).map_err(|failure| tell(&mut output, failure))?;
            #[cfg(test)]
            if stop_before_offer {
                return Err(tell(&mut output, Failure::Unreachable));
            }
            let holder = match pipe::fresh_holder_locked(
                &pending_join(machine),
                name,
                start_over,
                &lock,
                recovered,
            ) {
                Ok(holder) => holder,
                // A failed first start made a link: `up` names both steps (remove, start over).
                // Only a Linux device can be left so; a Mac's utun closes with the failed start.
                #[cfg(all(feature = "plugin-mesh", target_os = "linux"))]
                Err(error) if infraternal_plugin_mesh::node::needs_start_over(&error) => {
                    let _ = write_started(&mut output, &Started::StartOver);
                    return Err(Failure::Link(crate::up_link::LinkRefusal::StartOver));
                }
                Err(error) => {
                    eprintln!("infraternal up: {error}");
                    return Err(tell(&mut output, Failure::LocalState));
                }
            };
            #[cfg(test)]
            if let Some(checkpoint) = TEST_STOP_AFTER_HOLDER.take() {
                std::fs::write(
                    &checkpoint,
                    crate::up_link_helper::settle_digest(holder.offer()),
                )
                .map_err(|_| tell(&mut output, Failure::Failed))?;
                drop(holder);
                return Err(tell(&mut output, Failure::Unreachable));
            }
            write_started(&mut output, &Started::Offer(holder.offer().clone()))
                .map_err(|_| Failure::Failed)?;
            match serve(&mut ReadAdapter(input), &mut output, holder) {
                Ok(Served::Install(handoff, settle)) => {
                    let handoff = super::read_handoff(&mut handoff.as_slice())?;
                    super::install_handoff(machine, origin, handoff, Some(settle))
                }
                Ok(Served::Pin(_) | Served::Closed) | Err(_) => Err(Failure::Failed),
            }
        }
        Some(_) if start_over => {
            // Starting over is for a pending join. An installed device joins again as a new
            // one only after an uninstall, which this refusal names with its own next step
            // (#801 L1; re-identifying in place is #1009).
            Err(tell(
                &mut output,
                Failure::Link(crate::up_link::LinkRefusal::InstalledStartOver),
            ))
        }
        Some(home) => {
            // An installed device that keeps a roster re-joins with `--rejoin`.
            if !rejoin && host_roster::holds_anchor(&home).map_err(|_| Failure::LocalState)? {
                let _ = write_started(&mut output, &Started::InRoster);
                return Err(Failure::Link(crate::up_link::LinkRefusal::AlreadyInRoster));
            }
            enter_rejoin(&home, agent_control()).map_err(|error| {
                eprintln!("infraternal up: {error}");
                tell(&mut output, Failure::LocalState)
            })?;
            name_mesh_folder();
            let offer = host_roster::own_offer(&home, name).map_err(|error| {
                eprintln!("infraternal up: {error}");
                tell(&mut output, Failure::LocalState)
            })?;
            let holder = pipe::Holder::new(home.clone(), offer.clone());
            write_started(&mut output, &Started::Offer(offer)).map_err(|_| Failure::Failed)?;
            match serve(&mut ReadAdapter(input), &mut output, holder) {
                Ok(Served::Pin(accepted)) => {
                    host_roster::pin_link_join(&home, &accepted).map_err(|error| {
                        eprintln!("infraternal up: {error}");
                        Failure::LocalState
                    })?;
                    block_on(tell_agent(agent_control(), "roster.rejoin.reload"))
                        .map_err(|_| Failure::Partial)
                        .inspect_err(|_| {
                            eprintln!(
                                "This device joined, but its infraternal agent did not reload. Restart {SERVICE_NAME}."
                            );
                        })
                }
                // The device stays re-joining (§7 step 5): `up --rejoin` starts again.
                Ok(Served::Install(..) | Served::Closed) | Err(_) => Err(Failure::Failed),
            }
        }
    }
}

/// `&mut dyn Read` as a sized reader for the frame functions.
struct ReadAdapter<'a>(&'a mut dyn Read);

impl Read for ReadAdapter<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

/// `path`, an absolute production path, under the namespace root `root` (`/` in production;
/// a scratch folder in tests).
fn rooted(root: &Path, path: &str) -> std::path::PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// Whether a probe of `path` leaves room for something to be there: anything but a clean
/// "not found" counts, so an unreadable folder or an error never reads as empty.
fn maybe_there(path: &Path) -> bool {
    !matches!(
        std::fs::symlink_metadata(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    )
}

/// Whether a join settle may need recovering, as far as this process can tell: the settle
/// marker may be there, or on a Mac the link-mode install's journal may be (a crash before
/// the marker, or after an undo that finished, leaves only the journal). Anything but a
/// clean "not found" counts, so an unreadable pending join (an ordinary account cannot look
/// inside root's 0700 folder) or an error goes to the privileged recovery rather than past
/// it (#901).
pub(super) fn settle_marker_seen(root: &Path) -> bool {
    let join = rooted(root, JOIN_DATA);
    #[cfg(target_os = "macos")]
    if maybe_there(&join.join(pipe::mac_install::JOURNAL)) {
        return true;
    }
    maybe_there(&join.join(SETTLING))
}

/// Reconcile a join settle that a crash or a failed undo left behind, as root, before any
/// other step of `up` looks at the install (#901). Every `up`
/// that can install or re-join comes here first: the link helper, and an ordinary `up` before
/// its preflight (`up::run`, through the root helper's `SETTLE_CHECK_REQUEST` when it
/// is not root), so a marked root never fails the preflight before it is recovered.
///
/// On Linux this is `recover_linux_join`; on a Mac, `recover_mac_join`, which also removes
/// what an unfinished link-mode install left (#876).
///
/// The caller holds the pending join's lock (`lock`, #901) and keeps it for
/// whatever it does with the result, so no other run changes the pending join in between.
///
/// Paths are under `machine.root`, so tests run this on a scratch root.
///
/// An agent folder no install journal records holding this join's own identity
/// ([`Recovered::Orphaned`]) is set aside whole into the pending join under both locks with
/// `start_over` ([`set_aside`], #901). The result is then `StartOver`:
/// the install begins again on an empty agent folder. One holding an identity this join did
/// not make is never moved: `up` prints the commands that move it aside (D545).
///
/// # Errors
/// [`Failure::Link`] with `StartOver` when the join must start over and `start_over` is not
/// set; with `ForeignAgentFolder` for an agent folder this join did not make, its commands
/// printed; with `AgentRunning`, `AgentInstalled` or `UnknownAgentUnit` when a set aside is
/// refused ([`set_aside`]). [`Failure::NoSystemd`] without a trusted service manager;
/// [`Failure::LocalState`] for any other error, the marker kept.
pub(super) fn recover_settle(
    machine: &Machine,
    start_over: bool,
    _lock: &pipe::JoinLock,
) -> Result<(Recovered, InstallState), Failure> {
    #[cfg(target_os = "linux")]
    let (recovered, install) = recover_linux_join(machine, start_over)?;
    // A Mac has no scratch root: its paths are fixed.
    #[cfg(target_os = "macos")]
    let _ = machine;
    #[cfg(target_os = "macos")]
    let (recovered, install) = recover_mac_join(start_over)?;
    if recovered == Recovered::StartOver && !start_over {
        return Err(Failure::Link(crate::up_link::LinkRefusal::StartOver));
    }
    Ok((recovered, install))
}

/// [`recover_settle`] on Linux. With no marker, nothing is recovered and the install's state
/// comes from a read-only look at its journal: the decision to recover is never made from
/// that unlocked look. With a marker (or a probe that failed), the install journal is locked
/// exclusively first, a service an unfinished install left running is stopped and shown
/// stopped, and only then is the marker read again and reconciled ([`recover`]); the lock is
/// held throughout. A concurrent install holds that lock, so its fresh marker is never taken
/// for a crash.
///
/// Paths are under `machine.root`, so tests run this on a scratch root.
///
/// # Errors
/// As [`recover_settle`].
#[cfg(target_os = "linux")]
fn recover_linux_join(
    machine: &Machine,
    start_over: bool,
) -> Result<(Recovered, InstallState), Failure> {
    let local = |error: io::Error| {
        eprintln!("infraternal up: {error}");
        Failure::LocalState
    };
    let join = rooted(&machine.root, JOIN_DATA);
    let marker = join.join(SETTLING);
    let (recovered, install) = match std::fs::symlink_metadata(&marker) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => (
            Recovered::Nothing,
            super::install::install_state(&machine.root, machine.owner).map_err(local)?,
        ),
        _ => {
            // The folders recovery reads and moves in are checked first, so none can be a
            // link or another account's (#901).
            super::install::set_aside::trusted_folders(&machine.root, machine.owner)
                .map_err(local)?;
            let systemctl = machine.tool(&machine.systemctl, Failure::NoSystemd)?;
            let (hold, install) =
                super::install::hold_for_recovery(&machine.root, machine.owner, &systemctl)
                    .map_err(local)?;
            let agent = rooted(&machine.root, SERVICE_DATA);
            let recovered = match recover(&join, &agent, install) {
                Ok(Recovered::Orphaned) if start_over => {
                    self::set_aside(machine, &systemctl, &hold)?;
                    Recovered::StartOver
                }
                Ok(Recovered::Orphaned) => Recovered::StartOver,
                Ok(recovered) => recovered,
                Err(error) if pipe::foreign_agent_folder(&error) => {
                    // Once the commands move the foreign folder, this join's settle marker is
                    // all that is left, which only `--start-over` goes on from.
                    let rerun = if start_over {
                        Rerun::Same
                    } else {
                        Rerun::StartOver
                    };
                    print_manual_steps(machine, &hold, rerun)?;
                    return Err(Failure::Link(
                        crate::up_link::LinkRefusal::ForeignAgentFolder,
                    ));
                }
                Err(error) => return Err(local(error)),
            };
            drop(hold);
            (recovered, install)
        }
    };
    Ok((recovered, install))
}

/// Set aside this join's own agent folder, which no install journal records, into a
/// root-only `retired-<n>` in the pending join (#901), with every
/// proof `install::set_aside` makes first: trusted folders held open, no install files beside
/// it, no conflicting process or unit, the service shown stopped. `up` then says where it
/// went, on standard error, which the person sees and which a JSON result never mixes with.
/// When something `up` didn't make is in the way, it moves nothing and prints the commands
/// that move it aside (D545), worked out from the records the caller's `hold` on the install
/// journal read.
///
/// # Errors
/// [`Failure::Link`] with
/// [`AgentRunning`](crate::up_link::LinkRefusal::AgentRunning) (the service manager shows
/// the service running; nothing moved),
/// [`AgentInstalled`](crate::up_link::LinkRefusal::AgentInstalled) (install files beside it)
/// or [`UnknownAgentUnit`](crate::up_link::LinkRefusal::UnknownAgentUnit) (a unit `up` didn't
/// write), both with their commands printed; [`Failure::InstallConflict`] for what a fresh
/// install would be refused for too (another infraternal process, the mesh interface, a
/// service using the install's paths, shared configuration that changes the agent service),
/// printed with its own text, and the commands too when something `up` didn't make is part of
/// it; [`Failure::LocalState`] for anything else.
#[cfg(target_os = "linux")]
fn set_aside(
    machine: &Machine,
    systemctl: &Path,
    hold: &super::install::RecoveryHold,
) -> Result<(), Failure> {
    use super::install::set_aside::Refused;
    use crate::up_link::LinkRefusal;
    match super::install::set_aside::set_aside(&machine.root, machine.owner, systemctl) {
        Ok(Some(done)) => {
            eprintln!("{}", set_aside_text(&done.retired));
            if let Some(text) = kept_text(&done.kept, &done.retired) {
                eprintln!("{text}");
            }
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(Refused::Running) => Err(Failure::Link(LinkRefusal::AgentRunning)),
        Err(Refused::Installed) => {
            // A set aside runs only with `--start-over`, so the same command has it.
            print_manual_steps(machine, hold, Rerun::Same)?;
            Err(Failure::Link(LinkRefusal::AgentInstalled))
        }
        Err(Refused::UnknownUnit(path)) => {
            // The exact file (#901), then the commands that move it aside.
            eprintln!(
                "infraternal up: {} wasn't written by infraternal up.",
                path.display()
            );
            print_manual_steps(machine, hold, Rerun::Same)?;
            Err(Failure::Link(LinkRefusal::UnknownAgentUnit))
        }
        Err(Refused::Conflict(error)) => {
            // Its own text; "resolve the conflict shown above" follows it, as for a fresh
            // install refused for the same thing (#901).
            eprintln!("infraternal up: {error}");
            print_manual_steps(machine, hold, Rerun::Same)?;
            Err(Failure::InstallConflict)
        }
        Err(Refused::Failed(error)) => {
            eprintln!("infraternal up: {error}");
            Err(Failure::LocalState)
        }
    }
}

/// Print the commands that move aside an install `up` didn't make, if there is one
/// (`install::print_manual_steps`, D545). They are worked out from the journal records `hold`
/// read under its lock: opening the journal again here would be refused by that same lock, as
/// if another `up` were still running.
///
/// # Errors
/// [`Failure::LocalState`] when what is installed can't be read.
#[cfg(target_os = "linux")]
fn print_manual_steps(
    machine: &Machine,
    hold: &super::install::RecoveryHold,
    rerun: Rerun,
) -> Result<(), Failure> {
    super::install::print_manual_steps(hold, &machine.root, machine.owner, rerun)
        .map(|_| ())
        .map_err(|error| {
            eprintln!("infraternal up: {error}");
            Failure::LocalState
        })
}

/// What `up` says after [`set_aside`]: where the folder went and that its keys and any
/// Secrets stay there.
pub(super) fn set_aside_text(retired: &Path) -> String {
    format!(
        "infraternal up: Set aside the old agent folder at {}. Its keys and any Secrets stay there.",
        retired.display()
    )
}

/// The line `up` adds after [`set_aside_text`] when the pending join keeps set-aside files in
/// more places than `retired` (an earlier run stopped part way, #901): every
/// one of them, so nothing set aside is lost from view. `None` when `retired` is the only one.
pub(super) fn kept_text(kept: &[std::path::PathBuf], retired: &Path) -> Option<String> {
    if kept.iter().all(|place| place == retired) {
        return None;
    }
    let places: Vec<String> = kept
        .iter()
        .map(|place| place.display().to_string())
        .collect();
    Some(format!(
        "infraternal up: Everything set aside on this device is kept in {}.",
        places.join(", ")
    ))
}

/// The canonical server origin the device under `root` is enrolled to, or `None` when it has
/// no enrollment (#901). This is the one reader for "joined to which server":
/// `up` and `server init` both call it, so a committed install is never reported as joined to
/// a server it did not enroll with. The form is `join_link::canonical_origin`'s.
///
/// # Errors
/// The enrollment exists but is unsafe, unreadable, or names no valid HTTPS origin.
#[cfg(target_os = "linux")]
pub(crate) fn enrolled_origin(root: &Path) -> io::Result<Option<String>> {
    crate::remote::local_enrolled_origin(&rooted(root, SERVICE_DATA))
}

/// [`enrolled_origin`] on a Mac (#876): the Mac's reader of its agent's enrollment, which
/// stores the origin in the same canonical form.
///
/// # Errors
/// The enrollment exists but is unsafe or unreadable.
#[cfg(target_os = "macos")]
pub(crate) fn enrolled_origin(root: &Path) -> io::Result<Option<String>> {
    crate::remote::local_enrollment_origin(&rooted(root, SERVICE_DATA))
}

/// The folder the pending join's lock (`up_link_helper::JOIN_LOCK`) lives in: the namespace
/// root (`machine.root`, a scratch root in tests).
#[cfg(target_os = "linux")]
fn join_lock_root(machine: &Machine) -> std::path::PathBuf {
    machine.root.clone()
}

/// [`join_lock_root`] on a Mac (#876): its system volume is read-only, so the lock lives in
/// the folder that holds the pending join, where `uninstall --agent --system` takes it too.
#[cfg(target_os = "macos")]
fn join_lock_root(_machine: &Machine) -> std::path::PathBuf {
    crate::up_link_helper::mac_join_lock_root()
}

/// The pending join's folder ([`JOIN_DATA`]) under the namespace root (`machine.root`, a
/// scratch root in tests), as recovery, the settle and the uninstall name it (#801 L1 r21).
#[cfg(target_os = "linux")]
fn pending_join(machine: &Machine) -> std::path::PathBuf {
    rooted(&machine.root, JOIN_DATA)
}

/// [`pending_join`] on a Mac (#876): a Mac has no scratch root, so the pending join is the
/// fixed [`JOIN_DATA`] beside the agent's base, the one `recover_mac_join` reads.
#[cfg(target_os = "macos")]
fn pending_join(_machine: &Machine) -> std::path::PathBuf {
    Path::new(JOIN_DATA).to_owned()
}

/// `up`'s settle check, as root: reconcile a marked root ([`recover_settle`]) and say whether
/// the device already joined `origin`. That is only so when recovery found the install
/// committed (`Recovered::Installed`) and its enrollment names exactly `origin`. Another
/// server's enrollment, or none, is no join to `origin`: the answer is `false`, and `up` goes
/// on to the ordinary refusal of an existing install (#901).
///
/// # Errors
/// [`recover_settle`]'s, and [`Failure::LocalState`] when the enrollment cannot be read.
pub(super) fn settle_check(
    machine: &Machine,
    origin: &str,
    start_over: bool,
) -> Result<bool, Failure> {
    let lock = pipe::lock_join(&join_lock_root(machine)).map_err(|error| {
        eprintln!("infraternal up: {error}");
        Failure::LocalState
    })?;
    if recover_settle(machine, start_over, &lock)?.0 != Recovered::Installed {
        return Ok(false);
    }
    #[cfg(target_os = "linux")]
    let root = machine.root.as_path();
    #[cfg(target_os = "macos")]
    let root = Path::new("/");
    let enrolled = enrolled_origin(root).map_err(|error| {
        eprintln!("infraternal up: {error}");
        Failure::LocalState
    })?;
    // Both sides in the join link's canonical form, so `https://example.org.` and
    // `https://example.org` are one server here as they are in `server init` (#901).
    let origin = infraternal_roster::join_link::canonical_origin(origin)
        .map_err(|_| Failure::InvalidServer)?;
    Ok(enrolled.as_deref() == Some(origin.as_str()))
}

/// The installed agent's identity home on `machine`, or `None` on a device with no install
/// yet. The host ID comes from the agent's own enrollment, read as the agent reads it. Paths
/// are under `machine.root` (`/` in production), so tests reach an installed device too. A
/// Mac has no namespace root (its system volume is read-only): its agent folder is the
/// system install's own, `SERVICE_DATA`, as it always was (#876).
///
/// # Errors
/// An enrollment that exists but cannot be read safely.
fn installed_home(machine: &Machine) -> io::Result<Option<IdentityHome>> {
    #[cfg(target_os = "linux")]
    let data = rooted(&machine.root, SERVICE_DATA);
    #[cfg(target_os = "macos")]
    let data = Path::new(SERVICE_DATA).to_owned();
    match crate::remote::local_enrolled_host(&data, machine.owner) {
        Ok(installation) => Ok(Some(IdentityHome { data, installation })),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Tell the roster code where this installed device's mesh state is, so its offer names the
/// `WireGuard` key its peers know it by. On Linux that is the agent's own default
/// (`<data>/node-identity/mesh`), so nothing to name.
#[cfg(target_os = "linux")]
const fn name_mesh_folder() {}

/// Tell the roster code where this installed Mac's mesh state is, so its offer names the
/// `WireGuard` key its peers know it by. A Mac's system agent keeps it in the install's state
/// folder (its launchd job's `--state`, `macos_service`), not under the agent's data folder;
/// without this the offer would name no key, and a roster that took it would drop the Mac's
/// key and leave it with no admitted peer.
#[cfg(target_os = "macos")]
fn name_mesh_folder() {
    let folder = std::path::PathBuf::from(infraternal_plugin_mesh::macos_service::MACHINE_STATE);
    if !host_roster::set_mesh_folder(folder) {
        // Only this helper names it, once; another folder would be a bug, so say so.
        eprintln!("infraternal up: the mesh folder was already named differently");
    }
}

/// Enter the durable re-joining state for `home` (§7 "Re-joining" step 2): on disk first, then
/// the running infraternal agent (its control folder `control`, see [`tell_agent`]) is told
/// and its answer awaited, so no roster sync writes while the key holder pins. An agent that
/// is not running reads the state when it starts. For the root helper, which has no runtime.
///
/// # Errors
/// The state could not be written, or the running agent refused it.
fn enter_rejoin(home: &IdentityHome, control: Option<std::path::PathBuf>) -> io::Result<()> {
    rejoin_state(home, host_roster::enter_rejoin)?;
    block_on(tell_agent(control, "roster.rejoin.enter"))
}

/// Leave the re-joining state for `home` (§7 "Re-joining" step 5): the set in force comes back
/// on disk, then the running agent (control folder `control`) reloads it. For the root helper,
/// which has no runtime.
///
/// # Errors
/// The state could not be removed, or the running agent refused.
fn abort_rejoin(home: &IdentityHome, control: Option<std::path::PathBuf>) -> io::Result<()> {
    rejoin_state(home, host_roster::abort_rejoin)?;
    block_on(tell_agent(control, "roster.rejoin.abort"))
}

/// Name `home` as this process's identity home, then run `change` (enter or leave the
/// re-joining state on disk); what `change` returns besides success is not needed here.
///
/// # Errors
/// Another home is already named, or `change` failed.
fn rejoin_state<T>(home: &IdentityHome, change: impl FnOnce() -> io::Result<T>) -> io::Result<()> {
    if !infraternal_agent::node_identity::set_identity_home(home.clone()) {
        return Err(io::Error::other("another identity home is set"));
    }
    change().map(drop)
}

/// Run one agent call to its end on a small runtime of its own: the root helper is plain
/// blocking code.
///
/// # Errors
/// The runtime could not start, or the call's own error.
fn block_on(call: impl std::future::Future<Output = io::Result<()>>) -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(call)
}

/// Call `action` (a `roster.rejoin.*` step, input `{}`) on the running infraternal agent's
/// local socket, in its control folder `control` (`None`: the one the lookup finds, the system
/// unit's on Linux). No agent running is not an error: it reads the state from disk when it
/// starts.
///
/// # Errors
/// The agent answered and refused, or its socket is unsafe.
async fn tell_agent(control: Option<std::path::PathBuf>, action: &str) -> io::Result<()> {
    let state = match control_folder(control) {
        Ok(state) => state,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    match infraternal_agent::plugin_control::call(&state, action, b"{}").await {
        Ok(_) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// The control folder of the running agent: `control`, or the one the system unit names
/// (Linux reads it from the trusted unit, as every local command does).
///
/// # Errors
/// No such folder, or the unit or folder is not safe.
#[cfg(target_os = "linux")]
fn control_folder(control: Option<std::path::PathBuf>) -> io::Result<std::path::PathBuf> {
    crate::component_cli::agent_state(control)
}

/// The control folder of the running agent: a Mac always names it (`agent_control`, or the
/// user agent's `--state`). `plugin_control::call` then refuses one that is not this
/// account's and private, and a missing one means no agent is running.
///
/// # Errors
/// None for a named folder; kept for the Linux lookup's shape.
#[cfg(target_os = "macos")]
fn control_folder(control: Option<std::path::PathBuf>) -> io::Result<std::path::PathBuf> {
    infraternal_agent::sessions::state_path(control)
}

/// The running system agent's control folder, when `up` must name it: on Linux the lookup
/// reads it from the trusted system unit, so `None`.
#[cfg(target_os = "linux")]
const fn agent_control() -> Option<std::path::PathBuf> {
    None
}

/// The running system agent's control folder: a Mac's launchd job passes `--state` with the
/// install's own state folder (`macos_service`), which the lookup cannot read from a unit, so
/// `up` names it.
#[cfg(target_os = "macos")]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the same signature as the Linux build, where the lookup finds the folder"
)]
fn agent_control() -> Option<std::path::PathBuf> {
    Some(infraternal_plugin_mesh::macos_service::MACHINE_STATE.into())
}

/// Whether this device has a system install already: the agent's folder exists. An ordinary
/// account can see it through the shared base's search permission, and the root helper
/// decides again from the agent's own enrollment.
pub(super) fn installed() -> bool {
    std::fs::symlink_metadata(SERVICE_DATA).is_ok()
}

#[cfg(test)]
thread_local! {
    /// The file a test on this thread hands [`open_terminal`] as the controlling terminal, so
    /// an entry test can follow `up` as far as starting the root helper (#901).
    pub(super) static TEST_TERMINAL: std::cell::RefCell<Option<std::fs::File>> =
        const { std::cell::RefCell::new(None) };
    /// Whether the root helper on this thread stops (as `Unreachable`) once its recovery, set
    /// aside and preflight are done, before it offers a link (the entry tests' helper child).
    pub(super) static TEST_STOP_BEFORE_OFFER: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Where the root helper on this thread writes the settle digest of the keys it holds for
    /// a fresh join, then stops (as `Unreachable`) before it offers them: a `--start-over` has
    /// retired the old pending join by then. The file shows the test the helper got that far,
    /// and with which keys, which it then reads from disk without making any (#801 L1).
    pub(super) static TEST_STOP_AFTER_HOLDER: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
    /// The answer [`preflight_device_connections`] gives on this thread instead of contacting
    /// `/remote/agent`, so entry tests can stand in for a ready or not-ready server without TLS
    /// (#1078).
    pub(super) static TEST_DEVICE_PREFLIGHT: std::cell::Cell<Option<Result<(), Failure>>> =
        const { std::cell::Cell::new(None) };
}

/// Check that the server's device connections are set up before [`Link::begin`] prints the
/// privilege explainer or starts `sudo` (#1078).
///
/// Reuses `remote::preflight_machine_join` (read-only, no privileges, no local state) so an
/// early Enter at `server init`'s own-device prompt returns [`Failure::ServerNotReady`]
/// without asking for administrator access or printing "No system service was installed.".
/// `--abort` skips it because aborting a local pending join does not need device connections.
///
/// # Errors
/// Returns [`Failure::ServerNotReady`] when the server has not finished "Set up device
/// connections", or the mapped remote failure when `/remote/agent` preflight fails.
pub(super) async fn preflight_device_connections(
    origin: &str,
    flags: LinkFlags,
) -> Result<(), Failure> {
    if flags.abort {
        return Ok(());
    }
    #[cfg(test)]
    if let Some(answer) = TEST_DEVICE_PREFLIGHT.get() {
        return answer;
    }
    crate::remote::preflight_machine_join(origin)
        .await
        .map_err(|error| super::map_remote_failure(&error))
}

/// Check where `up` runs before anything is drawn or asked for (§4, §7 "Re-joining" step 1),
/// and open the controlling terminal the link goes to.
///
/// # Errors
/// [`Failure::Link`] with the first refusal that applies.
pub(super) fn open_terminal(flags: LinkFlags) -> Result<std::fs::File, Failure> {
    #[cfg(test)]
    if let Some(terminal) = TEST_TERMINAL.take() {
        return Ok(terminal);
    }
    let terminal = std::fs::OpenOptions::new().write(true).open("/dev/tty");
    // Not only this process's environment: under `sudo infraternal up` sudo's env_reset drops
    // the marker while the terminal is still the relayed one (#901 review r5 P1-1).
    let relayed = crate::relayed_session::session_is_relayed();
    crate::up_link::check_link_mode(crate::up_link::LinkSituation {
        terminal: terminal.is_ok(),
        relayed,
        // The root helper reads the anchor and refuses a device in a roster (`Started::InRoster`).
        holds_anchor: false,
        rejoin: flags.rejoin,
    })
    .map_err(Failure::Link)?;
    terminal.map_err(|_| Failure::Link(crate::up_link::LinkRefusal::NoTerminal))
}

/// The key holder's side of the pipe as `up` reads it: the root helper's stdout, or a socket.
type HolderOutput = Box<dyn tokio::io::AsyncRead + Unpin + Send>;
/// The key holder's side of the pipe as `up` writes it: the root helper's stdin, or a socket.
type HolderInput = Box<dyn tokio::io::AsyncWrite + Unpin + Send>;

/// Where the key holder of one join link runs.
enum Keeper {
    /// The root helper `up` started through `sudo`: the identity key belongs to root.
    Root(tokio::process::Child),
    /// A thread of this `up` (a Mac in user mode, #876): the identity key belongs to the person
    /// who runs `up`, so no other process would add a boundary. The thread still keeps the key
    /// and `up` keeps `s`, over the same frames, so neither half ever holds both. It ends with
    /// what the holder served.
    #[cfg(target_os = "macos")]
    Thread(std::thread::JoinHandle<io::Result<Served>>),
}

/// The key holder during one join link, as `up` holds it: the pipe, the holder (the root
/// helper, or a thread in user mode), the offer, the controlling terminal and, once drawn, the
/// half of the request that holds `s`.
pub(super) struct Link {
    /// The key holder's output and input.
    pipe: pipe::PipeHolder<HolderOutput, HolderInput>,
    /// Where the key holder runs.
    keeper: Keeper,
    /// The offer the helper built.
    offer: infraternal_roster::join_link::HostOffer,
    /// `s` and the digests every tag covers; dropped (and wiped) once the join is decided.
    tags: Option<infraternal_agent::host_roster::link::LinkTags>,
    /// The controlling terminal, where the link and QR code go.
    terminal: std::fs::File,
}

/// What starting the helper gave.
pub(super) enum Begun {
    /// The helper offered: run the link. Boxed, since a link is far larger than the
    /// other answer.
    Offer(Box<Link>),
    /// `--rejoin --abort` finished in the helper; nothing more to do.
    Aborted,
}

impl Link {
    /// Start the root helper through `sudo` in link mode and read its offer. The sudo prompt
    /// comes here, before any link exists, so no approval waits on a password.
    ///
    /// # Errors
    /// sudo could not start the helper, or the helper refused: a device in a roster
    /// ([`Failure::Link`]), or the [`Failure`] it reported.
    pub(super) async fn begin(
        sudo: std::process::Command,
        flags: LinkFlags,
        name: &str,
        terminal: std::fs::File,
        json_output: bool,
    ) -> Result<Begun, Failure> {
        super::system_elevation_prompt().print_to_stderr(json_output);
        let mut child = tokio::process::Command::from(sudo)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| Failure::SudoUnavailable)?;
        let input: HolderOutput = Box::new(child.stdout.take().ok_or(Failure::Runtime)?);
        let mut output = child.stdin.take().ok_or(Failure::Runtime)?;
        // First the identity of the program `up` is, which the helper checks against its own
        // before it does anything as root (#901).
        {
            use tokio::io::AsyncWriteExt as _;
            let image = super::image_frame()
                .map_err(|_| Failure::Refused(JoinRefusalReason::LocalExecutable))?;
            if output.write_all(&image).await.is_err() {
                let status = child.wait().await.map_err(|_| Failure::Partial)?;
                return Err(if status.code() == Some(1) {
                    Failure::SudoDenied
                } else {
                    Failure::Partial
                });
            }
        }
        let output: HolderInput = Box::new(output);
        let mut pipe = pipe::PipeHolder::new(input, output);
        let started = pipe
            .start(flags.rejoin, flags.abort, flags.start_over, name)
            .await;
        // The helper never answered: sudo refused, or the helper failed before its frame.
        let Ok(started) = started else {
            let status = child.wait().await.map_err(|_| Failure::Partial)?;
            return Err(if status.code() == Some(1) {
                Failure::SudoDenied
            } else {
                Failure::Partial
            });
        };
        match started {
            Started::Offer(offer) => Ok(Begun::Offer(Box::new(Self {
                pipe,
                keeper: Keeper::Root(child),
                offer,
                tags: None,
                terminal,
            }))),
            Started::Aborted => {
                drop(pipe);
                let _ = child.wait().await;
                Ok(Begun::Aborted)
            }
            Started::InRoster => {
                let _ = child.wait().await;
                Err(Failure::Link(crate::up_link::LinkRefusal::AlreadyInRoster))
            }
            Started::StartOver => {
                let _ = child.wait().await;
                Err(Failure::Link(crate::up_link::LinkRefusal::StartOver))
            }
            Started::Failed(code) => {
                let _ = child.wait().await;
                Err(Failure::from_code(code).unwrap_or(Failure::Failed))
            }
            Started::Refused(code) => {
                let _ = child.wait().await;
                Err(match code {
                    pipe::PREFLIGHT_REFUSED => Failure::InstallConflict,
                    pipe::LOCAL_STATE => Failure::LocalState,
                    _ => crate::up_link::LinkRefusal::from_code(code)
                        .map_or(Failure::Failed, Failure::Link),
                })
            }
        }
    }

    /// Start the key holder as a thread of this `up`: a Mac in user mode (#876), where the
    /// identity key belongs to the person who runs `up`. `holder` already has its key and
    /// offer (a fresh pending join, or the installed agent's folder for a re-join). The thread
    /// serves the same frames as the root helper over a socket pair, so `up` keeps `s` and
    /// the thread keeps the key, as with the root helper.
    ///
    /// # Errors
    /// The socket pair or the thread could not be made.
    #[cfg(target_os = "macos")]
    pub(super) fn in_process(
        holder: pipe::Holder,
        terminal: std::fs::File,
    ) -> Result<Self, Failure> {
        let offer = holder.offer().clone();
        let (ours, theirs) =
            std::os::unix::net::UnixStream::pair().map_err(|_| Failure::Runtime)?;
        let thread = std::thread::Builder::new()
            .name("join-key-holder".to_owned())
            .spawn(move || {
                let mut input = theirs.try_clone()?;
                let mut output = theirs;
                serve(&mut input, &mut output, holder)
            })
            .map_err(|_| Failure::Runtime)?;
        ours.set_nonblocking(true).map_err(|_| Failure::Runtime)?;
        let (input, output) = tokio::net::UnixStream::from_std(ours)
            .map_err(|_| Failure::Runtime)?
            .into_split();
        Ok(Self {
            pipe: pipe::PipeHolder::new(Box::new(input), Box::new(output)),
            keeper: Keeper::Thread(thread),
            offer,
            tags: None,
            terminal,
        })
    }

    /// End a link whose key holder is a thread ([`Link::in_process`]) with `tag` (`INSTALL`
    /// for a fresh join, `PIN` for a re-join) and take what it served: the settle step to run
    /// around the agent's first start, or the accepted roster to pin.
    ///
    /// # Errors
    /// The thread is gone or refused (nothing accepted), or this link's key holder is the root
    /// helper.
    #[cfg(target_os = "macos")]
    pub(super) async fn served(self, tag: [u8; 4]) -> Result<Served, Failure> {
        let Keeper::Thread(thread) = self.keeper else {
            return Err(Failure::Runtime);
        };
        let pipe = self.pipe.finish(tag, &[]).await;
        // Close both ends first, so a thread still reading sees the end and returns.
        drop(pipe);
        let joined = tokio::task::spawn_blocking(move || thread.join())
            .await
            .map_err(|_| Failure::Runtime)?
            .map_err(|_| Failure::Runtime)?;
        joined.map_err(|_| Failure::Partial)
    }

    /// The installation ID the helper offers: the host ID of the start request.
    pub(super) fn host_id(&self) -> uuid::Uuid {
        uuid::Uuid::from_bytes(self.offer.installation_id.0)
    }

    /// Draw `s` (after forbidding core dumps) and build the start request with the offer, the
    /// identity key and `tag_machine` (§7 step 1).
    ///
    /// `mode` is the install the request is for: system mode, or a Mac's user mode for one
    /// account.
    ///
    /// # Errors
    /// No random source, or the machine facts are not the server's shape.
    pub(super) fn start_body(
        &mut self,
        server: &Url,
        hostname: &str,
        fingerprint: &str,
        mode: super::JoinMode,
    ) -> Result<Vec<u8>, Failure> {
        let secret = crate::up_link::draw_secret().map_err(|_| Failure::Runtime)?;
        let origin = infraternal_roster::join_link::canonical_origin(server.as_str())
            .map_err(|_| Failure::InvalidServer)?;
        let tags =
            infraternal_agent::host_roster::link::LinkTags::new(secret, &self.offer, &origin);
        let link = infraternal_sign_in::join_link::LinkStart {
            offer: URL_SAFE_NO_PAD.encode(self.offer.to_bytes()),
            identity_key: URL_SAFE_NO_PAD.encode(&self.offer.identity_key.0[..]),
            tag_machine: URL_SAFE_NO_PAD.encode(tags.tag_machine()),
        };
        self.tags = Some(tags);
        infraternal_sign_in::machine_link_start_body(
            self.host_id(),
            hostname,
            fingerprint,
            mode.wire_mode(),
            mode.invitation().1,
            Some(&link),
        )
        .map_err(|_| Failure::Failed)
    }

    /// Show the link and its QR code on the controlling terminal only (§4).
    ///
    /// # Errors
    /// The link cannot be built, or the terminal cannot be written.
    pub(super) fn show(&mut self, server: &Url, user_code: &str) -> Result<(), Failure> {
        let tags = self.tags.as_ref().ok_or(Failure::Runtime)?;
        let link = crate::up_link::link_text(server.as_str(), user_code, tags.secret())
            .map_err(|_| Failure::Failed)?;
        let qr = crate::up_link::link_qr(&link).ok_or(Failure::Failed)?;
        crate::up_link::show_on_terminal(&mut self.terminal, &link, &qr)
            .map_err(|_| Failure::Link(crate::up_link::LinkRefusal::NoTerminal))
    }

    /// Wait for the approver's answer and the keeper's commit (§7 steps 4 to 6), then wipe
    /// `s`. Each refusal is a "still waiting" line on stderr.
    ///
    /// # Errors
    /// [`Failure::LinkEnded`] with how the request ended without a join, or [`Failure::Partial`]
    /// when the helper can no longer answer.
    pub(super) async fn wait(
        &mut self,
        server: &Url,
        poll_token: &str,
        lifetime: Duration,
    ) -> Result<(), Failure> {
        let tags = self.tags.take().ok_or(Failure::Runtime)?;
        let mut routes = HttpLinkServer::new(server, poll_token);
        let joined = crate::up_link_wait::wait_for_join(
            &tags,
            &mut routes,
            &mut self.pipe,
            Instant::now() + lifetime,
            Instant::now,
            |note| eprintln!("{note}"),
        )
        .await;
        drop(tags);
        joined.map_err(|end| {
            use crate::{up_link::LinkEndKind, up_link_wait::LinkEnd};
            match end {
                LinkEnd::Ended => Failure::LinkEnded(LinkEndKind::Ended),
                LinkEnd::Expired => Failure::LinkEnded(LinkEndKind::Expired),
                LinkEnd::CommitUnknown(holder) => {
                    if let Some(error) = holder {
                        eprintln!("infraternal up: the join key holder stopped: {error}");
                    }
                    Failure::LinkEnded(LinkEndKind::CommitUnknown)
                }
                LinkEnd::Holder(error) => {
                    eprintln!("infraternal up: the join key holder stopped: {error}");
                    Failure::Partial
                }
            }
        })
    }

    /// Hand the approved install to the helper (a fresh device) and read its markers as
    /// before; the helper pins the roster right before the service first starts.
    ///
    /// # Errors
    /// The helper's [`Failure`].
    pub(super) async fn install(self, payload: &[u8]) -> Result<(), Failure> {
        self.finish(pipe::INSTALL, payload).await
    }

    /// Ask the helper to pin on an installed device, which re-joined.
    ///
    /// # Errors
    /// The helper's [`Failure`].
    pub(super) async fn pin(self) -> Result<(), Failure> {
        self.finish(pipe::PIN, &[]).await
    }

    /// Send the last frame, close the pipe and judge the root helper's markers.
    async fn finish(self, tag: [u8; 4], payload: &[u8]) -> Result<(), Failure> {
        use tokio::io::AsyncReadExt as _;
        #[cfg(not(target_os = "macos"))]
        let Keeper::Root(mut child) = self.keeper;
        // A thread key holder ends through `served`, never here.
        #[cfg(target_os = "macos")]
        let Keeper::Root(mut child) = self.keeper else {
            return Err(Failure::Runtime);
        };
        let (mut input, output) = self
            .pipe
            .finish(tag, payload)
            .await
            .map_err(|_| Failure::Partial)?;
        drop(output);
        let mut markers = Vec::new();
        input
            .read_to_end(&mut markers)
            .await
            .map_err(|_| Failure::Partial)?;
        let status = child.wait().await.map_err(|_| Failure::Partial)?;
        super::judge_helper(&markers, status, true)
    }
}

/// `up --link` or `up --rejoin` on a device that is already installed: the re-joining flow of
/// §7 and §9. The root helper enters the durable re-joining state first; once the device's
/// commit is accepted it pins the new roster and the running agent reloads. This device keeps
/// its enrollment, so nothing is installed and the approved request is not redeemed: the
/// server issues a receipt only for a host row the approval itself created
/// (`issue_approved_machine_join`, infraternal-server `remote_http.rs`), so a redeem here would
/// always be refused and, done before the pin, would leave the device re-joining with its
/// commit already in the roster. `--rejoin --abort` only leaves the re-joining state.
///
/// # Errors
/// The [`Failure`] that ended the re-join; the device stays re-joining after a failed link
/// (§7 "Re-joining" step 5).
pub(super) async fn rejoin(
    server: &Url,
    origin: &str,
    sudo: std::process::Command,
    flags: LinkFlags,
    json_output: bool,
    cancelled: &super::Cancellation,
) -> Result<std::process::ExitCode, Failure> {
    let terminal = open_terminal(flags)?;
    let hostname = super::local_hostname();
    let mut link = match Link::begin(sudo, flags, &hostname, terminal, json_output).await? {
        Begun::Offer(link) => *link,
        Begun::Aborted => return Ok(rejoin_aborted(origin, json_output)),
    };
    approve_rejoin(
        &mut link,
        server,
        &hostname,
        super::JoinMode::System,
        cancelled,
    )
    .await?;
    link.pin().await?;
    Ok(rejoined(origin, json_output))
}

/// The approval half of a re-join: the start request, the link on the terminal, and the wait
/// for the answer and the commit, all inside `cancelled`.
///
/// # Errors
/// The [`Failure`] that ended the wait, or the cancellation.
async fn approve_rejoin(
    link: &mut Link,
    server: &Url,
    hostname: &str,
    mode: super::JoinMode,
    cancelled: &super::Cancellation,
) -> Result<(), Failure> {
    let approval = async {
        // The start request names a key fingerprint for the approval screen. A re-joining
        // device keeps its enrollment and gets no new client key, so it names its identity
        // key, the one the approver sees in the offer.
        let fingerprint = format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD
                .encode(link.offer.identity_key.sha256())
        );
        let body = link.start_body(server, hostname, &fingerprint, mode)?;
        let approval = super::start_approval(server, &body).await?;
        link.show(server, &approval.user_code)?;
        link.wait(server, &approval.poll_token, approval.lifetime)
            .await
    };
    cancelled
        .during(approval)
        .await
        .unwrap_or(Err(Failure::Failed))
}

/// `up --rejoin --abort` on a device with no install: there is no re-joining state to leave.
pub(super) fn nothing_to_abort(json_output: bool) -> std::process::ExitCode {
    super::emit(
        super::CommandResult::new(
            "up",
            super::CommandState::Ready,
            "This device has no install, so it is not re-joining.",
            serde_json::json!({"rejoin": "none"}),
        ),
        json_output,
        super::Exit::Ok,
    )
}

/// The result of `--rejoin --abort` on an installed device.
fn rejoin_aborted(origin: &str, json_output: bool) -> std::process::ExitCode {
    super::emit(
        super::CommandResult::new(
            "up",
            super::CommandState::Ready,
            "This device left the re-joining state and uses its earlier roster again.",
            serde_json::json!({"server": origin, "rejoin": "aborted"}),
        ),
        json_output,
        super::Exit::Ok,
    )
}

/// The result of a finished re-join.
fn rejoined(origin: &str, json_output: bool) -> std::process::ExitCode {
    super::emit(
        super::CommandResult::new(
            "up",
            super::CommandState::Ready,
            "This device joined the roster again.",
            serde_json::json!({"server": origin, "rejoin": "joined"}),
        )
        .with_text_next(vec![
            "Check this device with infraternal status.".to_owned(),
        ]),
        json_output,
        super::Exit::Ok,
    )
}

/// Where a Mac's user-mode install keeps what a join link touches (#876). The infraternal agent
/// runs as the person, so `up` itself holds the key ([`Link::in_process`]).
#[cfg(target_os = "macos")]
pub(super) struct UserInstall<'a> {
    /// The agent's data folder (its enrollment and `node-identity`).
    pub(super) data: &'a Path,
    /// The agent's state folder: its control socket, and its mesh state.
    pub(super) state: &'a Path,
    /// The person's account.
    pub(super) uid: u32,
}

/// The pending join of a fresh user-mode Mac, beside the user install's base folder `base`
/// (never inside it: that folder existing is what "this account has a user install" means to
/// `up`'s preflight).
#[cfg(target_os = "macos")]
pub(super) fn user_join_folder(base: &Path) -> std::path::PathBuf {
    let mut name = base.file_name().unwrap_or_default().to_owned();
    name.push("-join");
    base.with_file_name(name)
}

/// A fresh user-mode Mac's join link (#876): check the terminal, then hold the key in the
/// pending join `join` on a thread of this `up`. The caller runs the link's approval, then
/// takes the settle step with [`Link::served`] and starts the agent through
/// `up_link_helper::activate_settled`.
///
/// # Errors
/// The terminal refuses link mode, or the pending join cannot be opened or offered.
#[cfg(target_os = "macos")]
pub(super) fn user_link(join: &Path, hostname: &str, flags: LinkFlags) -> Result<Link, Failure> {
    let terminal = open_terminal(flags)?;
    let holder =
        pipe::fresh_holder(join, hostname.to_owned(), flags.start_over).map_err(|error| {
            eprintln!("infraternal up: {error}");
            Failure::LocalState
        })?;
    Link::in_process(holder, terminal)
}

/// `up --link` or `--rejoin` on a Mac installed in user mode (#876): the re-joining flow of
/// [`rejoin`], with `up` itself as the key holder, since the agent and its key belong to the
/// person. The running agent is told through its own control folder. Nothing is redeemed.
///
/// # Errors
/// The [`Failure`] that ended the re-join; the Mac stays re-joining after a failed link.
#[cfg(target_os = "macos")]
pub(super) async fn rejoin_in_process(
    server: &Url,
    origin: &str,
    install: UserInstall<'_>,
    flags: LinkFlags,
    json_output: bool,
    cancelled: &super::Cancellation,
) -> Result<std::process::ExitCode, Failure> {
    let local = |error: io::Error| {
        eprintln!("infraternal up: {error}");
        Failure::LocalState
    };
    let terminal = open_terminal(flags)?;
    let home = IdentityHome {
        data: install.data.to_owned(),
        installation: crate::remote::local_enrolled_host(install.data, install.uid)
            .map_err(local)?,
    };
    let control = Some(install.state.to_owned());
    if flags.abort {
        rejoin_state(&home, host_roster::abort_rejoin).map_err(local)?;
        tell_agent(control, "roster.rejoin.abort")
            .await
            .map_err(local)?;
        return Ok(rejoin_aborted(origin, json_output));
    }
    // Starting over is for a pending join; an installed device re-joins instead.
    if flags.start_over || (!flags.rejoin && host_roster::holds_anchor(&home).map_err(local)?) {
        return Err(Failure::Link(crate::up_link::LinkRefusal::AlreadyInRoster));
    }
    rejoin_state(&home, host_roster::enter_rejoin).map_err(local)?;
    tell_agent(control.clone(), "roster.rejoin.enter")
        .await
        .map_err(local)?;
    // The user agent keeps its mesh state in its state folder, as the system one does.
    if !host_roster::set_mesh_folder(install.state.to_owned()) {
        eprintln!("infraternal up: the mesh folder was already named differently");
    }
    let hostname = super::local_hostname();
    let offer = host_roster::own_offer(&home, hostname.clone()).map_err(local)?;
    let mut link = Link::in_process(pipe::Holder::new(home.clone(), offer), terminal)?;
    approve_rejoin(
        &mut link,
        server,
        &hostname,
        super::JoinMode::User(install.uid),
        cancelled,
    )
    .await?;
    let Served::Pin(accepted) = link.served(pipe::PIN).await? else {
        return Err(Failure::Failed);
    };
    host_roster::pin_link_join(&home, &accepted).map_err(local)?;
    tell_agent(control, "roster.rejoin.reload")
        .await
        .map_err(|_| Failure::Partial)
        .inspect_err(|_| {
            eprintln!(
                "This Mac joined, but its infraternal agent did not reload. Log out and back in to restart it."
            );
        })?;
    Ok(rejoined(origin, json_output))
}

/// The Mac link flow's own tests, on a Mac only.
#[cfg(all(test, target_os = "macos"))]
#[path = "up_link_flow_macos_tests.rs"]
mod macos_tests;
