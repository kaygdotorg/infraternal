//! Starts the server's device connections from retained public trust, never from an argv signing key or implicit CA generation [168], #78.
//!
//! Every server with the remote plugin runs them: the CA trust, enrollment, the web port's
//! device link (`/remote/agent`) and the relay on its host. `--remote-listen` only adds an
//! optional direct listener as a faster path; devices never need it (owner ruling Q15 option C,
//! #1053).

use clap::Args;
use std::{net::SocketAddr, path::PathBuf};

/// Server command-line options for remote serving: leg B and the relay role (D402).
#[derive(Debug, Default, Args)]
pub(crate) struct Options {
    /// Optional direct listener for devices, QUIC and TCP/TLS, as an extra fast path. Without
    /// it devices link through the web port's `/remote/agent` (Q15, #1053). `0.0.0.0:<port>`
    /// binds every address and is advertised as the public origin's host (Q16).
    #[arg(long, global = true)]
    #[cfg_attr(feature = "remote", arg(long_help = infraternal_plugin_remote::SERVE.help()))]
    pub remote_listen: Option<SocketAddr>,
    /// Private directory containing retained public issuer.pem (XDG default).
    #[arg(long, global = true)]
    pub remote_ca_dir: Option<PathBuf>,
    /// UDP port for the relay on the server's host instead of the default 443 (D402, D416).
    #[arg(long, global = true, conflicts_with = "no_relay")]
    pub relay_port: Option<u16>,
    /// Turn off the relay that runs on the server's host by default (D416, 2026-12-09).
    #[arg(long, global = true)]
    pub no_relay: bool,
}

/// The UDP port the server host's relay binds when the operator names none.
///
/// D391 puts the first relays on port 443 so they look like ordinary HTTPS/QUIC traffic and
/// pass networks that only allow web ports; D402 Q1 ships the QUIC relay first, which is UDP.
/// There is no silent fallback to another port: a relay on a random port would be published
/// and work, but would quietly lose the reason for 443. A taken port is reported loudly by the
/// node and the coordinator instead, naming `--relay-port` and `--no-relay` as the fixes.
pub(crate) const DEFAULT_RELAY_PORT: u16 = 443;

impl Options {
    /// The UDP port the server host's relay runs on, or `None` when it is off.
    ///
    /// Every server serves devices, so its host runs a relay by default (owner, 2026-12-09,
    /// D416), with or without `--remote-listen` (Q15, #1053). `--no-relay` turns it off;
    /// `--relay-port` moves it.
    pub(crate) fn relay_port_in_effect(&self) -> Option<u16> {
        if self.no_relay {
            return None;
        }
        Some(self.relay_port.unwrap_or(DEFAULT_RELAY_PORT))
    }

    /// The action a failed server start is reported against: remote serving whenever the
    /// build serves devices (every server with the remote plugin, Q15), plain serving otherwise.
    pub(crate) fn action_id(&self) -> &'static str {
        #[cfg(feature = "remote")]
        {
            infraternal_plugin_remote::SERVE.id
        }
        #[cfg(not(feature = "remote"))]
        {
            if self.remote_listen.is_none() {
                "server.serve"
            } else {
                "remote.server.serve"
            }
        }
    }
}

/// How the remote server loop exited: cleanly stopped or replacing itself in place.
pub(crate) enum Outcome {
    Stopped,
    #[cfg(feature = "remote")]
    Restart(Box<crate::restart::Replacement>),
}

/// Serve the remote server with this configuration and options.
pub(crate) async fn serve(
    config: infraternal_server::ServerConfig,
    options: Options,
) -> Result<Outcome, infraternal_server::ServerError> {
    #[cfg(feature = "remote")]
    {
        // The relay runs in the server host's infraternal agent, never in this process, with
        // a leaf this server keeps (D402 Q4, D416, D436). It is on unless `--no-relay`.
        #[cfg(feature = "plugin-mesh")]
        if let Some(port) = options.relay_port_in_effect() {
            // The relay runs in the embedded infraternal agent, which a server without root
            // runs without root too (D436). It cannot bind the relay's low UDP port itself;
            // the system install hands it a socket unit instead (#892 plan r8). Root is never
            // the answer, so the warning names the install command, said once instead of a
            // silent gap. It is said only when that gap is real: no relay socket was passed,
            // and the infraternal agent will not bind the port itself (socket-activated, or a
            // port below 1024; plan r10). A development run on a high port binds as before.
            #[cfg(unix)]
            if !nix::unistd::Uid::effective().is_root()
                && !config.inherited.has_relay_socket()
                && infraternal_plugin_mesh::relay_list::needs_socket_unit(
                    port,
                    false,
                    config.inherited.activated(),
                )
            {
                tracing::warn!(
                    port,
                    "relay: not running: the relay needs its socket unit to use UDP port {port} \
                     without root, and this server has none, so other devices get no relay \
                     from it. Reinstall with `sudo infraternal server init --system`, or pass \
                     --no-relay to say it should have none"
                );
            }
            infraternal_server::relay_role::enable(port);
        }
        infraternal_server::ca_memory::initialize_private_key_memory_for(&config.data_dir)?;
        // Detach private stdin before cold_start can return an error or perform
        // any configuration I/O; install only after retained trust is available.
        let inherited = infraternal_server::ca_handoff::receive_stdin();
        // An update switch in flight is settled before anything opens the database:
        // the previous release puts back its D295 copy here (#211 S4).
        #[cfg(feature = "release")]
        if infraternal_server::update_apply::startup(&config.data_dir).is_err() {
            return Err(infraternal_server::ServerError::UpdateTrial);
        }
        // Device connections start on every server; `--remote-listen` only adds the direct
        // listener (Q15, #1053).
        let remote = infraternal_server::RemoteStartup {
            listen: options.remote_listen,
            ca_dir: options.remote_ca_dir,
        }
        .cold_start(&config)?;
        let warm = if let (Ok(inherited), Some(authority)) =
            (inherited, remote.ca_administration.as_ref())
        {
            inherited.install(&authority.memory_source()).is_ok()
        } else {
            false
        };
        // Correlate the successor's actual retained-trust installation result
        // with the predecessor's request record using the unchanged service PID.
        tracing::info!(
            service_pid = std::process::id(),
            outcome = if warm { "warm" } else { "cold" },
            "server_ca_startup"
        );

        // The restart and update paths take the CA source as optional; here it always exists.
        let source = Some(remote.enrollment.source.clone());
        // Updates must keep the CA if it is unlocked at switch time, whether it came
        // through the handoff or a passkey unlocked it later (D217, #211 S4).
        #[cfg(feature = "release")]
        if let Some(source) = source.clone() {
            infraternal_server::update_apply::set_ca_probe(Box::new(move || {
                source
                    .subscribe_locked()
                    .is_some_and(|locked| !*locked.borrow())
            }));
        }
        let control = crate::restart::Control::start_with_clock(
            &config.data_dir,
            remote.clock_health.clone(),
        );
        // The auto-update's switches mirror Mesh state from this folder (#211 S4, #489).
        #[cfg(feature = "release")]
        let data_dir = config.data_dir.clone();
        let serving = infraternal_server::serve_with_remote(config, remote);
        let mut control = match control {
            Ok(control) => control,
            Err(error) => {
                // The private convenience endpoint is not a dependency of the
                // HTTP server or retained public CA verification.
                tracing::warn!(error_kind = ?error.kind(), "server restart control unavailable; continuing without its socket");
                return serving.await.map(|()| Outcome::Stopped);
            }
        };
        tokio::pin!(serving);
        // The auto-updater's switches use this same loop and handoff (#211 S4).
        #[cfg(feature = "release")]
        let mut switches = infraternal_server::update_apply::switch_requests();
        loop {
            #[cfg(feature = "release")]
            let switch = switches.recv();
            #[cfg(not(feature = "release"))]
            let switch = std::future::pending::<Option<()>>();
            tokio::select! {
                result = &mut serving => {
                    // A new release on trial that cannot serve (a failed migration, for
                    // example) undoes itself warm instead of exiting cold (#211 S4).
                    #[cfg(feature = "release")]
                    if result.is_err()
                        && let Some(replacement) = crate::restart::failed_start(source.as_ref(), &data_dir)
                    {
                        return Ok(Outcome::Restart(Box::new(replacement)));
                    }
                    return result.map(|()| Outcome::Stopped);
                }
                Some(request) = switch => {
                    #[cfg(feature = "release")]
                    if let Some(replacement) = crate::restart::switch(request, source.as_ref(), &data_dir) {
                        return Ok(Outcome::Restart(Box::new(replacement)));
                    }
                    #[cfg(not(feature = "release"))]
                    let () = request;
                }
                replacement = control.requested(source.as_ref()) => {
                    match replacement {
                        Ok(replacement) => return Ok(Outcome::Restart(Box::new(replacement))),
                        Err(error) => {
                            tracing::warn!(error_kind = ?error.kind(), "server restart control failed; continuing to serve");
                            // Keep serving; back off if accept repeatedly fails.
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(feature = "remote"))]
    {
        if options.remote_listen.is_some() {
            return Err(infraternal_server::ServerError::InvalidConfiguration);
        }
        #[cfg(target_os = "linux")]
        if let Ok(socket) = crate::server_control::Socket::bind(&config.data_dir) {
            let data = config.data_dir.clone();
            let serving = infraternal_server::serve(config);
            tokio::pin!(serving);
            return tokio::select! {
                result = &mut serving => result,
                _ = crate::server_control::serve_database(socket, &data) => serving.await,
            }
            .map(|()| Outcome::Stopped);
        }
        infraternal_server::serve(config)
            .await
            .map(|()| Outcome::Stopped)
    }
}

/// Exercises the failed-control path without treating the test harness as a server executable.
#[cfg(all(test, feature = "remote"))]
async fn serve_behind_control<F>(
    data_dir: PathBuf,
    serving: F,
) -> Result<Outcome, infraternal_server::ServerError>
where
    F: std::future::Future<Output = Result<(), infraternal_server::ServerError>> + Send,
{
    match crate::restart::Control::start(&data_dir) {
        Ok(_) => panic!("test fixture requires an unavailable restart control endpoint"),
        Err(error) => {
            tracing::warn!(error_kind = ?error.kind(), "server restart control unavailable; continuing without its socket");
            serving.await.map(|()| Outcome::Stopped)
        }
    }
}

#[cfg(test)]
#[path = "remote_server_tests.rs"]
mod tests;
