//! What `up`'s server check reached when no usable infraternal server answered (#1123).
//!
//! `up` checks the address with one bounded `/healthz` request before it asks for anything
//! (`check_server`, #802). Its result names one of three classes (unreachable, certificate,
//! not infraternal), each a stable exit code. A person setting up a server needs to know what
//! actually answered to fix it: nothing on the port, a certificate for another name (a proxy
//! that ends TLS), plain HTTP, or another web service. [`Reached`] keeps that, and `up` prints
//! [`Reached::describe`] on the line above its result. The class and the exit code stay as
//! they were; no new wait is added: the same request and the same timeout decide all of it.

use hyper::StatusCode;
use infraternal_link::public_https::HandshakeProblem;
use url::Url;

use super::Failure;
use crate::remote::ClientFailure;

/// What `up`'s server check reached, when it was not a ready infraternal server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reached {
    /// The name didn't resolve.
    NoName,
    /// Something refused the TCP connection: nothing listens on that port.
    Refused,
    /// No TCP connection and no refusal within the check's time, or another socket error.
    NoAnswer,
    /// The TLS handshake failed, and how.
    Tls(HandshakeProblem),
    /// This device couldn't set up its TLS check, so nothing was dialed: the problem is
    /// local, never the server's.
    LocalTls,
    /// TLS completed, but no complete HTTP answer came back: the exchange broke off, the
    /// reply wasn't HTTP, or its body broke off or ran past the check's limit.
    NotHttp,
    /// An HTTP answer came back that isn't an infraternal server's health check.
    Answer(StatusCode),
}

impl Reached {
    /// The class `up` reports, as before #1123: an untrusted handshake is a certificate
    /// failure, another HTTP answer is not infraternal, and everything else is unreachable.
    pub(super) const fn failure(self) -> Failure {
        match self {
            Self::Tls(_) => Failure::Certificate,
            Self::Answer(_) => Failure::NotInfraternal,
            Self::NoName | Self::Refused | Self::NoAnswer | Self::LocalTls | Self::NotHttp => {
                Failure::Unreachable
            }
        }
    }

    /// The reached side of a failed request ([`crate::remote::get_health`]).
    pub(super) fn of_client(failure: ClientFailure) -> Self {
        match failure {
            ClientFailure::Dns(..) => Self::NoName,
            ClientFailure::Connect(std::io::ErrorKind::ConnectionRefused) => Self::Refused,
            ClientFailure::Connect(_) | ClientFailure::SocketOption(_) => Self::NoAnswer,
            ClientFailure::TlsHandshake(problem) => Self::Tls(problem),
            // Building the TLS client fails before any connection is made.
            ClientFailure::TlsConfiguration => Self::LocalTls,
            // After TLS: the HTTP exchange or the answer's body failed. `HttpHandshake` is
            // also what a URL without a host or port gives, before any connection, but `up`
            // only checks an `https` address with a host it already accepted.
            ClientFailure::HttpHandshake | ClientFailure::Request | ClientFailure::ResponseBody => {
                Self::NotHttp
            }
        }
    }

    /// One sentence for a person: what answered at `server`, named by its host and port as
    /// the check dialed them, and what that usually means. The host comes from the URL `up`
    /// already accepted, so it holds no shell or terminal syntax.
    pub(super) fn describe(self, server: &Url) -> String {
        let host = server.host_str().unwrap_or_default();
        let at = match server.port_or_known_default() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        match self {
            Self::NoName => format!("The name {host} could not be looked up."),
            Self::Refused => format!(
                "{at} refused the connection: nothing listens on that port there. Check that the server, or the port 443 pass-through in front of it, is running."
            ),
            Self::NoAnswer => format!(
                "{at} didn't answer: the address may be wrong, or a firewall drops the connection."
            ),
            Self::Tls(HandshakeProblem::WrongName) => format!(
                "{at} answered with a certificate for another name, so another service or a proxy that ends TLS answered, not the server."
            ),
            Self::Tls(HandshakeProblem::UntrustedIssuer) => format!(
                "{at} answered with a certificate from an authority this device doesn't trust."
            ),
            Self::Tls(HandshakeProblem::OutOfDate) => {
                format!("{at} answered with a certificate that has expired or isn't valid yet.")
            }
            Self::Tls(HandshakeProblem::NotTls) => format!(
                "{at} answered, but not with TLS: plain HTTP or another protocol listens on that port."
            ),
            Self::Tls(HandshakeProblem::Closed) => format!(
                "{at} closed the connection during the TLS handshake: a pass-through on that port may have nowhere to send it."
            ),
            Self::Tls(HandshakeProblem::Other) => {
                format!("{at} accepted the connection, but the TLS handshake failed.")
            }
            Self::LocalTls => format!(
                "This device couldn't set up TLS for the check, so {at} wasn't contacted: the problem is this device's TLS or certificate setup, not the server."
            ),
            Self::NotHttp => {
                format!("{at} completed TLS, but no complete HTTP answer came back.")
            }
            Self::Answer(status) => format!(
                "{at} answered the health check with HTTP {}, which isn't an infraternal server's answer: another web service answers at that address.",
                status.as_u16()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    //! Every reached outcome's class and exact sentence (#1123).

    use super::{ClientFailure, Failure, HandshakeProblem, Reached, StatusCode};
    use std::io::ErrorKind;

    /// The address the sentences name.
    fn server() -> url::Url {
        url::Url::parse("https://infra.example.org").unwrap_or_else(|_| unreachable!())
    }

    /// The class of each outcome is the one `up` reported before, so exit codes and the
    /// JSON message don't change.
    #[test]
    fn each_outcome_keeps_its_class() {
        assert_eq!(
            Reached::of_client(ClientFailure::Dns("x", ErrorKind::NotFound)),
            Reached::NoName
        );
        assert_eq!(
            Reached::of_client(ClientFailure::Connect(ErrorKind::ConnectionRefused)),
            Reached::Refused
        );
        assert_eq!(
            Reached::of_client(ClientFailure::Connect(ErrorKind::TimedOut)),
            Reached::NoAnswer
        );
        assert_eq!(
            Reached::of_client(ClientFailure::TlsHandshake(HandshakeProblem::WrongName)),
            Reached::Tls(HandshakeProblem::WrongName)
        );
        assert_eq!(
            Reached::of_client(ClientFailure::TlsConfiguration),
            Reached::LocalTls
        );
        for failure in [
            ClientFailure::HttpHandshake,
            ClientFailure::Request,
            ClientFailure::ResponseBody,
        ] {
            assert_eq!(Reached::of_client(failure), Reached::NotHttp);
        }
        for (reached, failure) in [
            (Reached::NoName, Failure::Unreachable),
            (Reached::Refused, Failure::Unreachable),
            (Reached::NoAnswer, Failure::Unreachable),
            (Reached::LocalTls, Failure::Unreachable),
            (Reached::NotHttp, Failure::Unreachable),
            (Reached::Tls(HandshakeProblem::NotTls), Failure::Certificate),
            (
                Reached::Answer(StatusCode::NOT_FOUND),
                Failure::NotInfraternal,
            ),
        ] {
            assert_eq!(reached.failure(), failure, "{reached:?}");
        }
    }

    /// The sentences, exactly, with the host and port the check dialed.
    #[test]
    fn each_outcome_says_what_answered() {
        let at = "infra.example.org:443";
        for (reached, text) in [
            (
                Reached::NoName,
                "The name infra.example.org could not be looked up.".to_owned(),
            ),
            (
                Reached::Refused,
                format!(
                    "{at} refused the connection: nothing listens on that port there. Check that the server, or the port 443 pass-through in front of it, is running."
                ),
            ),
            (
                Reached::NoAnswer,
                format!(
                    "{at} didn't answer: the address may be wrong, or a firewall drops the connection."
                ),
            ),
            (
                Reached::Tls(HandshakeProblem::WrongName),
                format!(
                    "{at} answered with a certificate for another name, so another service or a proxy that ends TLS answered, not the server."
                ),
            ),
            (
                Reached::Tls(HandshakeProblem::UntrustedIssuer),
                format!(
                    "{at} answered with a certificate from an authority this device doesn't trust."
                ),
            ),
            (
                Reached::Tls(HandshakeProblem::OutOfDate),
                format!("{at} answered with a certificate that has expired or isn't valid yet."),
            ),
            (
                Reached::Tls(HandshakeProblem::NotTls),
                format!(
                    "{at} answered, but not with TLS: plain HTTP or another protocol listens on that port."
                ),
            ),
            (
                Reached::Tls(HandshakeProblem::Closed),
                format!(
                    "{at} closed the connection during the TLS handshake: a pass-through on that port may have nowhere to send it."
                ),
            ),
            (
                Reached::Tls(HandshakeProblem::Other),
                format!("{at} accepted the connection, but the TLS handshake failed."),
            ),
            (
                Reached::LocalTls,
                format!(
                    "This device couldn't set up TLS for the check, so {at} wasn't contacted: the problem is this device's TLS or certificate setup, not the server."
                ),
            ),
            (
                Reached::NotHttp,
                format!("{at} completed TLS, but no complete HTTP answer came back."),
            ),
            (
                Reached::Answer(StatusCode::NOT_FOUND),
                format!(
                    "{at} answered the health check with HTTP 404, which isn't an infraternal server's answer: another web service answers at that address."
                ),
            ),
        ] {
            assert_eq!(reached.describe(&server()), text, "{reached:?}");
        }
        let ported =
            url::Url::parse("https://infra.example.org:8443").unwrap_or_else(|_| unreachable!());
        assert!(
            Reached::Refused
                .describe(&ported)
                .starts_with("infra.example.org:8443 refused")
        );
    }
}
