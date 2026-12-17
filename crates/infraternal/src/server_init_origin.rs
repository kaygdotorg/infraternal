//! Validation and prompting for `infraternal server init --public-origin` (#1053, Q12).
//!
//! Reuses [`infraternal_roster::join_link::canonical_origin`] for bare HTTPS origin parsing and
//! canonicalization, then refuses IPv4 and IPv6 literals (bracketed or not) because browsers
//! refuse passkeys on an IP address.

use infraternal_plugin_api::present::{Glyph, OutputStyle, Tone, question, status_line};
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Refusal message when an operator enters an IP address instead of a domain name.
///
/// Kept to one sentence explaining why, per owner ruling Q12 (#1053).
pub(crate) const IP_ADDRESS_REASON: &str = "Use a domain name instead of an IP address, because browsers refuse passkeys on an IP address.";

/// Refusal message when an operator enters `localhost` or a name under `.localhost`.
///
/// Kept to one sentence explaining why, per round-2 ruling (#1053).
pub(crate) const LOCALHOST_REASON: &str =
    "Use a domain name other than localhost, because other devices can't reach this name.";

/// Short cancellation message when standard input reaches EOF at the interactive prompt (#1053).
pub(crate) const EOF_CANCEL_REASON: &str =
    "No address given; init stopped. Pass --public-origin to skip this question.";

/// Why resolving `--public-origin` did not produce a usable address (#1053, Q12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResolveError {
    /// An explicit `--public-origin` flag failed validation.
    Invalid(String),
    /// Standard input reached EOF at the interactive prompt.
    Cancelled,
    /// Displaying the prompt or reading the line failed.
    Io(String),
}

/// Whether `server init` should interactively ask for `--public-origin` (#1053, Q12).
///
/// Prompts only when both standard input and standard output are terminals and none of
/// `--json`, `--dry-run`, or `--yes` was passed.
#[must_use]
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "five independent terminal and CLI flags"
)]
pub(crate) const fn should_prompt(
    stdin_is_terminal: bool,
    stdout_is_terminal: bool,
    json_output: bool,
    dry_run: bool,
    yes: bool,
) -> bool {
    stdin_is_terminal && stdout_is_terminal && !json_output && !dry_run && !yes
}

/// True when `value` is `<ipv6>%<zone>` (raw `%eth0` or percent-encoded `%25eth0`).
fn is_ipv6_with_zone(value: &str) -> bool {
    let Some((addr, zone)) = value.split_once('%') else {
        return false;
    };
    !zone.is_empty() && addr.parse::<Ipv6Addr>().is_ok()
}

/// True when `input` is a bare IP address, bare `ip:port`, or an `https://` origin whose
/// host is an unbracketed IPv6 literal or an IPv6 literal with a zone ID (`%...`).
fn looks_like_ip_literal(input: &str) -> bool {
    if input.parse::<SocketAddr>().is_ok() {
        return true;
    }
    let bare = input
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(input);
    if bare.parse::<IpAddr>().is_ok() || is_ipv6_with_zone(bare) {
        return true;
    }
    let authority = if let Some((prefix, rest)) = input.split_at_checked(8)
        && prefix.eq_ignore_ascii_case("https://")
    {
        rest.strip_suffix('/').unwrap_or(rest)
    } else {
        input
    };
    if let Some(bracketed) = authority.strip_prefix('[')
        && let Some((inside, after)) = bracketed.split_once(']')
    {
        let port_ok = after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
        return port_ok && is_ipv6_with_zone(inside);
    }
    authority.parse::<Ipv6Addr>().is_ok() || is_ipv6_with_zone(authority)
}

/// True when the authority portion after `://` contains `@` (including empty user info like
/// `https://@example.org`, which `url::Url::parse` silently strips).
fn has_authority_at_sign(input: &str) -> bool {
    let Some((_, rest)) = input.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority.contains('@')
}

/// `input` with `https://` in front when it is a bare name: no scheme, and only letters,
/// digits, `-` and `.` (#1122). Only https is accepted, so a bare name has one meaning and
/// the person need not type the scheme. Anything else (a scheme, a port, a path, user info)
/// comes back unchanged, so [`validate`] refuses `http://`, `name:port` and `name/path` the way
/// it always has; a bare IPv4 address is refused before this is asked.
fn with_https(input: &str) -> std::borrow::Cow<'_, str> {
    let bare = !input.is_empty()
        && input
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.');
    if bare {
        std::borrow::Cow::Owned(format!("https://{input}"))
    } else {
        std::borrow::Cow::Borrowed(input)
    }
}

/// Whether `input`, as typed, is a bare name that [`validate`] gives `https://` (#1122), so
/// the prompt shows the address it made.
fn is_bare_name(input: &str) -> bool {
    let trimmed = input.trim();
    matches!(with_https(trimmed), std::borrow::Cow::Owned(_))
}

/// Validate and canonicalize a `--public-origin` value for `server init` (#1053, Q12).
///
/// A bare domain name such as `ssh.home.example.org` is taken as `https://` plus that name
/// (#1122). Accepts any domain name (public or private, except `localhost` and `*.localhost`) over
/// `https://` with an optional non-zero port, using
/// [`infraternal_roster::join_link::canonical_origin`] and
/// [`infraternal_roster::join_link::is_canonical_origin`] as one source of truth. Refuses IPv4
/// and IPv6 addresses (bracketed, unbracketed, bare `ip:port`, or with zone IDs), `localhost`
/// names, non-`https` schemes, paths, queries, fragments, user info (including empty `@`), and
/// empty hosts.
///
/// # Errors
///
/// Returns a plain-English error explaining why the value was refused.
pub(crate) fn validate(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(
            "Enter the server's https address, such as https://ssh.home.example.org.".to_owned(),
        );
    }
    if has_authority_at_sign(trimmed) {
        return Err(
            "The address must not include user info (remove everything up to @).".to_owned(),
        );
    }
    if looks_like_ip_literal(trimmed) {
        return Err(IP_ADDRESS_REASON.to_owned());
    }
    let canonical = infraternal_roster::join_link::canonical_origin(&with_https(trimmed)).map_err(|error| {
        match error {
            infraternal_roster::join_link::LinkError::Origin("scheme is not https") => {
                "The address must start with https://.".to_owned()
            }
            infraternal_roster::join_link::LinkError::Origin("carries user info") => {
                "The address must not include user info (remove everything up to @).".to_owned()
            }
            infraternal_roster::join_link::LinkError::Origin(
                "carries a path, query or fragment",
            ) => "The address must not include a path, query, or fragment; use only https://name[:port]."
                .to_owned(),
            infraternal_roster::join_link::LinkError::Origin("empty host" | "no host") => {
                "The address must include a domain name, such as https://ssh.home.example.org."
                    .to_owned()
            }
            _ => "Use an https address such as https://ssh.home.example.org.".to_owned(),
        }
    })?;
    let parsed = url::Url::parse(&canonical)
        .map_err(|_| "Use an https address such as https://ssh.home.example.org.".to_owned())?;
    let domain = match parsed.host() {
        Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => return Err(IP_ADDRESS_REASON.to_owned()),
        Some(url::Host::Domain(domain)) => domain,
        None => {
            return Err(
                "The address must include a domain name, such as https://ssh.home.example.org."
                    .to_owned(),
            );
        }
    };
    if domain == "localhost" || domain.ends_with(".localhost") {
        return Err(LOCALHOST_REASON.to_owned());
    }
    if !infraternal_roster::join_link::is_canonical_origin(&canonical) {
        return Err(
            "Use a valid domain name and non-zero port, such as https://ssh.home.example.org."
                .to_owned(),
        );
    }
    Ok(canonical)
}

/// Resolve `--public-origin` for `server init`, prompting interactively when absent (#1053, Q12).
///
/// When `existing` is `Some`, validates and canonicalizes it without prompting. When `existing`
/// is `None` and `interactive` is `true`, renders the question through
/// [`infraternal_plugin_api::present::question`] and re-asks after any invalid answer with
/// [`infraternal_plugin_api::present::status_line`]. A bare name gets a line saying which
/// `https://` address it became (#1122). When `existing` is `None` and `interactive`
/// is `false`, returns `Ok(None)` so `server init` keeps its non-interactive behavior.
///
/// # Errors
///
/// Returns [`ResolveError::Invalid`] if `existing` is invalid, [`ResolveError::Cancelled`] if
/// input reaches EOF before a valid address is entered, or [`ResolveError::Io`] on I/O failure.
pub(crate) fn resolve(
    existing: Option<&str>,
    interactive: bool,
    style: OutputStyle,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> Result<Option<String>, ResolveError> {
    if let Some(origin) = existing {
        return validate(origin).map(Some).map_err(ResolveError::Invalid);
    }
    if !interactive {
        return Ok(None);
    }
    let prompt = question(
        "Server web address?",
        "for example https://ssh.home.example.org",
        style.unicode,
        style.color,
    );
    loop {
        write!(writer, "{prompt}")
            .and_then(|()| writer.flush())
            .map_err(|_| {
                ResolveError::Io("the server address prompt could not be displayed".to_owned())
            })?;
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|_| ResolveError::Io("the server address could not be read".to_owned()))?;
        if read == 0 {
            let _ = writeln!(writer);
            return Err(ResolveError::Cancelled);
        }
        match validate(&line) {
            Ok(canonical) => {
                if is_bare_name(&line) {
                    let used = status_line(
                        Glyph::Done,
                        Tone::Good,
                        &format!("Using {canonical}."),
                        style.unicode,
                        style.color,
                    );
                    writeln!(writer, "{used}").map_err(|_| {
                        ResolveError::Io(
                            "the server address prompt could not be displayed".to_owned(),
                        )
                    })?;
                }
                return Ok(Some(canonical));
            }
            Err(problem) => {
                let refusal = status_line(
                    Glyph::Failed,
                    Tone::Failure,
                    &problem,
                    style.unicode,
                    style.color,
                );
                writeln!(writer, "{refusal}").map_err(|_| {
                    ResolveError::Io("the server address prompt could not be displayed".to_owned())
                })?;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests assert exact validation results")]
mod tests {
    //! Unit tests for `server init --public-origin` validation (#1053, Q12).

    use super::{
        EOF_CANCEL_REASON, IP_ADDRESS_REASON, LOCALHOST_REASON, ResolveError, resolve,
        should_prompt, validate,
    };
    use infraternal_plugin_api::present::{ColorDepth, OutputStyle, ProgressMode};
    use std::io::{self, BufRead, Cursor, Read};

    /// A `BufRead` wrapper that panics if read again after returning EOF, so a mutant that
    /// loops on EOF fails the test immediately instead of hanging until timeout.
    struct LimitedReader<R> {
        inner: R,
        eof_seen: bool,
    }

    impl<R> LimitedReader<R> {
        /// Wrap `inner` with an EOF guard.
        const fn new(inner: R) -> Self {
            Self {
                inner,
                eof_seen: false,
            }
        }
    }

    impl<R: Read> Read for LimitedReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(!self.eof_seen, "prompt looped after EOF");
            let count = self.inner.read(buf)?;
            if count == 0 {
                self.eof_seen = true;
            }
            Ok(count)
        }
    }

    impl<R: BufRead> BufRead for LimitedReader<R> {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            assert!(!self.eof_seen, "prompt looped after EOF");
            let buf = self.inner.fill_buf()?;
            if buf.is_empty() {
                self.eof_seen = true;
            }
            Ok(buf)
        }

        fn consume(&mut self, amt: usize) {
            self.inner.consume(amt);
        }
    }

    /// Plain ASCII output style for deterministic prompt tests.
    fn plain_style() -> OutputStyle {
        OutputStyle::detect(false)
    }

    /// Public and private domain names with optional ports are accepted and canonicalized.
    #[test]
    fn accepts_public_private_and_ported_domains() {
        assert_eq!(
            validate("https://infra.example.org").unwrap(),
            "https://infra.example.org"
        );
        assert_eq!(
            validate("  https://Infra.Example.ORG/  ").unwrap(),
            "https://infra.example.org"
        );
        assert_eq!(
            validate("https://ssh.home.example.org").unwrap(),
            "https://ssh.home.example.org"
        );
        assert_eq!(
            validate("https://box.internal").unwrap(),
            "https://box.internal"
        );
        assert_eq!(
            validate("https://ssh.home.example.org:8443").unwrap(),
            "https://ssh.home.example.org:8443"
        );
        assert_eq!(
            validate("https://ssh.home.example.org:443").unwrap(),
            "https://ssh.home.example.org"
        );
    }

    /// A bare domain name is taken as https plus that name (#1122), canonicalized like any
    /// other answer; a bare IP address or `localhost` keeps its own refusal.
    #[test]
    fn a_bare_domain_name_becomes_https() {
        assert_eq!(
            validate("ssh.home.example.org").unwrap(),
            "https://ssh.home.example.org"
        );
        assert_eq!(
            validate("  Infra.Example.ORG\n").unwrap(),
            "https://infra.example.org"
        );
        assert_eq!(validate("box.internal").unwrap(), "https://box.internal");
        assert_eq!(validate("192.0.2.1").unwrap_err(), IP_ADDRESS_REASON);
        assert_eq!(validate("localhost").unwrap_err(), LOCALHOST_REASON);
        assert_eq!(validate("app.localhost").unwrap_err(), LOCALHOST_REASON);
    }

    /// Only a bare name gains a scheme: http, a port, a path, a query and user info without
    /// `https://` are refused as before (Q12, #1122).
    #[test]
    fn a_bare_name_with_more_than_a_name_is_refused() {
        for input in [
            "http://ssh.home.example.org",
            "ssh.home.example.org:8443",
            "ssh.home.example.org/app",
            "ssh.home.example.org?next=/",
            "user@ssh.home.example.org",
            "ftp://ssh.home.example.org",
            "foo_bar.example",
            "a..b.example",
        ] {
            assert!(validate(input).is_err(), "expected refusal for {input:?}");
        }
        assert_eq!(
            validate("http://ssh.home.example.org").unwrap_err(),
            "The address must start with https://."
        );
    }

    /// IPv4, unbracketed IPv6, and bracketed IPv6 addresses are refused with the passkey reason.
    #[test]
    fn refuses_ipv4_ipv6_and_bracketed_ipv6_addresses() {
        for input in [
            "https://192.0.2.1",
            "https://127.0.0.1:8443",
            "192.0.2.1",
            "https://2001:db8::1",
            "https://::1",
            "2001:db8::1",
            "https://[2001:db8::1]",
            "https://[::1]:8443",
            "[2001:db8::1]",
        ] {
            let error = validate(input).unwrap_err();
            assert_eq!(error, IP_ADDRESS_REASON, "input: {input}");
            assert!(
                error.contains("browsers refuse passkeys on an IP address"),
                "input: {input}, error: {error}"
            );
        }
    }

    /// Non-https schemes, paths, queries, fragments, and empty hosts are refused.
    #[test]
    fn refuses_http_paths_and_empty_origins() {
        for input in [
            "http://infra.example.org",
            "http://ssh.home.example.org:8443",
            "https://infra.example.org/app",
            "https://infra.example.org?next=/",
            "https://infra.example.org#section",
            "https://user:pass@infra.example.org",
            "",
            "   ",
            "https://",
            "https://:8443",
            "https://.",
        ] {
            assert!(validate(input).is_err(), "expected refusal for {input:?}");
        }
    }

    /// Non-canonical domain shapes and port 0 are refused via `is_canonical_origin`.
    #[test]
    fn refuses_non_canonical_domains_and_port_zero() {
        for input in [
            "https://.example.org",
            "https://a..b.example",
            "https://foo!bar.example",
            "https://foo_bar.example",
            "https://ssh.home.example.org:0",
        ] {
            assert!(validate(input).is_err(), "expected refusal for {input:?}");
        }
    }

    /// `localhost` and `*.localhost` are refused because other devices cannot reach them.
    #[test]
    fn refuses_localhost_and_subdomains() {
        for input in [
            "https://localhost",
            "https://localhost:8443",
            "https://LOCALHOST.",
            "https://app.localhost",
            "https://a.b.localhost:8443",
        ] {
            let error = validate(input).unwrap_err();
            assert_eq!(error, LOCALHOST_REASON, "input: {input}");
            assert!(
                error.contains("other devices can't reach this name"),
                "input: {input}, error: {error}"
            );
        }
        assert_eq!(
            validate("https://mylocalhost.example.org").unwrap(),
            "https://mylocalhost.example.org"
        );
    }

    /// IPv6 zone IDs and bare `ip:port` inputs receive the IP-address refusal sentence.
    #[test]
    fn refuses_ipv6_zone_ids_and_bare_ip_ports() {
        for input in [
            "https://[fe80::1%25eth0]",
            "https://[fe80::1%25eth0]:8443",
            "https://fe80::1%eth0",
            "fe80::1%eth0",
            "[fe80::1%eth0]:8443",
            "192.0.2.1:8443",
            "[::1]:8443",
        ] {
            let error = validate(input).unwrap_err();
            assert_eq!(error, IP_ADDRESS_REASON, "input: {input}");
        }
    }

    /// Empty userinfo (`https://@host`) is refused instead of silently stripped.
    #[test]
    fn refuses_empty_userinfo() {
        for input in [
            "https://@ssh.home.example.org",
            "https://:@ssh.home.example.org",
        ] {
            assert!(validate(input).is_err(), "expected refusal for {input:?}");
        }
    }

    /// Prompting requires both terminals and none of `--json`, `--dry-run`, or `--yes`.
    #[test]
    fn should_prompt_requires_tty_and_no_non_interactive_flags() {
        assert!(should_prompt(true, true, false, false, false));
        assert!(!should_prompt(false, true, false, false, false));
        assert!(!should_prompt(true, false, false, false, false));
        assert!(!should_prompt(true, true, true, false, false));
        assert!(!should_prompt(true, true, false, true, false));
        assert!(!should_prompt(true, true, false, false, true));
    }

    /// An interactive run with no `--public-origin` shows one plain prompt and accepts a domain.
    #[test]
    fn interactive_run_prompts_when_origin_is_absent() {
        let mut reader = Cursor::new(b"https://ssh.home.example.org\n".as_slice());
        let mut writer = Vec::new();
        let origin = resolve(None, true, plain_style(), &mut reader, &mut writer).unwrap();
        assert_eq!(origin.as_deref(), Some("https://ssh.home.example.org"));
        let output = String::from_utf8(writer).unwrap();
        assert!(
            output.contains("Server web address? (for example https://ssh.home.example.org) "),
            "expected prompt in output: {output:?}"
        );
    }

    /// At the prompt a bare name is accepted and the address it became is shown, exactly;
    /// an answer typed with `https://` shows no such line (#1122).
    #[test]
    fn interactive_bare_name_shows_the_address_it_became() {
        let mut reader = Cursor::new(b"ssh.home.example.org\n".as_slice());
        let mut writer = Vec::new();
        let origin = resolve(None, true, plain_style(), &mut reader, &mut writer).unwrap();
        assert_eq!(origin.as_deref(), Some("https://ssh.home.example.org"));
        let output = String::from_utf8(writer).unwrap();
        assert_eq!(
            output,
            "Server web address? (for example https://ssh.home.example.org) Using https://ssh.home.example.org.\n"
        );

        let mut reader = Cursor::new(b"https://ssh.home.example.org\n".as_slice());
        let mut writer = Vec::new();
        resolve(None, true, plain_style(), &mut reader, &mut writer).unwrap();
        let output = String::from_utf8(writer).unwrap();
        assert!(!output.contains("Using "), "{output:?}");
    }

    /// An interactive run refuses an IP address with the passkey reason and re-asks until valid.
    #[test]
    fn interactive_run_reasks_on_ip_address() {
        let mut reader = Cursor::new(
            b"https://192.0.2.1\nhttps://[2001:db8::1]\nhttps://ssh.home.example.org:8443\n"
                .as_slice(),
        );
        let mut writer = Vec::new();
        let origin = resolve(None, true, plain_style(), &mut reader, &mut writer).unwrap();
        assert_eq!(origin.as_deref(), Some("https://ssh.home.example.org:8443"));
        let output = String::from_utf8(writer).unwrap();
        assert_eq!(
            output.matches(IP_ADDRESS_REASON).count(),
            2,
            "expected IP refusal twice in output: {output:?}"
        );
        assert_eq!(
            output.matches("Server web address?").count(),
            3,
            "expected three prompts in output: {output:?}"
        );
    }

    /// UTF-8 terminals render the `?` question mark and `✗` failed mark via `present`.
    #[test]
    fn unicode_style_renders_question_and_failed_marks() {
        let style = OutputStyle {
            unicode: true,
            color: ColorDepth::None,
            hyperlinks: false,
            progress: ProgressMode::Off,
        };
        let mut reader =
            Cursor::new(b"https://192.0.2.1\nhttps://ssh.home.example.org\n".as_slice());
        let mut writer = Vec::new();
        let origin = resolve(None, true, style, &mut reader, &mut writer).unwrap();
        assert_eq!(origin.as_deref(), Some("https://ssh.home.example.org"));
        let output = String::from_utf8(writer).unwrap();
        assert!(
            output.contains("? Server web address? (for example https://ssh.home.example.org) "),
            "expected Unicode question mark in output: {output:?}"
        );
        assert!(
            output.contains(&format!("✗ {IP_ADDRESS_REASON}\n")),
            "expected Unicode failed mark in output: {output:?}"
        );
    }

    /// EOF at the prompt stops immediately without looping and uses the dedicated cancel message.
    #[test]
    fn eof_at_prompt_stops_without_looping() {
        let mut reader = LimitedReader::new(Cursor::new(b"".as_slice()));
        let mut writer = Vec::new();
        let error = resolve(None, true, plain_style(), &mut reader, &mut writer).unwrap_err();
        assert_eq!(error, ResolveError::Cancelled);
        assert_eq!(
            EOF_CANCEL_REASON,
            "No address given; init stopped. Pass --public-origin to skip this question."
        );
        let output = String::from_utf8(writer).unwrap();
        assert!(
            output.ends_with('\n'),
            "expected newline on EOF: {output:?}"
        );
    }

    /// A bad answer followed by EOF stops after one refusal without looping.
    #[test]
    fn bad_answer_then_eof_stops_after_one_refusal() {
        let mut reader = LimitedReader::new(Cursor::new(b"https://192.0.2.1\n".as_slice()));
        let mut writer = Vec::new();
        let error = resolve(None, true, plain_style(), &mut reader, &mut writer).unwrap_err();
        assert_eq!(error, ResolveError::Cancelled);
        let output = String::from_utf8(writer).unwrap();
        assert_eq!(
            output.matches(IP_ADDRESS_REASON).count(),
            1,
            "expected one refusal before EOF: {output:?}"
        );
    }

    /// A non-interactive run with no `--public-origin` does not prompt and returns `None`.
    #[test]
    fn non_interactive_run_skips_prompt_when_origin_is_absent() {
        let mut reader = Cursor::new(b"".as_slice());
        let mut writer = Vec::new();
        let origin = resolve(None, false, plain_style(), &mut reader, &mut writer).unwrap();
        assert_eq!(origin, None);
        assert_eq!(writer, Vec::<u8>::new(), "nothing is written");
    }

    /// An explicit `--public-origin` validates directly without prompting.
    #[test]
    fn explicit_origin_validates_without_prompting() {
        let mut reader = Cursor::new(b"".as_slice());
        let mut writer = Vec::new();
        let origin = resolve(
            Some("https://ssh.home.example.org"),
            true,
            plain_style(),
            &mut reader,
            &mut writer,
        )
        .unwrap();
        assert_eq!(origin.as_deref(), Some("https://ssh.home.example.org"));
        assert_eq!(writer, Vec::<u8>::new(), "nothing is written");

        let mut reader = Cursor::new(b"".as_slice());
        let mut writer = Vec::new();
        let error = resolve(
            Some("https://192.0.2.1"),
            true,
            plain_style(),
            &mut reader,
            &mut writer,
        )
        .unwrap_err();
        assert_eq!(error, ResolveError::Invalid(IP_ADDRESS_REASON.to_owned()));
        assert_eq!(writer, Vec::<u8>::new(), "nothing is written");
    }
}
