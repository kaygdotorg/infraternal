//! Validation and prompting for `infraternal server init --public-origin` (#1053, Q12).
//!
//! Reuses [`infraternal_roster::join_link::canonical_origin`] for bare HTTPS origin parsing and
//! canonicalization, then refuses IPv4 and IPv6 literals (bracketed or not) because browsers
//! refuse passkeys on an IP address.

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

/// Validate and canonicalize a `--public-origin` value for `server init` (#1053, Q12).
///
/// Accepts any domain name (public or private, except `localhost` and `*.localhost`) over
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
    let canonical = infraternal_roster::join_link::canonical_origin(trimmed).map_err(|error| {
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
/// is `None` and `interactive` is `true` (both stdin and stdout are terminals), asks once in plain
/// text and re-asks on invalid answers. When `existing` is `None` and `interactive` is `false`,
/// returns `Ok(None)` so `server init` keeps its non-interactive behavior.
///
/// # Errors
///
/// Returns an error if `existing` is invalid, if the prompt or input I/O fails, or if input ends
/// before a valid address is entered.
pub(crate) fn resolve(
    existing: Option<&str>,
    interactive: bool,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> Result<Option<String>, String> {
    if let Some(origin) = existing {
        return validate(origin).map(Some);
    }
    if !interactive {
        return Ok(None);
    }
    loop {
        write!(
            writer,
            "Server https address (for example https://ssh.home.example.org): "
        )
        .and_then(|()| writer.flush())
        .map_err(|_| "the server address prompt could not be displayed".to_owned())?;
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|_| "the server address could not be read".to_owned())?;
        if read == 0 {
            return Err("setup was cancelled; no server service was created".to_owned());
        }
        match validate(&line) {
            Ok(canonical) => return Ok(Some(canonical)),
            Err(problem) => {
                writeln!(writer, "{problem}")
                    .map_err(|_| "the server address prompt could not be displayed".to_owned())?;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests assert exact validation results")]
mod tests {
    //! Unit tests for `server init --public-origin` validation (#1053, Q12).

    use super::{IP_ADDRESS_REASON, LOCALHOST_REASON, resolve, validate};
    use std::io::Cursor;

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

    /// An interactive run with no `--public-origin` shows one plain prompt and accepts a domain.
    #[test]
    fn interactive_run_prompts_when_origin_is_absent() {
        let mut reader = Cursor::new(b"https://ssh.home.example.org\n".as_slice());
        let mut writer = Vec::new();
        let origin = resolve(None, true, &mut reader, &mut writer).unwrap();
        assert_eq!(origin.as_deref(), Some("https://ssh.home.example.org"));
        let output = String::from_utf8(writer).unwrap();
        assert!(
            output.contains("Server https address"),
            "expected prompt in output: {output:?}"
        );
    }

    /// An interactive run refuses an IP address with the passkey reason and re-asks until valid.
    #[test]
    fn interactive_run_reasks_on_ip_address() {
        let mut reader = Cursor::new(
            b"https://192.0.2.1\nhttps://[2001:db8::1]\nhttps://ssh.home.example.org:8443\n"
                .as_slice(),
        );
        let mut writer = Vec::new();
        let origin = resolve(None, true, &mut reader, &mut writer).unwrap();
        assert_eq!(origin.as_deref(), Some("https://ssh.home.example.org:8443"));
        let output = String::from_utf8(writer).unwrap();
        assert_eq!(
            output.matches(IP_ADDRESS_REASON).count(),
            2,
            "expected IP refusal twice in output: {output:?}"
        );
        assert_eq!(
            output.matches("Server https address").count(),
            3,
            "expected three prompts in output: {output:?}"
        );
    }

    /// A non-interactive run with no `--public-origin` does not prompt and returns `None`.
    #[test]
    fn non_interactive_run_skips_prompt_when_origin_is_absent() {
        let mut reader = Cursor::new(b"".as_slice());
        let mut writer = Vec::new();
        let origin = resolve(None, false, &mut reader, &mut writer).unwrap();
        assert_eq!(origin, None);
        assert!(writer.is_empty());
    }

    /// An explicit `--public-origin` validates directly without prompting.
    #[test]
    fn explicit_origin_validates_without_prompting() {
        let mut reader = Cursor::new(b"".as_slice());
        let mut writer = Vec::new();
        let origin = resolve(
            Some("https://ssh.home.example.org"),
            true,
            &mut reader,
            &mut writer,
        )
        .unwrap();
        assert_eq!(origin.as_deref(), Some("https://ssh.home.example.org"));
        assert!(writer.is_empty());

        let mut reader = Cursor::new(b"".as_slice());
        let mut writer = Vec::new();
        let error = resolve(Some("https://192.0.2.1"), true, &mut reader, &mut writer).unwrap_err();
        assert_eq!(error, IP_ADDRESS_REASON);
        assert!(writer.is_empty());
    }
}
