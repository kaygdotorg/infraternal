//! Validation and prompting for `infraternal server init --public-origin` (#1053, Q12).
//!
//! Reuses [`infraternal_roster::join_link::canonical_origin`] for bare HTTPS origin parsing and
//! canonicalization, then refuses IPv4 and IPv6 literals (bracketed or not) because browsers
//! refuse passkeys on an IP address.

use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv6Addr};

/// Refusal message when an operator enters an IP address instead of a domain name.
///
/// Kept to one sentence explaining why, per owner ruling Q12 (#1053).
pub(crate) const IP_ADDRESS_REASON: &str = "Use a domain name instead of an IP address, because browsers refuse passkeys on an IP address.";

/// Validate and canonicalize a `--public-origin` value for `server init` (#1053, Q12).
///
/// Accepts any domain name (public or private) over `https://` with an optional port, using
/// [`infraternal_roster::join_link::canonical_origin`] for scheme, host, port, and bare-origin
/// rules. Refuses IPv4 and IPv6 addresses (bracketed or unbracketed), non-`https` schemes,
/// paths, queries, fragments, user info, and empty hosts.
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
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    if bare.parse::<IpAddr>().is_ok() {
        return Err(IP_ADDRESS_REASON.to_owned());
    }
    // Check unbracketed IPv6 after `https://` before URL parsing, because URL syntax requires
    // brackets around IPv6 literals and would otherwise fail with a generic parse error.
    if let Some((prefix, rest)) = trimmed.split_at_checked(8)
        && prefix.eq_ignore_ascii_case("https://")
    {
        let host_part = rest.strip_suffix('/').unwrap_or(rest);
        if host_part.parse::<Ipv6Addr>().is_ok() {
            return Err(IP_ADDRESS_REASON.to_owned());
        }
    }
    let canonical = infraternal_roster::join_link::canonical_origin(trimmed).map_err(|error| {
        format!(
            "Invalid server address ({error}); use an https address such as https://ssh.home.example.org."
        )
    })?;
    let parsed = url::Url::parse(&canonical).map_err(|_| {
        "Invalid server address; use an https address such as https://ssh.home.example.org."
            .to_owned()
    })?;
    match parsed.host() {
        Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => Err(IP_ADDRESS_REASON.to_owned()),
        Some(url::Host::Domain(_)) => Ok(canonical),
        None => Err(
            "The server address must include a domain name, such as https://ssh.home.example.org."
                .to_owned(),
        ),
    }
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

    use super::{IP_ADDRESS_REASON, resolve, validate};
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
