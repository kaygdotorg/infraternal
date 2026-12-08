//! Following a server that moved to a new address (D478, #784), for commands that use a saved
//! API key.
//!
//! A server that moved answers calls that still reach its old address as before, and adds one
//! header to the reply: `infraternal-moved-to: <new origin>; mac=<hex>`. The MAC is HMAC-SHA256
//! under this machine's own API key over `infraternal/move/v1|<old origin>|<new origin>`.
//!
//! Invariants:
//! - The CLI never follows a redirect, and it never follows this header unless the MAC checks
//!   out with its own key. Only a party holding the key can make the MAC, and the key travels
//!   only inside TLS to the address the CLI already trusts, so a captive portal, a proxy or a
//!   stray redirect cannot point the CLI elsewhere.
//! - A checked notice is only noted. The address is saved after a call to the NEW address
//!   (`/v1/move/confirm`) answers with that same address, over TLS the CLI trusts. A new
//!   address that does not work yet changes nothing; the next command tries again.
//! - Only the saved entries for the old origin change, in one atomic replace under the
//!   credential directory lock.
use std::sync::Mutex;

/// The reply header a moved server adds; see the module documentation.
pub(crate) const MOVED_TO_HEADER: &str = "infraternal-moved-to";

/// One checked notice: the origin the call went to, and where the server says it lives now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Moved {
    pub(crate) old: String,
    pub(crate) new: String,
}

/// The checked notice of this process's last call, if any. A process makes calls to one server.
static NOTED: Mutex<Option<Moved>> = Mutex::new(None);

/// The HMAC the server makes for `old` → `new` under `api_key`, as lowercase hex.
fn statement(api_key: &str, old: &str, new: &str) -> Option<Vec<u8>> {
    use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
    let key = PKey::hmac(api_key.as_bytes()).ok()?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key).ok()?;
    signer
        .update(format!("infraternal/move/v1|{old}|{new}").as_bytes())
        .ok()?;
    signer.sign_to_vec().ok()
}

/// Decode lowercase hex; anything else is refused.
fn hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

/// Read and check one header value for a call that went to `old` with `api_key`. Returns the
/// new origin only when the value is `<https origin>; mac=<hex>`, the origin differs from `old`,
/// and the MAC matches.
pub(crate) fn check(value: &str, old: &str, api_key: &str) -> Option<String> {
    let (origin, mac) = value.split_once("; mac=")?;
    let parsed = url::Url::parse(origin).ok()?;
    let new = parsed.origin().ascii_serialization();
    if parsed.scheme() != "https" || new != origin || new == old {
        return None;
    }
    let expected = statement(api_key, old, &new)?;
    let got = hex(mac)?;
    (got.len() == expected.len() && openssl::memcmp::eq(&got, &expected)).then_some(new)
}

/// Note the header of one reply from `old`, when it is present and checks out.
pub(crate) fn note(old: &str, api_key: &str, headers: &hyper::HeaderMap) {
    let Some(value) = headers
        .get(MOVED_TO_HEADER)
        .and_then(|value| value.to_str().ok())
    else {
        return;
    };
    if let Some(new) = check(value, old, api_key)
        && let Ok(mut noted) = NOTED.lock()
    {
        *noted = Some(Moved {
            old: old.to_owned(),
            new,
        });
    }
}

/// Take the notice noted for calls to `old`, if any.
pub(crate) fn take(old: &str) -> Option<Moved> {
    let mut noted = NOTED.lock().ok()?;
    noted.take_if(|moved| moved.old == old)
}

/// Unit tests: the CLI follows only a notice signed with its own key, once, for its own server.
#[cfg(test)]
mod tests {
    use super::*;

    /// The address the CLI has saved.
    const OLD: &str = "https://old.example.test";
    /// The address the notice names.
    const NEW: &str = "https://new.example.test";

    /// The notice a server would send to the holder of `key` about a move from `old` to `new`.
    fn header(key: &str, old: &str, new: &str) -> String {
        let mac = statement(key, old, new).unwrap();
        let hex = mac.iter().fold(String::new(), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        });
        format!("{new}; mac={hex}")
    }

    /// A notice signed with our key is followed.
    #[test]
    fn a_notice_signed_with_our_key_is_followed() {
        assert_eq!(
            check(&header("key-1", OLD, NEW), OLD, "key-1").as_deref(),
            Some(NEW)
        );
    }

    /// A notice signed with another key, or about another pair of addresses, is ignored.
    #[test]
    fn a_notice_signed_with_another_key_or_for_another_address_is_ignored() {
        assert_eq!(check(&header("other", OLD, NEW), OLD, "key-1"), None);
        assert_eq!(
            check(
                &header("key-1", "https://third.example.test", NEW),
                OLD,
                "key-1"
            ),
            None
        );
        let tampered = header("key-1", OLD, NEW).replace(NEW, "https://evil.example.test");
        assert_eq!(check(&tampered, OLD, "key-1"), None);
    }

    /// Malformed notices are ignored.
    #[test]
    fn malformed_notices_are_ignored() {
        let good = header("key-1", OLD, NEW);
        assert_eq!(
            check(&good.replace("https://", "http://"), OLD, "key-1"),
            None
        );
        assert_eq!(check(&good.replace("; mac=", ";mac="), OLD, "key-1"), None);
        assert_eq!(check(&format!("{NEW}/path; mac=00"), OLD, "key-1"), None);
        assert_eq!(check(&format!("{NEW}; mac=zz"), OLD, "key-1"), None);
        assert_eq!(check(&header("key-1", OLD, OLD), OLD, "key-1"), None);
    }

    /// A noted move is taken once, and only for the server it came from.
    #[test]
    fn a_notice_is_taken_once_and_only_for_its_server() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(MOVED_TO_HEADER, header("key-1", OLD, NEW).parse().unwrap());
        note(OLD, "key-1", &headers);
        assert_eq!(take("https://third.example.test"), None);
        assert_eq!(
            take(OLD),
            Some(Moved {
                old: OLD.to_owned(),
                new: NEW.to_owned()
            })
        );
        assert_eq!(take(OLD), None);
    }
}
