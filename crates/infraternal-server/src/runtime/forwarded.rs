//! Which address a trusted reverse proxy says the client has (#1129).
//!
//! In behind-proxy mode the sign-in and join rate limits key on the client address, and the
//! only source for it is the `X-Forwarded-For` header of a request whose peer is a trusted
//! proxy. Proxies do not agree on how they add to that header: some add a new header line,
//! while others append `, <client>` to a value that is already there. Either way the entry
//! the trusted proxy wrote is the LAST one, and everything before it was supplied by the
//! client and is worth nothing.
//!
//! So [`client_address`] reads the header the way the proxy wrote it: all lines in order,
//! each split on commas, and it starts from the right. It walks left past entries that are
//! themselves trusted proxies (a chain of our own proxies), and the first entry that is not a
//! trusted proxy is the client. When the whole chain is ours, the right-most entry stands: it
//! is the one our own peer wrote, where the left-most is whatever the sender chose.
//!
//! Entries left of the client are supplied by whoever is further out, so they are never
//! parsed: a real user behind an upstream proxy that writes `unknown` or `ip:port` is not
//! refused for it. An entry that the walk does reach and cannot read refuses the request. The
//! byte and entry bounds are checked over the whole header before the walk, so they cover
//! the entries that are never parsed too. Addresses are made canonical first, so a mapped
//! `::ffff:a.b.c.d` is checked against IPv4 networks as `a.b.c.d`.
//!
//! Rejected alternatives: the first value (what the code did, and the one a client
//! controls), and the `Forwarded` header only (not every proxy sends it, and it needs a
//! second parser for no gain here).

use super::ProxyNetwork;
use axum::http::{HeaderMap, HeaderName};
use std::net::IpAddr;

/// The header a trusted proxy writes the client address into.
const FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// The most `X-Forwarded-For` bytes, over all lines, that we read. A real chain is a few
/// short addresses; anything longer is refused rather than parsed.
const MAX_HEADER_BYTES: usize = 1024;

/// The most comma-separated entries, over all lines, that we walk.
const MAX_ENTRIES: usize = 32;

/// Why the forwarded address could not be trusted. The caller answers 400.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct InvalidForwarded;

/// The client address a trusted proxy reported in `headers`.
///
/// Call this only for a request whose peer is a trusted proxy in behind-proxy mode.
/// `Ok(None)` means there is no `X-Forwarded-For` header, so the peer itself is the source.
/// `Err` means the header is over a bound, or an entry the walk reached is not text or not an
/// address. Entries left of the client are never read, see the module docs.
pub(super) fn client_address(
    headers: &HeaderMap,
    trusted: &[ProxyNetwork],
) -> Result<Option<IpAddr>, InvalidForwarded> {
    let mut entries: Vec<&[u8]> = Vec::new();
    let mut bytes = 0usize;
    let mut seen = false;
    for line in headers.get_all(FORWARDED_FOR) {
        seen = true;
        bytes += line.len();
        if bytes > MAX_HEADER_BYTES {
            return Err(InvalidForwarded);
        }
        for entry in line.as_bytes().split(|byte| *byte == b',') {
            if entries.len() == MAX_ENTRIES {
                return Err(InvalidForwarded);
            }
            entries.push(entry);
        }
    }
    if !seen {
        return Ok(None);
    }
    let mut right_most = None;
    for raw in entries.iter().rev() {
        let address = std::str::from_utf8(raw)
            .ok()
            .and_then(|text| text.trim().parse::<IpAddr>().ok())
            .ok_or(InvalidForwarded)?
            .to_canonical();
        if !trusted.iter().any(|network| network.contains(address)) {
            return Ok(Some(address));
        }
        if right_most.is_none() {
            right_most = Some(address);
        }
    }
    Ok(right_most)
}

#[cfg(test)]
mod tests {
    //! The forwarded-address rules, driven through the real admission middleware (#1129).
    use super::super::{
        ClientAddress, SourceAdmission, device_code_admission_tests::auth, source_admission,
    };
    use super::*;
    use axum::{
        Extension, Router,
        extract::ConnectInfo,
        http::{Request, StatusCode},
        middleware::from_fn_with_state,
        routing::get,
    };
    use std::net::SocketAddr;
    use tower::ServiceExt;

    /// The proxy the tests trust, and the peer that is one.
    const PROXY: [u8; 4] = [192, 0, 2, 1];

    /// An app that answers the client address the admission middleware settled on.
    ///
    /// The trusted list is set in both modes, so a request that reaches the header only
    /// because the mode switch was ignored shows up as a wrong address.
    async fn app(behind_proxy: bool) -> Router {
        let trusted = vec!["192.0.2.0/24".parse().unwrap()];
        let policy = SourceAdmission::new(auth().await, behind_proxy, trusted);
        Router::new()
            .route(
                "/probe",
                get(
                    |Extension(ClientAddress(address)): Extension<ClientAddress>| async move {
                        address.to_string()
                    },
                ),
            )
            .layer(from_fn_with_state(policy, source_admission))
    }

    /// Send `/probe` from `peer` with the given `X-Forwarded-For` lines; return status and body.
    async fn probe(app: &Router, peer: [u8; 4], lines: &[&str]) -> (StatusCode, String) {
        let mut request = Request::builder().uri("/probe");
        for line in lines {
            request = request.header("x-forwarded-for", *line);
        }
        let response = app
            .clone()
            .oneshot(
                request
                    .extension(ConnectInfo(SocketAddr::from((peer, 5000))))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await
            .unwrap()
            .to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// A proxy that adds its own line after the client's: the last line wins.
    #[tokio::test]
    async fn a_proxy_that_adds_a_line_is_read_from_the_last_line() {
        let app = app(true).await;
        let (status, body) = probe(&app, PROXY, &["203.0.113.9", "198.51.100.7"]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "198.51.100.7"));
    }

    /// A proxy that appends to the value: the last comma entry wins.
    #[tokio::test]
    async fn a_proxy_that_appends_to_the_value_is_read_from_its_last_entry() {
        let app = app(true).await;
        let (status, body) = probe(&app, PROXY, &["203.0.113.9, 198.51.100.7"]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "198.51.100.7"));
    }

    /// A client that sends its own header cannot pick the address the proxy did not write.
    #[tokio::test]
    async fn a_client_supplied_first_value_is_ignored() {
        let app = app(true).await;
        for lines in [
            &["10.9.9.9", "198.51.100.7"][..],
            &["10.9.9.9, 10.8.8.8, 198.51.100.7"][..],
            &["10.9.9.9, 10.8.8.8", "198.51.100.7"][..],
        ] {
            let (status, body) = probe(&app, PROXY, lines).await;
            assert_eq!((status, body.as_str()), (StatusCode::OK, "198.51.100.7"));
        }
    }

    /// A chain of our own proxies is walked past; the first non-proxy address is the client.
    #[tokio::test]
    async fn trusted_proxies_in_the_chain_are_walked_past() {
        let app = app(true).await;
        let (status, body) = probe(&app, PROXY, &["10.9.9.9, 198.51.100.7, 192.0.2.77"]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "198.51.100.7"));
    }

    /// A chain that is all ours keys on the entry our own peer wrote, never on the left-most,
    /// which the sender chose: a forged trusted address there must not change the key.
    #[tokio::test]
    async fn an_all_trusted_chain_keys_on_the_right_most_entry() {
        let app = app(true).await;
        for lines in [
            &["192.0.2.200, 192.0.2.5"][..],
            &["192.0.2.200", "192.0.2.5"][..],
            &["192.0.2.201, 192.0.2.200, 192.0.2.5"][..],
        ] {
            let (status, body) = probe(&app, PROXY, lines).await;
            assert_eq!((status, body.as_str()), (StatusCode::OK, "192.0.2.5"));
        }
    }

    /// Entries left of the client are not ours to read: garbage there is ignored.
    #[tokio::test]
    async fn garbage_left_of_the_client_is_ignored() {
        let app = app(true).await;
        for lines in [
            &["garbage, 198.51.100.7"][..],
            &["unknown, 203.0.113.9:80", "198.51.100.7"][..],
            &["", "198.51.100.7"][..],
            &["garbage, 198.51.100.7, 192.0.2.77"][..],
        ] {
            let (status, body) = probe(&app, PROXY, lines).await;
            assert_eq!(
                (status, body.as_str()),
                (StatusCode::OK, "198.51.100.7"),
                "{lines:?}"
            );
        }
    }

    /// A mapped IPv4 address is the IPv4 address: it matches IPv4 networks and keys as one.
    #[tokio::test]
    async fn mapped_ipv4_addresses_match_ipv4_networks() {
        let app = app(true).await;
        let (status, body) = probe(&app, PROXY, &["198.51.100.7, ::ffff:192.0.2.77"]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "198.51.100.7"));
        let (status, body) = probe(&app, PROXY, &["::ffff:198.51.100.7"]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "198.51.100.7"));
    }

    /// No header means the peer is the source.
    #[tokio::test]
    async fn without_the_header_the_peer_is_the_source() {
        let app = app(true).await;
        let (status, body) = probe(&app, PROXY, &[]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "192.0.2.1"));
    }

    /// An entry the walk reaches, at or right of the client, that is not an address refuses
    /// the request.
    #[tokio::test]
    async fn an_entry_that_is_not_an_address_is_refused() {
        let app = app(true).await;
        for lines in [
            &["not-an-address"][..],
            &[""][..],
            &["198.51.100.7, "][..],
            &["198.51.100.7, garbage"][..],
            &["198.51.100.7", "garbage"][..],
            &["198.51.100.7, 192.0.2.9, garbage"][..],
            &["198.51.100.7:443"][..],
        ] {
            let (status, _) = probe(&app, PROXY, lines).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{lines:?}");
        }
    }

    /// A header over the byte bound or the entry bound is refused, not walked.
    #[tokio::test]
    async fn an_oversized_header_is_refused() {
        let app = app(true).await;
        let many = vec!["198.51.100.7"; MAX_ENTRIES + 1].join(", ");
        assert!(many.len() < MAX_HEADER_BYTES);
        let (status, _) = probe(&app, PROXY, &[many.as_str()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "too many entries");
        let at_bound = vec!["198.51.100.7"; MAX_ENTRIES].join(", ");
        let (status, _) = probe(&app, PROXY, &[at_bound.as_str()]).await;
        assert_eq!(status, StatusCode::OK, "exactly the entry bound is allowed");
        let padded = format!("{}198.51.100.7", " ".repeat(MAX_HEADER_BYTES));
        let (status, _) = probe(&app, PROXY, &[padded.as_str()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "too many bytes");
        let fits = format!("{}198.51.100.7", " ".repeat(MAX_HEADER_BYTES - 12));
        let (status, _) = probe(&app, PROXY, &[fits.as_str()]).await;
        assert_eq!(status, StatusCode::OK, "exactly the byte bound is allowed");
    }

    /// Bytes are counted over all lines together, not per line.
    #[tokio::test]
    async fn the_byte_bound_covers_all_lines_together() {
        let app = app(true).await;
        let half = format!("{}198.51.100.7", " ".repeat(MAX_HEADER_BYTES / 2));
        let (status, _) = probe(&app, PROXY, &[half.as_str(), half.as_str(), half.as_str()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// A peer that is not a trusted proxy cannot set its address with the header.
    #[tokio::test]
    async fn an_untrusted_peer_cannot_set_its_address() {
        let app = app(true).await;
        let (status, body) = probe(&app, [203, 0, 113, 50], &["198.51.100.7"]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "203.0.113.50"));
        // Garbage from an untrusted peer is not even parsed.
        let (status, body) = probe(&app, [203, 0, 113, 50], &["garbage"]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "203.0.113.50"));
    }

    /// Without behind-proxy mode the header is never read, whoever the peer is.
    #[tokio::test]
    async fn without_proxy_mode_the_header_is_ignored() {
        let app = app(false).await;
        let (status, body) = probe(&app, PROXY, &["198.51.100.7"]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "192.0.2.1"));
        let (status, body) = probe(&app, PROXY, &["garbage"]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "192.0.2.1"));
    }
}
