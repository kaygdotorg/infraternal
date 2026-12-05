//! Exercises the HTTP request and response boundaries before opening a mesh listener.

use super::*;
use http_body_util::BodyExt as _;
use hyper::{Response, StatusCode};

/// A bearer key is sent in one sensitive header to the exact reviewed path.
#[test]
fn bearer_headers_use_only_the_reviewed_destination() {
    let key = test_key();
    let target = HttpsEndpoint::new(&Destination {
        method: "POST".into(),
        url: "https://api.example.com/v1/status".into(),
    })
    .unwrap();
    let request = request(&target, Bytes::from_static(b"{}")).unwrap();
    let (name, injected) = authorization_header(&key).unwrap();
    assert_eq!(name, header::AUTHORIZATION);
    assert!(!request.headers().contains_key(header::AUTHORIZATION));
    assert!(injected.is_sensitive());
    assert!(
        injected
            .as_bytes()
            .strip_prefix(b"Bearer ")
            .is_some_and(|received| received == key.value.as_bytes())
    );
    assert_eq!(request.uri().path(), "/");
    assert_eq!(target.path.as_ref(), b"/v1/status");
    assert!(!request.headers().contains_key(header::HOST));
    assert_eq!(target.host_header.as_ref(), b"api.example.com");
}

/// The outbound path shares the target storage and reaches only the wiping writer.
#[tokio::test(flavor = "current_thread")]
async fn outbound_path_shares_the_validated_target_storage() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    TARGET_ERASED.with(|probe| probe.set(Some(false)));
    let endpoint = HttpsEndpoint::new(&Destination {
        method: "GET".into(),
        url: "https://api.example.com/synthetic-target".into(),
    })
    .unwrap();
    let outgoing = request(&endpoint, Bytes::new()).unwrap();
    assert_eq!(outgoing.uri().path(), "/");
    let authority = endpoint.authority.as_str();
    assert_eq!(
        endpoint.path.as_ptr(),
        authority.as_ptr().wrapping_add(authority.len())
    );
    let (socket, mut peer) = tokio::io::duplex(256);
    let mut writer = SensitiveHeaderIo::new(
        socket,
        (
            header::AUTHORIZATION,
            header::HeaderValue::from_static("synthetic"),
        ),
    )
    .with_target(&endpoint);
    drop(endpoint);
    drop(outgoing);
    TARGET_ERASED.with(|probe| assert_eq!(probe.get(), Some(false)));
    writer.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    TARGET_ERASED.with(|probe| assert_eq!(probe.replace(None), Some(true)));
    writer.shutdown().await.unwrap();
    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.unwrap();
    assert_eq!(
        wire,
        b"GET /synthetic-target HTTP/1.1\r\nhost: api.example.com\r\nauthorization: synthetic\r\n\r\n"
    );
}

/// A validation error clears the input allocation even after the parser borrowed it.
#[test]
fn rejected_target_erases_its_wiping_storage() {
    TARGET_ERASED.with(|probe| {
        probe.set(Some(false));
        assert!(
            HttpsEndpoint::new(&Destination {
                method: "GET".into(),
                url: "https://api.example.com/synthetic?not-a-target".into(),
            })
            .is_none()
        );
        assert_eq!(probe.replace(None), Some(true));
    });
}

/// Bytes inside the TLS buffer cannot be sent once the grant is revoked.
#[tokio::test]
async fn upstream_socket_fences_writes_and_flushes_after_revocation() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (close, revocation) = watch::channel(false);
    let (socket, mut peer) = tokio::io::duplex(32);
    let mut stream = UpstreamSocket { socket, revocation };
    assert_eq!(stream.is_write_vectored(), peer.is_write_vectored());
    let before = [io::IoSlice::new(b"before")];
    assert_eq!(stream.write_vectored(&before).await.unwrap(), 6);
    close.send_replace(true);
    let after = [io::IoSlice::new(b"after")];
    assert!(stream.write_vectored(&after).await.is_err());
    assert!(stream.write_all(b"after").await.is_err());
    assert!(stream.flush().await.is_err());
    drop(stream);
    let mut observed = Vec::new();
    peer.read_to_end(&mut observed).await.unwrap();
    assert_eq!(observed, b"before");
}

/// Basic authentication encodes the configured account and the original vault value.
#[test]
fn basic_authentication_keeps_value_out_of_request_debug() {
    let mut key = test_key();
    key.injection = Injection::Basic {
        username: "release".into(),
    };
    let (name, value) = authorization_header(&key).unwrap();
    assert_eq!(name, header::AUTHORIZATION);
    let encoded = value.as_bytes().strip_prefix(b"Basic ").unwrap();
    let decoded = Zeroizing::new(STANDARD.decode(encoded).unwrap());
    assert!(
        decoded
            .strip_prefix(b"release:")
            .is_some_and(|received| received == key.value.as_bytes())
    );
    assert!(value.is_sensitive());
    assert!(!format!("{value:?}").contains(std::str::from_utf8(encoded).unwrap()));
}

/// A vault value cannot become a framing or routing header.
#[test]
fn custom_key_header_cannot_change_host_or_request_framing() {
    let mut key = test_key();
    for name in ["host", "transfer-encoding", "connection"] {
        key.injection = Injection::Header { name: name.into() };
        assert!(authorization_header(&key).is_none());
    }
    key.injection = Injection::Header {
        name: "X-Api-Key".into(),
    };
    let (name, value) = authorization_header(&key).unwrap();
    assert_eq!(name.as_str(), "x-api-key");
    let has_key_value = value.as_bytes() == key.value.as_bytes();
    assert!(has_key_value);
    assert!(value.is_sensitive());
}

/// Response data can contain the upstream secret even on ordinary success.
#[tokio::test]
async fn ignores_echoes_in_success_errors_and_redirects() {
    let key = test_key();
    for (upstream_status, proxy_status) in [
        (StatusCode::OK, StatusCode::BAD_GATEWAY),
        (StatusCode::FOUND, StatusCode::BAD_GATEWAY),
        (StatusCode::UNAUTHORIZED, StatusCode::BAD_GATEWAY),
        (StatusCode::INTERNAL_SERVER_ERROR, StatusCode::BAD_GATEWAY),
    ] {
        let upstream = Response::builder()
            .status(upstream_status)
            .header(header::LOCATION, key.value.as_str())
            .header("x-response-part", key.value.as_str())
            .body(Full::new(Bytes::copy_from_slice(key.value.as_bytes())))
            .unwrap();
        let downstream = Reply::from_upstream(upstream, &key).await.into_response();
        assert_eq!(downstream.status(), proxy_status);
        assert!(downstream.headers().is_empty());
        assert!(hyper::body::Body::is_end_stream(downstream.body()));
    }
}

/// Error and redirect replies expose only a fixed result, even without a recognizable echo.
#[tokio::test]
async fn proxy_error_and_redirect_replies_are_fixed() {
    let key = test_key();
    for status in [
        StatusCode::FOUND,
        StatusCode::UNAUTHORIZED,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let upstream = Response::builder()
            .status(status)
            .header(header::LOCATION, "https://other.example.com/synthetic")
            .body(Full::new(Bytes::from_static(b"synthetic upstream detail")))
            .unwrap();
        let result = Reply::from_upstream(upstream, &key).await.into_response();
        assert_eq!(result.status(), StatusCode::BAD_GATEWAY);
        assert!(result.headers().is_empty());
        assert!(hyper::body::Body::is_end_stream(result.body()));
    }
}

/// Reject unsafe or ambiguous URLs before doing any DNS or TLS work.
#[test]
fn review_requires_a_canonical_https_target() {
    for (method, url) in [
        ("GET", "http://api.example.com/v1"),
        ("CONNECT", "https://api.example.com/v1"),
        ("TRACE", "https://api.example.com/v1"),
        ("GET", "https://another.example.com@api.example.com/v1"),
        ("GET", "https://api.example.com/v1?next=another.example.com"),
        ("GET", "https://api.example.com/v1#token"),
        ("GET", "https://api.example.com/v1/../debug"),
        ("GET", "https://api.example.com/v1/.%2E/debug"),
        ("GET", "https://api.example.com"),
        ("GET", "https://api.example.com:0/debug"),
        ("GET", "https://api.example.com:00443/debug"),
        ("GET", "https://api.example.com:65536/debug"),
        ("GET", "https://API.example.com/debug"),
        ("GET", "https://127.1/debug"),
        ("GET", "https://[0:0::1]/debug"),
    ] {
        assert!(
            HttpsEndpoint::new(&Destination {
                method: method.into(),
                url: url.into()
            })
            .is_none()
        );
    }
    for (url, origin, wire_host) in [
        (
            "https://api.example.com/v1",
            "https://api.example.com:443",
            "api.example.com",
        ),
        (
            "https://api.example.com:443/v1",
            "https://api.example.com:443",
            "api.example.com",
        ),
        (
            "https://api.example.com:8443/%E2%98%83",
            "https://api.example.com:8443",
            "api.example.com:8443",
        ),
        ("https://[::1]/v1", "https://[::1]:443", "[::1]"),
        (
            "https://[::ffff:c000:201]/v1",
            "https://[::ffff:c000:201]:443",
            "[::ffff:c000:201]",
        ),
    ] {
        let endpoint = HttpsEndpoint::new(&Destination {
            method: "POST".into(),
            url: url.into(),
        })
        .unwrap();
        assert_eq!(&*endpoint.origin(), origin);
        assert_eq!(endpoint.host_header.as_ref(), wire_host.as_bytes());
    }
}

/// Synthetic high-entropy value, never formatted as a test assertion argument.
fn test_key() -> StoredKey {
    let key = crate::VaultKey::generate().unwrap();
    StoredKey {
        injection: Injection::Bearer,
        value: Zeroizing::new(STANDARD.encode(key.as_bytes())),
        pass_response: true,
        applied: None,
    }
}

/// A reviewed stored host can return a normal status, content type and bytes.
#[tokio::test]
async fn stored_hosts_return_the_original_status_and_payload() {
    let key = test_key();
    let upstream = Response::builder()
        .status(StatusCode::CREATED)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-request-id", "synthetic")
        .body(Full::new(Bytes::from_static(br#"{"created":true}"#)))
        .unwrap();
    let reply = Reply::from_upstream(upstream, &key).await;
    let response = reply.into_response();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(response.headers()["x-request-id"], "synthetic");
    assert_eq!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        br#"{"created":true}"#
    );
}

/// An encoded Basic authentication header remains private in a trusted host's error.
#[tokio::test]
async fn stored_host_replies_block_an_encoded_basic_echo() {
    let mut key = test_key();
    key.injection = Injection::Basic {
        username: "release".into(),
    };
    let (_, injected) = authorization_header(&key).unwrap();
    let upstream = Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .body(Full::new(Bytes::copy_from_slice(injected.as_bytes())))
        .unwrap();
    let response = Reply::from_upstream(upstream, &key).await.into_response();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}

/// A newly allowed or globally allowed host does not gain raw response visibility automatically.
#[tokio::test]
async fn an_unstored_host_still_receives_only_an_acknowledgment() {
    let mut key = test_key();
    key.pass_response = false;
    let upstream = Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::from_static(b"ordinary body")))
        .unwrap();
    let response = Reply::from_upstream(upstream, &key).await.into_response();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}

/// Check address admission as data. The fixture opens no socket to these addresses.
#[test]
fn community_allows_public_and_private_unicast_addresses() {
    for address in [
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "ff02::1",
        "::ffff:0.0.0.0",
    ] {
        assert!(!unicast_endpoint(address.parse().unwrap()));
    }
    for address in [
        "127.0.0.1",
        "192.168.1.42",
        "10.1.2.3",
        "fd00::1",
        "8.8.8.8",
        "2606:4700:4700::1111",
    ] {
        assert!(unicast_endpoint(address.parse().unwrap()));
    }
}

/// A success response with large upstream metadata fails before forwarding.
#[tokio::test]
async fn upstream_metadata_budget_is_enforced() {
    let reply = Response::builder()
        .header("x-fixture", "a".repeat(33 * 1024))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = Reply::from_upstream(reply, &test_key())
        .await
        .into_response();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(response.headers().is_empty());
}

/// The request header borrows its wiping allocation without making a second owned buffer.
#[test]
fn credential_header_keeps_one_wiping_owner() {
    let input = Zeroizing::new(b"synthetic-fixture".to_vec());
    let original = input.as_ptr();
    let header = wiping_header(input).unwrap();
    assert_eq!(original, header.as_bytes().as_ptr());
    assert!(header.is_sensitive());
}

/// A hostname stays wipeable through the cloned audit and lookup values.
#[test]
fn private_origin_copies_are_erased_on_drop() {
    crate::proxy_policy::ORIGIN_ERASED.with(|probe| {
        let endpoint = HttpsEndpoint::new(&Destination {
            method: "GET".into(),
            url: "https://synthetic-host.example/probe".into(),
        })
        .unwrap();
        let origin = endpoint.origin();
        let audit_origin = origin.clone();
        probe.set(Some(false));
        drop(origin);
        assert_eq!(probe.get(), Some(true));
        assert_eq!(&*audit_origin, "https://synthetic-host.example:443");
        probe.set(Some(false));
        drop(audit_origin);
        assert_eq!(probe.replace(None), Some(true));
    });
}

/// Pieces of a slowly delivered body must retire before the receiver asks for more.
#[tokio::test]
async fn received_body_releases_each_frame_before_reading_the_next() {
    use hyper::body::{Body, Frame};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    /// Report when the last view of one frame is dropped.
    struct ProbeFrame(Arc<AtomicBool>);

    impl AsRef<[u8]> for ProbeFrame {
        /// Give the reader one byte.
        fn as_ref(&self) -> &[u8] {
            b"x"
        }
    }

    impl Drop for ProbeFrame {
        /// Mark this frame's allocation as released.
        fn drop(&mut self) {
            self.0.store(false, Ordering::Relaxed);
        }
    }

    /// A stream whose every frame has a distinct ownership interval.
    struct Trickle {
        remaining: usize,
        live: Arc<AtomicBool>,
    }

    impl Body for Trickle {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        /// Allocate the next one-byte frame only after the previous frame retires.
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            assert!(!self.live.load(Ordering::Relaxed));
            if self.remaining == 0 {
                return Poll::Ready(None);
            }
            self.remaining -= 1;
            self.live.store(true, Ordering::Relaxed);
            let frame = Bytes::from_owner(ProbeFrame(Arc::clone(&self.live)));
            Poll::Ready(Some(Ok(Frame::data(frame))))
        }
    }

    let body = Trickle {
        remaining: 3_000,
        live: Arc::new(AtomicBool::new(false)),
    };
    let (bytes, trailers) = crate::proxy_reply::read_received_body(body, 4_096)
        .await
        .unwrap();
    assert_eq!(bytes.len(), 3_000);
    assert!(bytes.iter().all(|byte| *byte == b'x'));
    assert!(trailers.is_none());
}
