//! Exercises the HTTP request and response boundaries before opening a mesh listener.

use super::*;

/// A bearer key is sent in one sensitive header to the exact reviewed path.
#[test]
fn bearer_headers_use_only_the_reviewed_destination() {
    let key = test_key();
    let target = url::Url::parse("https://api.example.com/v1/status").unwrap();
    let request = request(&target, "POST", &key, Bytes::from_static(b"{}")).unwrap();
    let injected = request.headers().get(header::AUTHORIZATION).unwrap();
    assert!(injected.is_sensitive());
    assert!(injected.as_bytes().strip_prefix(b"Bearer ") == Some(key.value.as_bytes()));
    assert_eq!(request.uri().to_string(), "/v1/status");
    assert_eq!(request.headers()[header::HOST], "api.example.com");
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
    assert!(decoded.strip_prefix(b"release:") == Some(key.value.as_bytes()));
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
    assert!(value.as_bytes() == key.value.as_bytes());
    assert!(value.is_sensitive());
}

/// Response data can contain the upstream secret even on ordinary success.
#[test]
fn ignores_echoes_in_success_errors_and_redirects() {
    let key = test_key();
    for (upstream_status, proxy_status) in [
        (StatusCode::OK, StatusCode::NO_CONTENT),
        (StatusCode::FOUND, StatusCode::BAD_GATEWAY),
        (StatusCode::UNAUTHORIZED, StatusCode::BAD_GATEWAY),
        (StatusCode::INTERNAL_SERVER_ERROR, StatusCode::BAD_GATEWAY),
    ] {
        let upstream = Response::builder()
            .status(upstream_status)
            .header(header::LOCATION, key.value.as_str())
            .header("x-response-part", key.value.as_str())
            .body(key.value.clone())
            .unwrap();
        let downstream = Outcome::from_upstream(upstream).response();
        assert_eq!(downstream.status(), proxy_status);
        assert!(downstream.headers().is_empty());
        assert!(hyper::body::Body::is_end_stream(downstream.body()));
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
        ("GET", "https://127.0.0.1/v1"),
    ] {
        assert!(
            ReviewedEndpoint::new(Destination {
                method: method.into(),
                url: url.into()
            })
            .is_none()
        );
    }
    assert!(
        ReviewedEndpoint::new(Destination {
            method: "POST".into(),
            url: "https://api.example.com/v1".into(),
        })
        .is_some()
    );
}

/// Synthetic high-entropy value, never formatted as a test assertion argument.
fn test_key() -> StoredKey {
    let key = crate::VaultKey::generate();
    StoredKey {
        injection: Injection::Bearer,
        value: Zeroizing::new(STANDARD.encode(key.as_bytes())),
    }
}
