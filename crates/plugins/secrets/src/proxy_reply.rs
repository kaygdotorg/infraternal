//! Passes bounded replies when the key policy allows them, with checks for credential echoes.
//!
//! The Community default permits normal replies. A listed policy restricts
//! normal replies to saved hosts. The filter checks direct values and common
//! wire encodings. A permitted service can still deliberately encode a key.

use crate::{
    proxy_http::{Outcome, authorization_header},
    proxy_vault::StoredKey,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{HeaderMap, Response, StatusCode, body::Body, header};
use zeroize::Zeroizing;

/// Largest trusted upstream response the proxy buffers before checking it.
pub const MAX_REPLY_BYTES: usize = 4 * 1024 * 1024;
/// RFC names, values and trailers together must fit in this upstream metadata budget.
const MAX_METADATA_BYTES: usize = 32 * 1024;
/// This response header belongs to the proxy and cannot be set by an upstream.
pub const TLS_NOTICE: &str = "infraternal-upstream-tls";

/// Locally checked response and credential-use result.
pub(crate) struct Reply {
    /// Response assembled after checking the complete bounded body.
    response: Response<Full<Bytes>>,
    /// The audit writer needs only this result category.
    pub(crate) outcome: Outcome,
}

impl Reply {
    /// Convert an upstream reply under the current key's response policy.
    pub(crate) async fn from_upstream<B>(upstream: Response<B>, key: &StoredKey) -> Self
    where
        B: Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (parts, body) = upstream.into_parts();
        let outcome = if parts.status.is_success() {
            Outcome::Acknowledged
        } else {
            Outcome::UpstreamFailure
        };
        if !key.pass_response || !parts.status.is_success() {
            return Self::fixed(outcome);
        }
        if parts
            .headers
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Self::fixed(Outcome::UpstreamFailure);
        }
        let markers = protected_markers(key);
        if !safe_headers(&parts.headers, &markers) {
            return Self::fixed(Outcome::UpstreamFailure);
        }
        let Ok(collected) = Limited::new(body, MAX_REPLY_BYTES).collect().await else {
            return Self::fixed(Outcome::UpstreamFailure);
        };
        if collected
            .trailers()
            .is_some_and(|headers| !safe_headers(headers, &markers))
        {
            return Self::fixed(Outcome::UpstreamFailure);
        }
        // A rejected aggregate can contain the upstream key. Own and wipe
        // the aggregate we create. Hyper still manages its received frames.
        let bytes = copy_received_body(collected.aggregate());
        if contains_marker(&bytes, &markers) {
            return Self::fixed(Outcome::UpstreamFailure);
        }
        let mut response = Response::new(Full::new(Bytes::from_owner(bytes)));
        *response.status_mut() = parts.status;
        *response.headers_mut() = end_to_end_headers(parts.headers);
        Self { response, outcome }
    }

    /// Use a proxy-generated response when the key does not trust the upstream reply.
    pub(crate) fn fixed(outcome: Outcome) -> Self {
        let status = match outcome {
            Outcome::Acknowledged => StatusCode::NO_CONTENT,
            Outcome::UpstreamFailure => StatusCode::BAD_GATEWAY,
        };
        let mut response = Response::new(Full::new(Bytes::new()));
        *response.status_mut() = status;
        Self { response, outcome }
    }

    /// Give the caller only the checked or locally generated HTTP response.
    pub(crate) fn into_response(self) -> Response<Full<Bytes>> {
        self.response
    }

    /// Report D434 fallback when an external peer negotiated a classical exchange.
    pub(crate) fn mark_classical_tls(&mut self) {
        self.response.headers_mut().insert(
            TLS_NOTICE,
            header::HeaderValue::from_static("not post-quantum"),
        );
    }
}

/// Coalesce received frames without leaving a plaintext aggregate on free.
///
/// Reserve the full size up front so the backing allocation cannot grow
/// after bytes are copied into it. The HTTP connection wipes the source frames.
#[must_use]
pub fn copy_received_body(mut frames: impl Buf) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(vec![0; frames.remaining()]);
    frames.copy_to_slice(&mut bytes);
    bytes
}

/// Match the raw value and the common encodings created by HTTP serializers.
fn protected_markers(key: &StoredKey) -> Vec<Zeroizing<Vec<u8>>> {
    let value = key.value.as_bytes();
    let mut markers = vec![
        Zeroizing::new(value.to_vec()),
        Zeroizing::new(STANDARD.encode(value).into_bytes()),
        Zeroizing::new(STANDARD_NO_PAD.encode(value).into_bytes()),
        Zeroizing::new(URL_SAFE.encode(value).into_bytes()),
        Zeroizing::new(URL_SAFE_NO_PAD.encode(value).into_bytes()),
        Zeroizing::new(
            url::form_urlencoded::byte_serialize(value)
                .collect::<String>()
                .into_bytes(),
        ),
    ];
    if let Some((_, header)) = authorization_header(key) {
        markers.push(Zeroizing::new(header.as_bytes().to_vec()));
        if let Some(encoded_basic) = header.as_bytes().strip_prefix(b"Basic ") {
            markers.push(Zeroizing::new(encoded_basic.to_vec()));
        }
    }
    if let Ok(quoted) = serde_json::to_string(key.value.as_str()) {
        let quoted = Zeroizing::new(quoted);
        if let Some(escaped) = quoted
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
        {
            markers.push(Zeroizing::new(escaped.as_bytes().to_vec()));
        }
    }
    markers
}

/// Check a fixed amount of upstream metadata before forwarding any of it.
fn safe_headers(headers: &HeaderMap, markers: &[Zeroizing<Vec<u8>>]) -> bool {
    let mut size = 0usize;
    headers.iter().all(|(name, value)| {
        size = size.saturating_add(name.as_str().len() + value.as_bytes().len() + 4);
        size <= MAX_METADATA_BYTES
            && !contains_marker(name.as_str().as_bytes(), markers)
            && !contains_marker(value.as_bytes(), markers)
    })
}

/// Search across the complete response, independent of HTTP chunk boundaries.
fn contains_marker(bytes: &[u8], markers: &[Zeroizing<Vec<u8>>]) -> bool {
    markers
        .iter()
        .any(|marker| !marker.is_empty() && memchr::memmem::find(bytes, marker).is_some())
}

/// Remove connection-specific fields and let the local HTTP writer frame the body.
/// Names nominated by a received Connection value use the wiping parser too.
fn end_to_end_headers(mut headers: HeaderMap) -> HeaderMap {
    let connected: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| header::HeaderName::from_bytes_wiping(name.trim().as_bytes()).ok())
        .collect();
    for name in connected {
        headers.remove(name);
    }
    for name in [
        "connection",
        "content-length",
        "content-encoding",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        TLS_NOTICE,
    ] {
        headers.remove(name);
    }
    headers
}
