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
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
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
        let Some((bytes, trailers)) = read_received_body(body, MAX_REPLY_BYTES).await else {
            return Self::fixed(Outcome::UpstreamFailure);
        };
        if trailers.is_some_and(|headers| !safe_headers(&headers, &markers)) {
            return Self::fixed(Outcome::UpstreamFailure);
        }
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

/// Read a bounded HTTP/1 body and its optional trailers into wiping storage.
///
/// Reserve once before appending plaintext. Release each received frame before
/// polling the next one so poorly packed records cannot accumulate in memory.
pub async fn read_received_body(
    body: impl Body<Data = Bytes>,
    limit: usize,
) -> Option<(Zeroizing<Vec<u8>>, Option<HeaderMap>)> {
    let hint = body.size_hint();
    if hint.lower() > limit as u64 {
        return None;
    }
    let capacity = hint
        .upper()
        .and_then(|upper| usize::try_from(upper).ok())
        .map_or(limit, |upper| upper.min(limit));
    let mut body = std::pin::pin!(body);
    let mut bytes = Zeroizing::new(Vec::new());
    let mut trailers = None;
    while let Some(frame) = body.as_mut().frame().await {
        let frame = frame.ok()?;
        match frame.into_data() {
            Ok(data) => {
                if data.len() > capacity - bytes.len() {
                    return None;
                }
                if !data.is_empty() && bytes.capacity() == 0 {
                    bytes.reserve_exact(capacity);
                }
                bytes.extend_from_slice(&data);
            }
            Err(frame) => {
                if trailers.replace(frame.into_trailers().ok()?).is_some() {
                    return None;
                }
            }
        }
    }
    Some((bytes, trailers))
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
