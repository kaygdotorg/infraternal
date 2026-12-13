//! Serves build-time encodings without request CPU and caches only content-hashed files [5][41].
//!
//! Two kinds of file leave here. A file whose name carries a hash of its bytes never changes under that name, so it
//! is cached for a year: Bun's `chunk-<hash>.js`, the terminal engine `ghostty-vt-<hash>.wasm`, and the build's own fingerprinted names
//! `<stem>.<10 hex digits>.js|css|woff2` (the entry script, the page's style sheets and fonts; `apps/tracer/fingerprint.ts`
//! writes them, #573). Everything else (the page, the workers, the sheets and fonts that code loads by a fixed name)
//! keeps its name across releases, so it is `no-cache`: the browser asks again on every load and must be told reliably whether its copy is still the
//! current release's. That answer is the `ETag`, and the one the file service computes (file time and size) cannot give
//! it: reproducible bundles carry one fixed file time, so two releases whose `main.js` compress to the same number
//! of bytes have the same `ETag`, and a browser then reuses the *old* `main.js`, which imports chunk names that no
//! longer exist (#500, J538). [`headers`] therefore replaces the validator for mutable files with one that also
//! carries a fingerprint of the whole bundle, and answers `If-None-Match` itself.
//!
//! Two places have no app page behind them. A path with a file extension that the bundle lacks is a bare `404` (#518).
//! A path under `/docs/` that has no page is a `404` that carries the docs' own "not found" page (`docs/404.html`,
//! written by the docs build), because the app shell cannot render a docs address and shows a blank page (#527).
//!
//! One place is never served at all: `/downloads/`. Releases before #931 Q10 put the browser extension's packages
//! there, and an older web payload kept on disk can still hold them. The extension now comes only from the browser
//! stores and infraternal.com (owner, 2026-12-13): a server's admin could swap a package the server hands out for a
//! fake one. So every path under `/downloads/` is a bare `404`, whatever the folder holds ([`no_extension_downloads`]).
//!
//! **Where the files are read (D436, #892).** [`fallback`] picks one of two ways from what `--web-root` names:
//! - a folder: this process reads it ([`router`]), as every build always has;
//! - with the `web-forward` feature, a Unix socket: the app file server (`infraternal __web-files`, see `web_files`)
//!   reads the root-owned web build as its own account, `infraternal-web`, and this process passes each `GET` and
//!   `HEAD` on to it over a small pool of kept-open connections ([`Forward`]). The unprivileged server then never needs
//!   read access to a release folder, and the file server never sees a cookie. The file server runs [`router`] too, so
//!   both ways answer with the same bytes and headers.

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{Next, from_fn, from_fn_with_state},
    response::Response,
};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write as _,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tower_http::services::{ServeDir, ServeFile};

/// The request header that tells the app file server which installed release's web build to answer from (D436,
/// #892). The server always sets it itself and never passes on one a browser sent (plan r3 F11).
#[cfg(any(feature = "web-forward", all(feature = "release", target_os = "linux")))]
pub(crate) const SLOT_HEADER: &str = "x-infraternal-slot";

/// Which of root's installed releases a web request is for (`installed.json`, D436).
///
/// The app file server keeps at most two web builds loaded: the committed `current` one, and the `trial` one while an
/// update is being tried. The server names the slot that matches the binary it runs, never a path, so it cannot make
/// the file server read anything root did not install.
#[cfg(any(feature = "web-forward", all(feature = "release", target_os = "linux")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    /// The committed release (`installed.json` `current`).
    Current,
    /// The release under trial (`installed.json` `trial`).
    Trial,
}

#[cfg(any(feature = "web-forward", all(feature = "release", target_os = "linux")))]
impl Slot {
    /// The value written in [`SLOT_HEADER`].
    #[cfg(feature = "web-forward")]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Trial => "trial",
        }
    }

    /// Reads a [`SLOT_HEADER`] value; `None` for anything else.
    #[cfg(all(feature = "release", target_os = "linux"))]
    pub(crate) fn parse(value: &[u8]) -> Option<Self> {
        match value {
            b"current" => Some(Self::Current),
            b"trial" => Some(Self::Trial),
            _ => None,
        }
    }
}

/// Builds the service that answers every path the API does not own, from what `--web-root` names.
///
/// A Unix socket (only with the `web-forward` feature) is the app file server's: requests are forwarded to it, see
/// [`Forward`]. Anything else is a web build folder this process serves itself with [`router`].
pub(crate) fn fallback(web_root: PathBuf) -> Router {
    #[cfg(feature = "web-forward")]
    if is_socket(&web_root) {
        refresh_slot();
        return Forward::new(web_root, &SERVED_SLOT).router();
    }
    router(web_root)
}

/// Whether `--web-root` names something [`fallback`] can serve: a folder, or (with `web-forward`) a socket.
///
/// The socket of a socket-activated file server exists as soon as its socket unit is started, before the file server
/// itself runs, so this check does not race the file server's start.
pub(crate) fn usable(web_root: &Path) -> bool {
    #[cfg(feature = "web-forward")]
    if is_socket(web_root) {
        return true;
    }
    web_root.is_dir()
}

/// Builds the router that serves the web bundle in `root`.
///
/// Reads the bundle once, here, to fingerprint it (see [`bundle_fingerprint`]); that is a few hundred kilobytes of
/// hashing at start-up and nothing per request.
pub(crate) fn router(root: PathBuf) -> Router {
    let fingerprint: Arc<str> = bundle_fingerprint(&root).into();
    // The app page answers only for app routes (no file extension). A path that names a file the bundle does not hold
    // is a 404, so a tool asking for `/robots.txt` or a stale chunk is not handed HTML as if it were that file (#518).
    let index = Router::new()
        .fallback_service(
            ServeFile::new(root.join("index.html"))
                .precompressed_br()
                .precompressed_gzip(),
        )
        .layer(from_fn(missing_file_is_not_found));
    // Under `/docs` the app shell is never the answer: the docs are plain pages, so a miss there is the docs' own
    // "not found" page with a `404` status (#527). `ServeFile` handles `HEAD` and the encodings; the layer sets the status.
    let docs_missing = ServeFile::new(root.join("docs/404.html"))
        .precompressed_br()
        .precompressed_gzip();
    let index = Router::new()
        .route_service("/docs", docs_missing.clone())
        .route_service("/docs/{*rest}", docs_missing)
        .layer(from_fn(status_not_found))
        .fallback_service(index);
    Router::new()
        .fallback_service(
            ServeDir::new(root)
                .precompressed_br()
                .precompressed_gzip()
                .append_index_html_on_directories(true)
                .fallback(index),
        )
        .layer(from_fn(no_extension_downloads))
        .layer(from_fn_with_state(fingerprint, headers))
}

/// The folder older releases served the browser extension's packages from (#784), refused since #931 Q10.
const DOWNLOADS: &str = "downloads";

/// Answers `404` for every path whose first folder is `/downloads/`, so no server hands out an extension package
/// (#931 Q10). It looks at the path the way the file service will: percent escapes decoded and empty or `.` segments
/// skipped, so `/download%73/`, `//downloads/` and `/./downloads/` are refused too, not only the plain spelling.
async fn no_extension_downloads(request: Request, next: Next) -> Response {
    if first_folder(request.uri().path()).is_some_and(|first| first == DOWNLOADS.as_bytes()) {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::NOT_FOUND;
        return response;
    }
    next.run(request).await
}

/// The first real segment of a request path, percent-decoded, as the file service would resolve it: empty segments
/// (from `//`) and `.` segments are skipped. `None` for the root. A `%` not followed by two hex digits stays as it is.
fn first_folder(path: &str) -> Option<Vec<u8>> {
    let hex = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    let mut decoded = Vec::with_capacity(path.len());
    let bytes = path.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match (
            bytes[at],
            bytes.get(at + 1).copied().and_then(hex),
            bytes.get(at + 2).copied().and_then(hex),
        ) {
            (b'%', Some(high), Some(low)) => {
                decoded.push(high * 16 + low);
                at += 3;
            }
            (byte, _, _) => {
                decoded.push(byte);
                at += 1;
            }
        }
    }
    decoded
        .split(|&byte| byte == b'/')
        .find(|segment| !segment.is_empty() && *segment != b".")
        .map(<[u8]>::to_vec)
}

/// Turns the answer of a docs "not found" page into a `404`, and keeps a `Range` request from cutting it short. The
/// page is served as a file, so without this its status would be `200` and a cache or crawler would index it.
async fn status_not_found(mut request: Request, next: Next) -> Response {
    request.headers_mut().remove(header::RANGE);
    let mut response = next.run(request).await;
    if response.status().is_success() {
        *response.status_mut() = StatusCode::NOT_FOUND;
    }
    response
}

/// Answers `404` for a request whose last path segment has a file extension, and lets every other path through to the
/// app page. It runs only after the file service found nothing, so real files (including `favicon.ico`) never get here.
async fn missing_file_is_not_found(request: Request, next: Next) -> Response {
    let names_a_file = request
        .uri()
        .path()
        .rsplit('/')
        .next()
        .is_some_and(|last| last.contains('.'));
    if names_a_file {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::NOT_FOUND;
        return response;
    }
    next.run(request).await
}

/// Sets cache, framing, type and validator headers on every response from the file service.
///
/// For a mutable file the service's own `Last-Modified` and `If-Modified-Since` handling is switched off (the file
/// time is the same for every release, so it would always say "unchanged"), and its `ETag` is wrapped as
/// `"<bundle fingerprint>-<its ETag>"`. A request that already holds exactly that `ETag` gets a `304` without a body.
async fn headers(
    State(fingerprint): State<Arc<str>>,
    mut request: Request,
    next: Next,
) -> Response {
    let immutable = immutable_name(request.uri().path());
    // Taken out of the request so the file service never decides "not modified" on its (time, size) validators. A
    // chunk is fetched without validators in normal use (it is cached for a year), so answering it in full is fine.
    request.headers_mut().remove(header::IF_MODIFIED_SINCE);
    let if_none_match = request.headers_mut().remove(header::IF_NONE_MATCH);
    let mut response = next.run(request).await;
    // Vary applies to identity too: shared caches must not reuse it for a
    // browser that accepts a smaller representation, or vice versa.
    response
        .headers_mut()
        .append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    // Unknown SPA paths also return index.html. Never infer immutability just
    // from a requested filename when the response is the fallback document.
    let html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value.as_bytes().starts_with(b"text/html"));
    let cacheable = immutable && !html && response.status().is_success();
    if !cacheable {
        revalidation(&mut response, &fingerprint, if_none_match.as_ref());
    }
    let cache = if cacheable {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    security_headers(response.headers_mut());
    response
}

/// Sets the headers every web answer carries, whether this process read the file or the app file server did.
///
/// No other site may frame the app: it hosts the passkey approval page (#263, J134 P3-1). The Strict session cookie
/// already keeps a framed copy signed out; this is the policy, not just that side effect. `X-Frame-Options` covers
/// browsers without CSP `frame-ancestors`. `nosniff` makes every answer read only as the type it is sent as, so a file
/// in the bundle can never be taken for a script or a page by a browser that guesses types (#784).
fn security_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

/// Replaces the file service's validators on a `no-cache` response and turns it into a `304` when the request's
/// `If-None-Match` already names the current release's copy.
///
/// Only a full `200` carries an `ETag` at all; a range or error response has none, so a browser cannot store a partial
/// body under a validator.
fn revalidation(response: &mut Response, fingerprint: &str, if_none_match: Option<&HeaderValue>) {
    response.headers_mut().remove(header::LAST_MODIFIED);
    let inner = response
        .headers_mut()
        .remove(header::ETAG)
        .filter(|_| response.status() == StatusCode::OK)
        .and_then(|tag| {
            tag.to_str()
                .ok()
                .map(|tag| tag.trim_matches('"').to_owned())
        });
    let Some(inner) = inner else { return };
    let tag = format!("\"{fingerprint}-{inner}\"");
    if if_none_match.is_some_and(|wanted| names_etag(wanted, &tag)) {
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        *response.body_mut() = Body::empty();
        response.headers_mut().remove(header::CONTENT_LENGTH);
    }
    if let Ok(value) = HeaderValue::from_str(&tag) {
        response.headers_mut().insert(header::ETAG, value);
    }
}

/// True when an `If-None-Match` value is `*` or lists `tag` (a weak `W/` prefix is ignored, as weak comparison does).
fn names_etag(wanted: &HeaderValue, tag: &str) -> bool {
    wanted.to_str().is_ok_and(|wanted| {
        wanted.trim() == "*"
            || wanted
                .split(',')
                .any(|item| item.trim().trim_start_matches("W/") == tag)
    })
}

/// A short hex fingerprint of the bundle in `root`: every file's relative path, and the bytes of every file that
/// keeps its name across releases.
///
/// Content-hashed chunks and the precompressed `.br`/`.gz` copies are left out of the bytes (a chunk's name already is
/// its hash; a copy is derived from the file beside it), which keeps this to the small mutable part of the bundle.
/// When the folder cannot be read the fingerprint is unique to this process, so the browser refetches rather than
/// risk reusing another release's file.
fn bundle_fingerprint(root: &Path) -> String {
    let mut files = Vec::new();
    let hashed = collect_files(root, root, &mut files).and_then(|()| {
        files.sort();
        let mut digest = Sha256::new();
        for relative in &files {
            digest.update(relative.as_bytes());
            digest.update([0]);
            let derived = Path::new(relative).extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("br") || ext.eq_ignore_ascii_case("gz")
            });
            if !immutable_name(&format!("/{relative}")) && !derived {
                let bytes = std::fs::read(root.join(relative))?;
                digest.update((bytes.len() as u64).to_le_bytes());
                digest.update(&bytes);
            }
        }
        Ok(digest.finalize())
    });
    hashed.map_or_else(
        |_| {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            format!("p{nanos:x}")
        },
        |digest| {
            digest[..8].iter().fold(String::new(), |mut hex, byte| {
                let _ = write!(hex, "{byte:02x}");
                hex
            })
        },
    )
}

/// Appends the `/`-separated path, relative to `root`, of every file under `dir`.
fn collect_files(root: &Path, dir: &Path, files: &mut Vec<String>) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_files(root, &path, files)?;
        } else if let Ok(relative) = path.strip_prefix(root) {
            files.push(
                relative
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/"),
            );
        }
    }
    Ok(())
}

/// True when `path` names a file whose name contains a hash of its contents, so the bytes behind it can never change.
///
/// Three shapes qualify: Bun's split chunks, `/chunk-<8 alphanumerics>.js`, the terminal engine,
/// `/ghostty-vt-<8 alphanumerics>.wasm` (the bundler's asset name, `apps/tracer/src/engine-wasm.ts`), and the fingerprinted files the tracer build
/// writes, `<stem>.<10 lowercase hex digits>.<js|css|woff2|wasm>` in any folder (`apps/tracer/fingerprint.ts`; keep the two
/// in step). A file that merely looks like one but is not in the bundle gets the single-page fallback, and [`headers`]
/// never trusts the name when the response is that HTML.
fn immutable_name(path: &str) -> bool {
    let bundled = |prefix: &str, suffix: &str| {
        path.strip_prefix(prefix)
            .and_then(|name| name.strip_suffix(suffix))
            .is_some_and(|hash| {
                hash.len() == 8 && hash.bytes().all(|byte| byte.is_ascii_alphanumeric())
            })
    };
    bundled("/chunk-", ".js")
        || bundled("/ghostty-vt-", ".wasm")
        || bundled("/infraternal_browser_peer_bg-", ".wasm")
        || fingerprinted(path)
}

/// True for a file name ending `.<10 lowercase hex digits>.<js|css|woff2|wasm>` with a non-empty stem before the hash.
///
/// `wasm` is the Secrets vault module (`apps/tracer/secrets-assets.ts`, #830): its loader and its wasm are placed under the
/// same content-hashed names, so both are cached for good like any other fingerprinted file.
fn fingerprinted(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let Some(stem) = ["js", "css", "woff2", "wasm"]
        .iter()
        .find_map(|extension| name.strip_suffix(&format!(".{extension}")))
    else {
        return false;
    };
    stem.len() > 11
        && stem.as_bytes()[stem.len() - 11] == b'.'
        && stem.as_bytes()[stem.len() - 10..]
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Root's release folder, where `installed.json` and each release's `web/` live (D436). Root owns it, 0755.
#[cfg(all(feature = "release", any(feature = "web-forward", target_os = "linux")))]
pub(crate) const ROOT_RELEASES: &str = "/var/lib/infraternal/releases";

/// The slot whose web build matches a binary of version `running`: `trial` while that binary is the release under
/// trial, `current` otherwise (plan r4 G7). Without a record (dev and unsigned builds) it is always `current`.
#[cfg(all(feature = "web-forward", feature = "release"))]
pub(crate) fn slot_for(
    installed: Option<&infraternal_plugin_release::installed::Installed>,
    running: &str,
) -> Slot {
    match installed {
        Some(record) if record.trial.as_deref() == Some(running) => Slot::Trial,
        _ => Slot::Current,
    }
}

#[cfg(feature = "web-forward")]
pub(crate) use forward::{Forward, SERVED_SLOT, is_socket, refresh_slot};

/// The pooled forwarder from the server to the app file server (D436, #892; plan r3 F11, r4 G11).
///
/// Only `GET` and `HEAD` pass; anything else is a `405`, as the in-process file service answers. A forwarded request
/// carries the path, a fixed `Host`, the slot this server chose, and four request headers that change the answer:
/// `Accept-Encoding`, `If-None-Match`, `Range` and `If-Range`. Nothing else passes, so the file server never sees a
/// cookie, an `Authorization` header or a slot a browser made up. The answer keeps its status and body (streamed, never
/// buffered) and only the headers in [`RESPONSE_HEADERS`]: no `Set-Cookie`, no hop-by-hop headers. The security
/// headers are then set here again, so they hold even if the file server left them out.
///
/// Connections are HTTP/1.1 over the file server's Unix socket and are kept for reuse, at most [`POOL_LIMIT`] of them.
/// A connection is busy until its answer's body has been read to the end, so a request takes a ready one or opens a
/// new one. A kept connection the file server has since closed fails before any answer arrives; `GET` and `HEAD` are
/// safe to repeat, so that one request is sent once more on a new connection. Opening a connection is bounded by
/// [`CONNECT_TIMEOUT`] and fails with `502`; waiting for an answer's head is bounded by [`RESPONSE_TIMEOUT`] and fails
/// with `504`.
#[cfg(feature = "web-forward")]
mod forward {
    use super::{SLOT_HEADER, Slot, security_headers};
    use axum::{
        Router,
        body::Body,
        extract::{Request, State},
        http::{HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
        response::Response,
    };
    use bytes::Bytes;
    use http_body_util::Empty;
    use hyper::{
        body::Incoming,
        client::conn::http1::{self, SendRequest},
    };
    use hyper_util::rt::TokioIo;
    use std::{
        path::{Path, PathBuf},
        sync::{
            Arc, Mutex, PoisonError,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };
    use tokio::net::UnixStream;

    /// The most kept-open connections to the file server. A page load asks for a few dozen files over at most six
    /// browser connections per site, so this covers several tabs loading at once; more requests than this at the same
    /// moment still work, on connections that are closed after use.
    pub(crate) const POOL_LIMIT: usize = 32;
    /// How long opening a connection to the file server may take before the request fails with `502`. It is a local
    /// socket, so anything near this means the file server is stuck or not there.
    pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
    /// How long the file server may take to start answering before the request fails with `504`. A file read from
    /// local disk takes milliseconds; the body itself streams without a deadline, so a slow phone is not cut off.
    pub(crate) const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

    /// The request headers passed on: the ones that choose the encoding, the part, or a `304`.
    const REQUEST_HEADERS: [HeaderName; 4] = [
        header::ACCEPT_ENCODING,
        header::IF_NONE_MATCH,
        header::RANGE,
        header::IF_RANGE,
    ];

    /// The answer headers passed back: what describes the body and its caching, and the security headers.
    pub(crate) const RESPONSE_HEADERS: [HeaderName; 13] = [
        header::CONTENT_TYPE,
        header::CONTENT_LENGTH,
        header::CONTENT_ENCODING,
        header::CONTENT_RANGE,
        header::ACCEPT_RANGES,
        header::ETAG,
        header::LAST_MODIFIED,
        header::CACHE_CONTROL,
        header::VARY,
        header::CONTENT_DISPOSITION,
        header::CONTENT_SECURITY_POLICY,
        header::X_FRAME_OPTIONS,
        header::X_CONTENT_TYPE_OPTIONS,
    ];

    /// Whether this server's web requests go to the `trial` slot (`true`) or `current` (`false`). [`refresh_slot`]
    /// sets it from root's record; the update code calls that again when a trial commits. An undo execs the previous
    /// release, whose forwarder picks its slot afresh.
    pub(crate) static SERVED_SLOT: AtomicBool = AtomicBool::new(false);

    /// One kept connection's sending half.
    type Sender = SendRequest<Empty<Bytes>>;

    /// The forwarder. Cloning it is cheap and shares the pool.
    #[derive(Clone)]
    pub(crate) struct Forward {
        /// The shared state.
        inner: Arc<Inner>,
    }

    /// What every clone of a [`Forward`] shares.
    struct Inner {
        /// The file server's HTTP socket.
        socket: PathBuf,
        /// Which slot to ask for, read on every request ([`SERVED_SLOT`] in production).
        trial: &'static AtomicBool,
        /// Kept connections, ready or still busy with an answer's body.
        idle: Mutex<Vec<Sender>>,
        /// See [`CONNECT_TIMEOUT`].
        connect_timeout: Duration,
        /// See [`RESPONSE_TIMEOUT`].
        response_timeout: Duration,
    }

    /// Why a request got no answer from the file server.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Failure {
        /// No connection could be made, or it broke before an answer: `502`.
        Unavailable,
        /// The answer did not start in time: `504`.
        Timeout,
    }

    impl Failure {
        /// The empty answer the browser gets. `no-store` keeps a cache from holding on to an outage.
        fn response(self) -> Response {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = match self {
                Self::Unavailable => StatusCode::BAD_GATEWAY,
                Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
            };
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
    }

    impl Forward {
        /// A forwarder to the file server listening on `socket`, asking for the slot `trial` names, with the
        /// production timeouts.
        pub(crate) fn new(socket: PathBuf, trial: &'static AtomicBool) -> Self {
            Self::with_timeouts(socket, trial, CONNECT_TIMEOUT, RESPONSE_TIMEOUT)
        }

        /// As [`Forward::new`] with other timeouts; tests use short ones.
        pub(crate) fn with_timeouts(
            socket: PathBuf,
            trial: &'static AtomicBool,
            connect_timeout: Duration,
            response_timeout: Duration,
        ) -> Self {
            Self {
                inner: Arc::new(Inner {
                    socket,
                    trial,
                    idle: Mutex::new(Vec::new()),
                    connect_timeout,
                    response_timeout,
                }),
            }
        }

        /// The router that forwards every request it gets.
        pub(crate) fn router(self) -> Router {
            Router::new().fallback(answer).with_state(self)
        }

        /// How many connections the pool holds now, ready or busy.
        #[cfg(test)]
        pub(crate) fn kept(&self) -> usize {
            self.inner
                .idle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len()
        }

        /// The slot to ask for.
        fn slot(&self) -> Slot {
            if self.inner.trial.load(Ordering::Relaxed) {
                Slot::Trial
            } else {
                Slot::Current
            }
        }

        /// Sends one request on a kept or new connection, once more on a new one if a kept one turned out closed,
        /// and keeps the connection for the next request once an answer arrived.
        async fn send(&self, request: &Parts) -> Result<hyper::Response<Incoming>, Failure> {
            let (mut sender, reused) = match self.take_ready() {
                Some(sender) => (sender, true),
                None => (self.connect().await?, false),
            };
            let mut answer = self.exchange(&mut sender, request).await;
            if reused && matches!(answer, Err(Failure::Unavailable)) {
                sender = self.connect().await?;
                answer = self.exchange(&mut sender, request).await;
            }
            if answer.is_ok() {
                self.keep(sender);
            }
            answer
        }

        /// Takes a kept connection that can send now, dropping the ones the file server closed. Busy ones stay.
        fn take_ready(&self) -> Option<Sender> {
            let mut idle = self
                .inner
                .idle
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            idle.retain(|sender| !sender.is_closed());
            let ready = idle.iter().position(SendRequest::is_ready)?;
            Some(idle.swap_remove(ready))
        }

        /// Keeps a connection whose answer has started. It becomes ready again when that answer's body is read to
        /// the end; until then [`Forward::take_ready`] passes it over. Past [`POOL_LIMIT`] it is dropped instead, which
        /// closes it once its body is done.
        fn keep(&self, sender: Sender) {
            let mut idle = self
                .inner
                .idle
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            idle.retain(|sender| !sender.is_closed());
            if idle.len() < POOL_LIMIT {
                idle.push(sender);
            }
        }

        /// Opens a new connection and starts its I/O task, within [`CONNECT_TIMEOUT`].
        async fn connect(&self) -> Result<Sender, Failure> {
            let opened = tokio::time::timeout(self.inner.connect_timeout, async {
                let stream = UnixStream::connect(&self.inner.socket).await.ok()?;
                http1::handshake::<_, Empty<Bytes>>(TokioIo::new(stream))
                    .await
                    .ok()
            })
            .await;
            let Ok(Some((sender, connection))) = opened else {
                tracing::warn!("the app file server did not accept a connection");
                return Err(Failure::Unavailable);
            };
            // The connection's reads and writes run on their own task until the file server closes it or the pool
            // drops its sending half; its end result carries nothing a request needs.
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(sender)
        }

        /// Sends one request on `sender` and waits, within [`RESPONSE_TIMEOUT`], for the answer's head.
        async fn exchange(
            &self,
            sender: &mut Sender,
            request: &Parts,
        ) -> Result<hyper::Response<Incoming>, Failure> {
            let outgoing = outgoing(request, self.slot()).ok_or(Failure::Unavailable)?;
            match tokio::time::timeout(self.inner.response_timeout, sender.send_request(outgoing))
                .await
            {
                Ok(Ok(response)) => Ok(response),
                Ok(Err(_)) => Err(Failure::Unavailable),
                Err(_) => Err(Failure::Timeout),
            }
        }
    }

    /// The handler for every request the router gets: forward `GET` and `HEAD`, refuse the rest.
    async fn answer(State(forward): State<Forward>, request: Request) -> Response {
        let (parts, _body) = request.into_parts();
        let mut response = if parts.method == Method::GET || parts.method == Method::HEAD {
            match forward.send(&parts).await {
                Ok(response) => filtered(response),
                Err(failure) => failure.response(),
            }
        } else {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            response
        };
        security_headers(response.headers_mut());
        response
    }

    /// The request the file server gets for `request`: path only, a fixed `Host`, the slot, and [`REQUEST_HEADERS`].
    /// `None` only if the path cannot be written back as a request target, which a path that arrived as one can.
    fn outgoing(request: &Parts, slot: Slot) -> Option<hyper::Request<Empty<Bytes>>> {
        let mut builder = hyper::Request::builder()
            .method(request.method.clone())
            .uri(request.uri.path())
            .header(header::HOST, HeaderValue::from_static("localhost"))
            .header(SLOT_HEADER, HeaderValue::from_static(slot.as_str()));
        for name in &REQUEST_HEADERS {
            for value in request.headers.get_all(name) {
                builder = builder.header(name.clone(), value.clone());
            }
        }
        builder.body(Empty::new()).ok()
    }

    /// The browser's answer: the file server's status and streamed body, with only [`RESPONSE_HEADERS`].
    fn filtered(response: hyper::Response<Incoming>) -> Response {
        let (parts, body) = response.into_parts();
        let mut answer = Response::new(Body::new(body));
        *answer.status_mut() = parts.status;
        for name in &RESPONSE_HEADERS {
            for value in parts.headers.get_all(name) {
                answer.headers_mut().append(name.clone(), value.clone());
            }
        }
        answer
    }

    /// Whether `path` is a Unix socket (following a link, as a socket unit's path never is one).
    pub(crate) fn is_socket(path: &Path) -> bool {
        use std::os::unix::fs::FileTypeExt as _;
        std::fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket())
    }

    /// Points [`SERVED_SLOT`] at the slot whose web build matches this binary, from root's `installed.json`.
    ///
    /// Called when the forwarder is built, and again by the update code when a trial commits (plan r4 G7); an undo
    /// execs the previous release instead, which calls it from its own new forwarder. An unreadable record means
    /// `current`: the committed web build is the safe answer, and the failure is logged. Without the `release` feature
    /// there is no record and the slot stays `current`.
    pub(crate) fn refresh_slot() {
        #[cfg(feature = "release")]
        {
            use infraternal_plugin_release::{installed, retention::ROOT_RELEASE_OWNER};
            let record = std::fs::File::open(super::ROOT_RELEASES)
                .and_then(|folder| installed::read_installed(&folder, ROOT_RELEASE_OWNER));
            let slot = match record {
                Ok(record) => super::slot_for(record.as_ref(), crate::VERSION),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "the installed release record could not be read; serving the current web build"
                    );
                    Slot::Current
                }
            };
            SERVED_SLOT.store(slot == Slot::Trial, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
#[path = "web_assets_tests.rs"]
mod tests;
