//! Exercises actual static file services, encoding negotiation, byte lengths and SPA cache policy.

use super::*;
use axum::{body::Body, http::Request};
use http_body_util::BodyExt;
use tower::ServiceExt;

/// Writes a small bundle (chunks with their encodings, the page, a font, `main.js`, `favicon.ico`) under `target/` and
/// returns its directory (the test removes it) with the router that serves it.
fn fixture() -> (PathBuf, Router) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("web-assets-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(root.join("fonts/a")).unwrap();
    std::fs::create_dir_all(root.join("secrets")).unwrap();
    std::fs::create_dir_all(root.join("downloads")).unwrap();
    for (name, bytes) in [
        ("chunk-1234abcd.js", b"identity payload".as_slice()),
        ("chunk-1234abcd.js.gz", b"gzip".as_slice()),
        ("chunk-1234abcd.js.br", b"br".as_slice()),
        ("ghostty-vt-1234abcd.wasm", b"\0asm engine".as_slice()),
        ("ghostty-vt-1234abcd.wasm.br", b"br wasm".as_slice()),
        ("index.html", b"<html>entry</html>".as_slice()),
        ("index.html.br", b"compressed html".as_slice()),
        ("font.woff2", b"font bytes".as_slice()),
        ("main.js", b"mutable entry".as_slice()),
        ("main.0123456789.js", b"fingerprinted entry".as_slice()),
        ("ui.89abcdef01.css", b"fingerprinted sheet".as_slice()),
        (
            "fonts/a/roman.latin.2468ace135.woff2",
            b"fingerprinted font".as_slice(),
        ),
        ("favicon.ico", b"\0\0\x01\0icon".as_slice()),
        (
            "secrets/infraternal_secrets_wasm_bg.0a1b2c3d4e.wasm",
            b"\0asm vault".as_slice(),
        ),
        (
            "downloads/infraternal-browser-extension-chromium.zip",
            b"PK\x03\x04zip".as_slice(),
        ),
    ] {
        std::fs::write(root.join(name), bytes).unwrap();
    }
    // The docs tree, flat as an instance serves it: the front page, one real page and the docs' own "not found" page.
    std::fs::create_dir_all(root.join("docs/reference/keys")).unwrap();
    std::fs::write(root.join("docs/index.html"), b"<html>docs home</html>").unwrap();
    std::fs::write(
        root.join("docs/reference/keys/index.html"),
        b"<html>keys page</html>",
    )
    .unwrap();
    std::fs::write(root.join("docs/404.html"), b"<html>docs not found</html>").unwrap();
    let app = router(root.clone());
    (root, app)
}

/// #527: a path under `/docs/` with no page is a `404` that carries the docs' own "not found" page, never the app
/// shell (a blank page in Safari). Real docs pages stay `200`, app routes keep the shell (covered by the test above), and `HEAD` answers as `GET`.
#[tokio::test]
async fn missing_docs_pages_are_404_with_the_docs_page_not_the_app_shell() {
    let (root, app) = fixture();
    for path in [
        "/docs/nonexistent-page/",
        "/docs/nonexistent-page",
        "/docs/user/reference/keys/",
        "/docs/reference/nope/deeper/",
        "/docs/missing.png",
    ] {
        let response = get(&app, path, &[]).await;
        assert_eq!(response.status(), 404, "{path}");
        assert!(
            response.headers()[header::CONTENT_TYPE]
                .as_bytes()
                .starts_with(b"text/html"),
            "{path}"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-cache",
            "{path}"
        );
        let length = response.headers()[header::CONTENT_LENGTH].clone();
        let head = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("HEAD")
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(head.status(), 404, "HEAD {path}");
        assert_eq!(head.headers()[header::CONTENT_LENGTH], length, "{path}");
        assert!(
            head.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
        let body = String::from_utf8(
            get(&app, path, &[])
                .await
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("docs not found"), "{path}: {body}");
    }
    for (path, text) in [
        ("/docs/", "docs home"),
        ("/docs/reference/keys/", "keys page"),
    ] {
        let response = get(&app, path, &[]).await;
        assert_eq!(response.status(), 200, "{path}");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains(text), "{path}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// Verify negotiated encodings, case-insensitive Vary tokens and exact response lengths.
#[tokio::test]
async fn encodings_and_identity_have_correct_headers_and_sizes() {
    let (root, app) = fixture();
    for (accept, encoding, bytes) in [
        ("br, gzip", Some("br"), b"br".as_slice()),
        ("gzip", Some("gzip"), b"gzip".as_slice()),
        ("br;q=0.5, gzip;q=1", Some("gzip"), b"gzip".as_slice()),
        ("identity", None, b"identity payload".as_slice()),
        ("br;q=0, gzip;q=0", None, b"identity payload".as_slice()),
        ("", None, b"identity payload".as_slice()),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/chunk-1234abcd.js")
                    .header(header::ACCEPT_ENCODING, accept)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_ENCODING)
                .map(|v| v.to_str().unwrap()),
            encoding
        );
        assert!(
            response.headers()[header::VARY]
                .to_str()
                .unwrap()
                .eq_ignore_ascii_case("Accept-Encoding")
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
        assert_eq!(response.headers()[header::CONTENT_TYPE], "text/javascript");
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH].to_str().unwrap(),
            bytes.len().to_string()
        );
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            bytes
        );
    }
    let head = app
        .clone()
        .oneshot(
            Request::builder()
                .method("HEAD")
                .uri("/chunk-1234abcd.js")
                .header(header::ACCEPT_ENCODING, "br")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head.headers()[header::CONTENT_LENGTH], "2");
    assert_eq!(head.headers()[header::CONTENT_ENCODING], "br");
    assert!(
        head.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    std::fs::remove_dir_all(root).unwrap();
}

/// The terminal engine's content-hashed wasm streams: `application/wasm` (streaming compilation refuses any other type),
/// a year-long immutable cache and its Brotli encoding. A wasm name without the bundler's hash is not immutable (#573).
#[tokio::test]
async fn engine_wasm_is_served_as_wasm_and_cached_for_good() {
    let (root, app) = fixture();
    let response = get(&app, "/ghostty-vt-1234abcd.wasm", &[]).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/wasm");
    assert_eq!(response.headers()[header::CONTENT_ENCODING], "br");
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );
    std::fs::write(root.join("ghostty-vt.wasm"), b"\0asm plain").unwrap();
    let plain = get(&app, "/ghostty-vt.wasm", &[]).await;
    assert_eq!(plain.headers()[header::CACHE_CONTROL], "no-cache");
    std::fs::remove_dir_all(root).unwrap();
}

/// Pages and mutable files are `no-cache` and served in their best encoding; a chunk whose `.br` is gone falls back to
/// gzip. (A path naming a missing file is a 404, covered by the test below.)
#[tokio::test]
async fn spa_and_mutable_assets_revalidate_and_missing_brotli_uses_gzip() {
    let (root, app) = fixture();
    for (path, encoding) in [
        ("/", Some("br")),
        ("/index.html", Some("br")),
        ("/saved/session", Some("br")),
        ("/font.woff2", None),
        ("/main.js", None),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::ACCEPT_ENCODING, "br, gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-cache",
            "{path}"
        );
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_ENCODING)
                .map(|v| v.to_str().unwrap()),
            encoding,
            "{path}"
        );
    }
    std::fs::remove_file(root.join("chunk-1234abcd.js.br")).unwrap();
    let fallback = app
        .oneshot(
            Request::builder()
                .uri("/chunk-1234abcd.js")
                .header(header::ACCEPT_ENCODING, "br, gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fallback.headers()[header::CONTENT_ENCODING], "gzip");
    std::fs::remove_dir_all(root).unwrap();
}

/// #518: a request for a file that is not in the bundle (it names an extension) is a 404, never the SPA page, so tools
/// that fetch `/favicon.ico`, `/robots.txt` or a stale chunk get an honest answer. Extensionless app routes still
/// get the SPA page, and the real icon is served as an image.
#[tokio::test]
async fn missing_files_are_404_and_app_routes_still_get_the_page() {
    let (root, app) = fixture();
    for path in [
        "/robots.txt",
        "/chunk-deadbeef.js",
        "/icons/nope.png",
        "/a/b.css",
    ] {
        let response = get(&app, path, &[]).await;
        assert_eq!(response.status(), 404, "{path}");
        assert_ne!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|v| v.as_bytes().starts_with(b"text/html")),
            Some(true),
            "{path}"
        );
    }
    for path in ["/", "/saved/session", "/approve/anything"] {
        let response = get(&app, path, &[]).await;
        assert_eq!(response.status(), 200, "{path}");
        assert!(
            response.headers()[header::CONTENT_TYPE]
                .as_bytes()
                .starts_with(b"text/html"),
            "{path}"
        );
    }
    let icon = get(&app, "/favicon.ico", &[]).await;
    assert_eq!(icon.status(), 200);
    assert!(
        icon.headers()[header::CONTENT_TYPE]
            .as_bytes()
            .starts_with(b"image/"),
        "favicon.ico is an image, not the SPA page"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn no_other_site_may_frame_the_app() {
    // J134 P3-1: the approval page is the SPA's index, served for any path.
    let (root, app) = fixture();
    for path in [
        "/",
        "/index.html",
        "/approve/anything",
        "/chunk-1234abcd.js",
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.headers()[header::CONTENT_SECURITY_POLICY],
            "frame-ancestors 'none'",
            "{path}"
        );
        assert_eq!(
            response.headers()[header::X_FRAME_OPTIONS],
            "DENY",
            "{path}"
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// #784: no response may be read as another type than it is sent as. `nosniff` is on every answer, including the app
/// page, a docs miss, a `404` and a refused download, and no answer is marked as a file to save.
#[tokio::test]
async fn every_answer_says_nosniff() {
    let (root, app) = fixture();
    for (path, status) in [
        ("/", StatusCode::OK),
        ("/approve/anything", StatusCode::OK),
        ("/chunk-1234abcd.js", StatusCode::OK),
        ("/docs/nonexistent-page/", StatusCode::NOT_FOUND),
        ("/missing.png", StatusCode::NOT_FOUND),
        (
            "/downloads/infraternal-browser-extension-chromium.zip",
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = get(&app, path, &[]).await;
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(
            response.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff",
            "{path}"
        );
        assert!(
            response
                .headers()
                .get(header::CONTENT_DISPOSITION)
                .is_none(),
            "{path}"
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// #931 Q10: the browser extension comes only from the browser stores and infraternal.com, never from a server. The
/// fixture's web root still holds a package under `downloads/` (as an older release's payload kept on disk does), and
/// every spelling the file service would resolve to it is a bare `404`: plain, percent-escaped, doubled or `.`
/// slashes, a `HEAD`, the folder itself and a name that is not there. A file merely named like the folder elsewhere is
/// untouched.
#[tokio::test]
async fn extension_downloads_are_never_served() {
    let (root, app) = fixture();
    std::fs::write(
        root.join("downloads/infraternal-browser-extension-firefox.zip"),
        b"PK\x03\x04zip",
    )
    .unwrap();
    for path in [
        "/downloads/infraternal-browser-extension-chromium.zip",
        "/downloads/infraternal-browser-extension-firefox.zip",
        "/downloads/infraternal-browser-extension-chromium.zip.br",
        "/download%73/infraternal-browser-extension-chromium.zip",
        "/%64ownloads/infraternal-browser-extension-chromium.zip",
        "/downloads%2Finfraternal-browser-extension-chromium.zip",
        "//downloads/infraternal-browser-extension-chromium.zip",
        "/./downloads/infraternal-browser-extension-chromium.zip",
        "/downloads/",
        "/downloads",
        "/downloads/other.zip",
    ] {
        for method in [axum::http::Method::GET, axum::http::Method::HEAD] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert!(body.is_empty(), "{method} {path}");
        }
    }
    // Only the first folder is refused: the app's own routes and files keep working.
    assert_eq!(
        get(&app, "/settings/downloads", &[]).await.status(),
        StatusCode::OK
    );
    assert_eq!(get(&app, "/main.js", &[]).await.status(), StatusCode::OK);
    std::fs::remove_dir_all(root).unwrap();
}

/// The path reading the refusal relies on: percent escapes decoded, empty and `.` segments skipped, a broken escape
/// kept as it is.
#[test]
fn first_folder_reads_the_path_as_the_file_service_does() {
    for (path, first) in [
        ("/", None),
        ("", None),
        ("/downloads/a.zip", Some("downloads")),
        ("/download%73/a.zip", Some("downloads")),
        ("/DOWNLOAD%53/a.zip", Some("DOWNLOADS")),
        ("///./downloads", Some("downloads")),
        ("/%2E/downloads/", Some("downloads")),
        ("/..downloads", Some("..downloads")),
        ("/down%6", Some("down%6")),
        ("/down%zzloads", Some("down%zzloads")),
        ("/docs/downloads/", Some("docs")),
    ] {
        assert_eq!(
            super::first_folder(path).map(|bytes| String::from_utf8(bytes).unwrap()),
            first.map(str::to_owned),
            "{path}"
        );
    }
}

/// A bundle holding only `main.js` (and its brotli copy), with every file given the one fixed file time that
/// reproducible builds use, so the file service's own (time, size) `ETag` cannot tell two releases apart.
fn release(main: &[u8], main_br: &[u8]) -> (PathBuf, Router) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("web-release-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    for (name, bytes) in [
        ("index.html", b"<html>entry</html>".as_slice()),
        ("main.js", main),
        ("main.js.br", main_br),
    ] {
        std::fs::write(root.join(name), bytes).unwrap();
        std::fs::File::options()
            .write(true)
            .open(root.join(name))
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1))
            .unwrap();
    }
    let app = router(root.clone());
    (root, app)
}

/// Sends one `GET` to `app` as a browser that accepts brotli, with `extra` request headers (the validators under test).
async fn get(app: &Router, uri: &str, extra: &[(header::HeaderName, &str)]) -> Response {
    let mut request = Request::builder()
        .uri(uri)
        .header(header::ACCEPT_ENCODING, "br");
    for (name, value) in extra {
        request = request.header(name, *value);
    }
    app.clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// #500, J538: a browser holding release A's `main.js` must not be told it is current when release B has a
/// different `main.js` of the same size under the same file time. That mix left iPhones on the old entry script,
/// which imported chunk names the new release no longer has ("Could not load setup").
#[tokio::test]
async fn a_different_release_with_equally_sized_files_is_never_not_modified() {
    let (root_a, release_a) = release(b"entry script A", b"brotli copy A");
    let (root_b, release_b) = release(b"entry script B", b"brotli copy B");
    let a = get(&release_a, "/main.js", &[]).await;
    let b = get(&release_b, "/main.js", &[]).await;
    let (tag_a, tag_b) = (
        a.headers()[header::ETAG].clone(),
        b.headers()[header::ETAG].clone(),
    );
    assert_ne!(
        tag_a, tag_b,
        "same size and time must not give the same ETag"
    );
    let revalidated = get(
        &release_b,
        "/main.js",
        &[(header::IF_NONE_MATCH, tag_a.to_str().unwrap())],
    )
    .await;
    assert_eq!(
        revalidated.status(),
        200,
        "release B must send its own main.js"
    );
    assert_eq!(
        revalidated
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"brotli copy B"
    );
    // Release A's own page keeps working with the cheap answer.
    let same = get(
        &release_a,
        "/main.js",
        &[(header::IF_NONE_MATCH, tag_a.to_str().unwrap())],
    )
    .await;
    assert_eq!(same.status(), 304);
    assert_eq!(same.headers()[header::ETAG], tag_a);
    assert_eq!(same.headers()[header::CACHE_CONTROL], "no-cache");
    assert!(
        same.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    // The file time is the same in every release, so If-Modified-Since never decides anything.
    let by_date = get(
        &release_b,
        "/main.js",
        &[(header::IF_MODIFIED_SINCE, "Fri, 01 Jan 2100 00:00:00 GMT")],
    )
    .await;
    assert_eq!(by_date.status(), 200);
    assert!(by_date.headers().get(header::LAST_MODIFIED).is_none());
    std::fs::remove_dir_all(root_a).unwrap();
    std::fs::remove_dir_all(root_b).unwrap();
}

/// The same holds for a release that changes only the page (`index.html`) or a file the browser fetched earlier.
#[tokio::test]
async fn the_etag_follows_the_whole_bundle() {
    let (root_a, release_a) = release(b"entry script", b"brotli copy");
    let first = get(&release_a, "/main.js", &[]).await.headers()[header::ETAG].clone();
    let (root_c, _) = release(b"entry script", b"brotli copy");
    std::fs::write(root_c.join("index.html"), b"<html>other</html>").unwrap();
    let changed = router(root_c.clone());
    let second = get(&changed, "/main.js", &[]).await.headers()[header::ETAG].clone();
    assert_ne!(
        first, second,
        "a changed bundle must change every mutable ETag"
    );
    std::fs::remove_dir_all(root_a).unwrap();
    std::fs::remove_dir_all(root_c).unwrap();
}

/// GET and HEAD identify the same negotiated representation, including SPA fallbacks. Encodings may have
/// different strong validators because their bytes differ; compare methods with identical Accept-Encoding.
#[tokio::test]
async fn head_and_get_share_validators_and_conditional_responses() {
    let (root, _) = fixture();
    std::fs::write(root.join("main.js.br"), b"br entry").unwrap();
    std::fs::write(root.join("main.js.gz"), b"gzip entry").unwrap();
    let app = router(root.clone());
    for path in ["/main.js", "/", "/index.html", "/saved/session"] {
        for encoding in ["identity", "br", "gzip"] {
            let mut get_headers: Option<axum::http::HeaderMap> = None;
            for method in ["GET", "HEAD"] {
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(method)
                            .uri(path)
                            .header(header::ACCEPT_ENCODING, encoding)
                            .header(header::IF_MODIFIED_SINCE, "Fri, 01 Jan 2100 00:00:00 GMT")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), 200, "{method} {path} {encoding}");
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
                assert!(response.headers().get(header::LAST_MODIFIED).is_none());
                if let Some(get_headers) = &get_headers {
                    for name in [
                        header::ETAG,
                        header::CONTENT_LENGTH,
                        header::CONTENT_ENCODING,
                    ] {
                        assert_eq!(
                            response.headers().get(&name),
                            get_headers.get(&name),
                            "{name}: {path} {encoding}"
                        );
                    }
                } else {
                    get_headers = Some(response.headers().clone());
                }
                let tag = response.headers()[header::ETAG].clone();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(
                    body.is_empty(),
                    method == "HEAD",
                    "{method} {path} {encoding}"
                );
                let conditional = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(method)
                            .uri(path)
                            .header(header::ACCEPT_ENCODING, encoding)
                            .header(header::IF_NONE_MATCH, &tag)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(conditional.status(), 304, "{method} {path} {encoding}");
                assert_eq!(conditional.headers()[header::ETAG], tag);
                assert_eq!(conditional.headers()[header::CACHE_CONTROL], "no-cache");
                assert!(conditional.headers().get(header::CONTENT_LENGTH).is_none());
                assert!(
                    conditional
                        .into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes()
                        .is_empty()
                );
            }
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// #573: files whose name carries a content hash are cached for a year and revalidate never; look-alikes that are not
/// that shape (a short hash, upper-case, a stem that is only the hash, another extension, a missing file) stay `no-cache`.
#[tokio::test]
async fn fingerprinted_files_are_immutable_and_look_alikes_are_not() {
    let (root, app) = fixture();
    for path in [
        "/main.0123456789.js",
        "/ui.89abcdef01.css",
        "/fonts/a/roman.latin.2468ace135.woff2",
        // The Secrets vault module's wasm (#830): fingerprinted by the tracer build like the files above.
        "/secrets/infraternal_secrets_wasm_bg.0a1b2c3d4e.wasm",
    ] {
        let response = get(&app, path, &[]).await;
        assert_eq!(response.status(), 200, "{path}");
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable",
            "{path}"
        );
    }
    for name in [
        "main.js",
        "main.012345678.js",
        "main.0123456789a.js",
        "main.ABCDEF0123.js",
        ".0123456789.js",
        "main.0123456789.map",
        "main.0123456789.html",
    ] {
        assert!(!fingerprinted(&format!("/{name}")), "{name}");
    }
    // A fingerprinted name the bundle does not hold is a bare 404 (a file extension the bundle lacks), never an immutable shell.
    let missing = get(&app, "/main.fedcba9876.js", &[]).await;
    assert_eq!(missing.status(), 404);
    assert_ne!(
        missing.headers()[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );
    std::fs::remove_dir_all(root).unwrap();
}

/// The forwarder to the app file server (D436, #892): what passes each way, the slot, the failures, connection reuse,
/// and that a forwarded answer equals the in-process one.
#[cfg(feature = "web-forward")]
mod forward_tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderName, Method};
    use std::{
        sync::{Mutex, atomic::AtomicBool},
        time::Duration,
    };
    use tokio::{net::UnixListener, sync::oneshot, task::JoinHandle};

    /// A slot choice that always says `current`.
    static CURRENT: AtomicBool = AtomicBool::new(false);
    /// A slot choice that always says `trial`.
    static TRIAL: AtomicBool = AtomicBool::new(true);

    /// A scratch folder for sockets, removed when dropped; short, because a socket path holds at most 108 bytes.
    struct Scratch(PathBuf);

    impl Scratch {
        /// Makes an empty folder under the temporary folder.
        fn new() -> Self {
            let name = uuid::Uuid::new_v4().simple().to_string();
            let path = std::env::temp_dir().join(format!("wa-{}", &name[..12]));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        /// The file server's socket path inside the folder.
        fn socket(&self) -> PathBuf {
            self.0.join("http.sock")
        }
    }

    impl Drop for Scratch {
        /// Removes the folder and the sockets in it.
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Serves `app` on a Unix socket at `socket` until the returned sender is used or dropped.
    fn upstream(socket: &Path, app: Router) -> (oneshot::Sender<()>, JoinHandle<()>) {
        let listener = UnixListener::bind(socket).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        (stop, task)
    }

    /// Sends `method path` with `headers` through `app` and returns the status, headers and whole body.
    async fn call(
        app: &Router,
        method: Method,
        path: &str,
        headers: &[(HeaderName, &str)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(name, *value);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, body.to_vec())
    }

    /// The requests an upstream from [`recorder`] saw: each one's target and headers, in order.
    type Seen = Arc<Mutex<Vec<(String, HeaderMap)>>>;

    /// An upstream that records each request's target and headers and answers `ok`.
    fn recorder() -> (Router, Seen) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        let app = Router::new().fallback(move |request: Request<Body>| {
            let record = Arc::clone(&record);
            async move {
                record
                    .lock()
                    .unwrap()
                    .push((request.uri().to_string(), request.headers().clone()));
                "ok"
            }
        });
        (app, seen)
    }

    /// Only the four headers that change the answer pass, plus the slot this server set itself and a fixed `Host`;
    /// a cookie, credentials, a forged slot and the query string never reach the file server.
    #[tokio::test]
    async fn forward_passes_only_allowed_request_headers_and_sets_the_slot() {
        let scratch = Scratch::new();
        let (app, seen) = recorder();
        let (_stop, _task) = upstream(&scratch.socket(), app);
        let forward = Forward::new(scratch.socket(), &CURRENT).router();
        let (status, _, body) = call(
            &forward,
            Method::GET,
            "/main.js?token=secret",
            &[
                (header::COOKIE, "session=secret"),
                (header::AUTHORIZATION, "Bearer secret"),
                (HeaderName::from_static(SLOT_HEADER), "trial"),
                (HeaderName::from_static("x-forwarded-for"), "203.0.113.9"),
                (header::ACCEPT_ENCODING, "br, gzip"),
                (header::IF_NONE_MATCH, "\"tag\""),
                (header::RANGE, "bytes=0-1"),
                (header::IF_RANGE, "\"tag\""),
            ],
        )
        .await;
        assert_eq!(
            (status, body.as_slice()),
            (StatusCode::OK, b"ok".as_slice())
        );
        let seen = seen.lock().unwrap();
        let (target, headers) = &seen[0];
        assert_eq!(target, "/main.js");
        assert_eq!(headers[SLOT_HEADER], "current");
        assert_eq!(headers[header::HOST], "localhost");
        assert_eq!(headers[header::ACCEPT_ENCODING], "br, gzip");
        assert_eq!(headers[header::IF_NONE_MATCH], "\"tag\"");
        assert_eq!(headers[header::RANGE], "bytes=0-1");
        assert_eq!(headers[header::IF_RANGE], "\"tag\"");
        assert_eq!(headers.get_all(SLOT_HEADER).iter().count(), 1);
        for absent in ["cookie", "authorization", "x-forwarded-for"] {
            assert!(
                headers.get(absent).is_none(),
                "{absent} reached the file server"
            );
        }
    }

    /// A server running the release under trial asks for the trial slot.
    #[tokio::test]
    async fn forward_asks_for_the_trial_slot_when_selected() {
        let scratch = Scratch::new();
        let (app, seen) = recorder();
        let (_stop, _task) = upstream(&scratch.socket(), app);
        let forward = Forward::new(scratch.socket(), &TRIAL).router();
        let (status, _, _) = call(&forward, Method::HEAD, "/", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(seen.lock().unwrap()[0].1[SLOT_HEADER], "trial");
    }

    /// Only listed answer headers come back: no `Set-Cookie`, nothing private, and the security headers are set
    /// even when the file server left them out.
    #[tokio::test]
    async fn forward_passes_only_allowed_response_headers() {
        let scratch = Scratch::new();
        let app = Router::new().fallback(|| async {
            (
                [
                    (header::SET_COOKIE, "session=planted"),
                    (HeaderName::from_static("x-private"), "1"),
                    (header::CONTENT_TYPE, "text/javascript"),
                    (header::ETAG, "\"e\""),
                    (header::CACHE_CONTROL, "no-cache"),
                ],
                "body",
            )
        });
        let (_stop, _task) = upstream(&scratch.socket(), app);
        let forward = Forward::new(scratch.socket(), &CURRENT).router();
        let (status, headers, body) = call(&forward, Method::GET, "/main.js", &[]).await;
        assert_eq!(
            (status, body.as_slice()),
            (StatusCode::OK, b"body".as_slice())
        );
        assert!(headers.get(header::SET_COOKIE).is_none());
        assert!(headers.get("x-private").is_none());
        assert_eq!(headers[header::CONTENT_TYPE], "text/javascript");
        assert_eq!(headers[header::ETAG], "\"e\"");
        assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            "frame-ancestors 'none'"
        );
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    /// Methods other than `GET` and `HEAD` are answered here with `405` and never reach the file server.
    #[tokio::test]
    async fn forward_refuses_other_methods() {
        let scratch = Scratch::new();
        // No file server listens: a forwarded request would be a 502.
        let forward = Forward::new(scratch.socket(), &CURRENT).router();
        for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
            let (status, headers, _) = call(&forward, method.clone(), "/main.js", &[]).await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
            assert_eq!(headers[header::ALLOW], "GET, HEAD");
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        }
    }

    /// No file server is a `502` that no cache keeps, with the security headers.
    #[tokio::test]
    async fn forward_fails_closed_with_502_without_a_file_server() {
        let scratch = Scratch::new();
        let forward = Forward::new(scratch.socket(), &CURRENT).router();
        let (status, headers, body) = call(&forward, Method::GET, "/main.js", &[]).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(body, Vec::<u8>::new());
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    }

    /// A file server that never starts its answer is a `504` once the response deadline passes. The deadline is the
    /// behaviour under test, shortened so the test stays quick; nothing here sleeps.
    #[tokio::test]
    async fn forward_fails_closed_with_504_when_the_answer_never_starts() {
        let scratch = Scratch::new();
        let app = Router::new().fallback(|| async {
            std::future::pending::<()>().await;
            "never"
        });
        let (_stop, _task) = upstream(&scratch.socket(), app);
        let forward = Forward::with_timeouts(
            scratch.socket(),
            &CURRENT,
            Duration::from_secs(5),
            Duration::from_millis(200),
        )
        .router();
        let (status, headers, _) = call(&forward, Method::GET, "/main.js", &[]).await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    }

    /// A connection is kept after an answer, and a kept connection the file server closed (a restart) costs the
    /// request nothing: it is sent again on a new connection.
    #[tokio::test]
    async fn forward_keeps_connections_and_survives_a_file_server_restart() {
        let scratch = Scratch::new();
        let first = Router::new().fallback(|| async { "first" });
        let (stop, task) = upstream(&scratch.socket(), first);
        let forward = Forward::new(scratch.socket(), &CURRENT);
        let app = forward.clone().router();
        let (status, _, body) = call(&app, Method::GET, "/a.js", &[]).await;
        assert_eq!(
            (status, body.as_slice()),
            (StatusCode::OK, b"first".as_slice())
        );
        assert_eq!(forward.kept(), 1);

        // The file server restarts: the old one closes its idle connections and exits, a new one binds the path.
        stop.send(()).unwrap();
        task.await.unwrap();
        std::fs::remove_file(scratch.socket()).unwrap();
        let second = Router::new().fallback(|| async { "second" });
        let (_stop, _task) = upstream(&scratch.socket(), second);
        let (status, _, body) = call(&app, Method::GET, "/a.js", &[]).await;
        assert_eq!(
            (status, body.as_slice()),
            (StatusCode::OK, b"second".as_slice())
        );
        assert!(forward.kept() <= forward::POOL_LIMIT);
    }

    /// The slot follows root's record: `trial` only while the running version is the recorded trial.
    #[cfg(feature = "release")]
    #[test]
    fn forward_slot_follows_the_record() {
        use infraternal_plugin_release::installed::Installed;
        let record = Installed {
            current: "edge-20261201T000000Z".to_owned(),
            previous: None,
            trial: Some("edge-20261202T000000Z".to_owned()),
            channel: "edge".to_owned(),
        };
        assert_eq!(
            slot_for(Some(&record), "edge-20261202T000000Z"),
            Slot::Trial
        );
        assert_eq!(
            slot_for(Some(&record), "edge-20261201T000000Z"),
            Slot::Current
        );
        assert_eq!(slot_for(Some(&record), "dev"), Slot::Current);
        assert_eq!(slot_for(None, "edge-20261202T000000Z"), Slot::Current);
    }

    /// Through the real file server, every answer (status, body, encoding, caching and validator) is the one the
    /// in-process service gives for the same bundle, and a revalidation still ends in `304`.
    #[cfg(all(feature = "release", target_os = "linux"))]
    #[tokio::test]
    async fn forward_answers_match_in_process() {
        use crate::web_files::{Files, Source};
        let (root, local) = fixture();
        // The file server refuses a root folder others can write; the fixture's mode follows the umask.
        let mode = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755);
        std::fs::set_permissions(&root, mode).unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        let files = Files::new(Source::Fixed {
            root: root.clone(),
            owner,
        })
        .unwrap();
        let scratch = Scratch::new();
        let (_stop, _task) = upstream(&scratch.socket(), Files::app(Arc::new(files)));
        let forwarded = Forward::new(scratch.socket(), &CURRENT).router();
        let compared = [
            header::CONTENT_TYPE,
            header::CONTENT_ENCODING,
            header::CACHE_CONTROL,
            header::ETAG,
            header::VARY,
            header::CONTENT_DISPOSITION,
        ];
        for path in [
            "/",
            "/main.js",
            "/chunk-1234abcd.js",
            "/ghostty-vt-1234abcd.wasm",
            "/main.0123456789.js",
            "/settings/devices",
            "/missing.js",
            "/docs/reference/keys/",
            "/docs/nowhere/",
            "/downloads/infraternal-browser-extension-chromium.zip",
        ] {
            let encoding = [(header::ACCEPT_ENCODING, "br")];
            let near = call(&local, Method::GET, path, &encoding).await;
            let far = call(&forwarded, Method::GET, path, &encoding).await;
            assert_eq!(far.0, near.0, "{path}");
            assert_eq!(far.2, near.2, "{path}");
            for name in &compared {
                assert_eq!(far.1.get(name), near.1.get(name), "{path} {name}");
            }
        }
        let (_, headers, _) = call(&forwarded, Method::GET, "/main.js", &[]).await;
        let tag = headers[header::ETAG].to_str().unwrap().to_owned();
        let (status, _, body) = call(
            &forwarded,
            Method::GET,
            "/main.js",
            &[(header::IF_NONE_MATCH, tag.as_str())],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert_eq!(body, Vec::<u8>::new());
        let (status, headers, body) = call(
            &forwarded,
            Method::GET,
            "/main.js",
            &[(header::RANGE, "bytes=0-6")],
        )
        .await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body, b"mutable");
        assert!(headers.get(header::CONTENT_RANGE).is_some());
        std::fs::remove_dir_all(root).unwrap();
    }
}
