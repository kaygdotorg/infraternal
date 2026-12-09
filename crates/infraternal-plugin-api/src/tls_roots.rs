//! Where to find the operating system's public TLS roots (#483).
//!
//! The binaries link a vendored OpenSSL, whose built-in default path names the
//! build machine's prefix, which usually does not exist on the host.
//! OpenSSL clients use `public_root_store` and rustls clients use `first_present`.
//! Both load the first fixed bundle that passes root ownership and permission
//! checks and ignore paths selected through the environment. The one exception
//! is the test-only `test-trust-anchor` build: both kinds of client then also
//! trust the file named by its variable (`test_trust_anchor_file`).
//!
//! The list is in order. The Linux distributions come first, then
//! `/etc/ssl/cert.pem`, the bundle macOS ships (also on Alpine and the BSDs,
//! where it is normally the same file as the Linux name). Before macOS was on
//! the list, a Mac's `infraternal up` could not reach any public HTTPS server.

#[cfg(feature = "tls-roots")]
use openssl::{
    error::ErrorStack,
    ssl::SslFiletype,
    x509::store::{X509Lookup, X509Store, X509StoreBuilder},
};
use std::path::Path;
#[cfg(unix)]
use std::{fs, os::unix::fs::MetadataExt};

/// System CA bundle files, most common first. Each is a PEM file of trusted roots.
pub const SYSTEM_CA_BUNDLES: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// The first fixed bundle that is a protected, root-owned regular file, if any.
///
/// `None` means none of the listed files is safe to trust. Callers must not
/// fall back to OpenSSL's defaults, because those defaults can include paths
/// selected by the process environment.
#[must_use]
pub fn first_present() -> Option<&'static str> {
    SYSTEM_CA_BUNDLES
        .into_iter()
        .find(|bundle| root_owned_bundle(Path::new(bundle)))
}

/// Build a fresh store containing only the first trusted fixed system bundle.
///
/// The empty store is intentional when no approved bundle exists: public
/// servers then fail verification rather than inheriting environment-selected
/// OpenSSL roots. A caller with a separately configured server CA builds its
/// own store for that explicit trust decision.
///
/// # Errors
///
/// Returns an OpenSSL error if it cannot create the store or file lookup, or
/// parse the selected bundle.
#[cfg(feature = "tls-roots")]
pub fn public_root_store() -> Result<X509Store, ErrorStack> {
    Ok(public_root_store_builder()?.build())
}

/// The same store as [`public_root_store`], still open so a caller that has an
/// explicit, compile-time-gated reason (a test-only build) can add one more
/// root before building it. Production callers use [`public_root_store`].
///
/// # Errors
///
/// As [`public_root_store`].
#[cfg(feature = "tls-roots")]
pub fn public_root_store_builder() -> Result<X509StoreBuilder, ErrorStack> {
    let mut store = X509StoreBuilder::new()?;
    #[cfg(feature = "test-trust-anchor")]
    if !test_trust_anchor::add(&mut store)? {
        // A named anchor that cannot be read fails closed: an empty store verifies nothing.
        return Ok(store);
    }
    if let Some(bundle) = first_present() {
        store
            .add_lookup(X509Lookup::file())?
            .load_cert_file(bundle, SslFiletype::PEM)?;
    }
    Ok(store)
}

/// The PEM file of extra test roots a rustls public-root client must trust (#795, D434).
///
/// OpenSSL clients get the test anchor inside [`public_root_store`]. Public HTTPS on
/// rustls (`infraternal_link::public_https`) builds its own root store from
/// [`first_present`], so it asks here for the same anchor file and applies the same
/// rule: a named file that cannot be read, holds no certificates or is not PEM leaves
/// the store empty, so nothing verifies. Always `None` unless this crate is built with
/// the test-only `test-trust-anchor` feature, so shipped builds carry neither the
/// switch nor the variable name.
#[must_use]
pub fn test_trust_anchor_file() -> Option<std::ffi::OsString> {
    #[cfg(feature = "test-trust-anchor")]
    {
        test_trust_anchor::file()
    }
    #[cfg(not(feature = "test-trust-anchor"))]
    {
        None
    }
}

/// A test-only way to trust the CA of a disposable test server from every public-root client
/// (#355, #483, #795).
///
/// A live test runs real binaries against its own throwaway server, whose certificate no
/// system bundle holds. With the non-default `test-trust-anchor` feature, the store also holds
/// the certificates of the PEM file named by `INFRATERNAL_TEST_TRUST_ANCHOR`. This sits here,
/// in the one store every public-root client builds, so the CLI's join, the infraternal
/// agent's preflight and its link all trust the same test server. No shipped build has the
/// feature: the variable name is not in its image, and the production-trust gate
/// (`scripts/release/check-production-trust.py`) refuses any image that has it.
#[cfg(feature = "test-trust-anchor")]
mod test_trust_anchor {
    use openssl::{
        error::ErrorStack,
        x509::{X509, store::X509StoreBuilder},
    };

    /// Names the PEM file whose certificates are trusted in addition to the public bundle.
    const VARIABLE: &str = "INFRATERNAL_TEST_TRUST_ANCHOR";

    /// The anchor file named in the environment, if any.
    pub(super) fn file() -> Option<std::ffi::OsString> {
        std::env::var_os(VARIABLE)
    }

    /// Add the named anchor's certificates. `Ok(true)` when none is named or all were added;
    /// `Ok(false)` when the named file is unreadable, empty or not PEM, so the caller fails closed.
    pub(super) fn add(store: &mut X509StoreBuilder) -> Result<bool, ErrorStack> {
        let Some(path) = file() else {
            return Ok(true);
        };
        let Some(roots) = std::fs::read(path)
            .ok()
            .and_then(|pem| X509::stack_from_pem(&pem).ok())
            .filter(|roots| !roots.is_empty())
        else {
            return Ok(false);
        };
        for root in roots {
            store.add_cert(root)?;
        }
        Ok(true)
    }
}

/// Accept only a fixed bundle whose source and resolved path are root-owned and protected.
fn root_owned_bundle(path: &Path) -> bool {
    #[cfg(unix)]
    {
        let Ok(resolved) = fs::canonicalize(path) else {
            return false;
        };
        let Ok(metadata) = fs::metadata(path) else {
            return false;
        };
        metadata.is_file()
            && trusted_path_chain(path, Path::new("/"))
            && trusted_path_chain(&resolved, Path::new("/"))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Check every path component for root ownership and disallow group/other writes.
#[cfg(unix)]
fn trusted_path_chain(path: &Path, boundary: &Path) -> bool {
    let mut current = path;
    loop {
        let Ok(metadata) = fs::symlink_metadata(current) else {
            return false;
        };
        let symlink = metadata.file_type().is_symlink();
        if metadata.uid() != 0 || (!symlink && metadata.mode() & 0o022 != 0) {
            return false;
        }
        if current == boundary {
            return true;
        }
        let Some(parent) = current.parent() else {
            return false;
        };
        current = parent;
    }
}

/// The list keeps its order and finds what the host has.
#[cfg(test)]
mod tests {
    /// The macOS bundle is on the list, after every Linux name, so Linux hosts load what they did before.
    #[test]
    fn macos_bundle_is_listed_last() {
        assert_eq!(super::SYSTEM_CA_BUNDLES.last(), Some(&"/etc/ssl/cert.pem"));
        assert_eq!(
            super::SYSTEM_CA_BUNDLES[0],
            "/etc/ssl/certs/ca-certificates.crt"
        );
    }

    /// On a host with a trusted bundle, the selected file and both path chains are root-owned.
    #[test]
    #[cfg(unix)]
    fn first_present_returns_only_a_root_owned_bundle_on_a_protected_path() {
        use std::os::unix::fs::MetadataExt;

        let Some(bundle) = super::first_present() else {
            return;
        };
        let path = std::path::Path::new(bundle);
        let resolved = std::fs::canonicalize(path).unwrap();
        assert!(std::fs::metadata(path).unwrap().is_file());
        for chain in [path, resolved.as_path()] {
            let mut current = chain;
            loop {
                let metadata = std::fs::symlink_metadata(current).unwrap();
                assert_eq!(metadata.uid(), 0, "{} is not root-owned", current.display());
                if !metadata.file_type().is_symlink() {
                    assert_eq!(
                        metadata.mode() & 0o022,
                        0,
                        "{} allows group or other writes",
                        current.display()
                    );
                }
                if current == std::path::Path::new("/") {
                    break;
                }
                current = current.parent().unwrap();
            }
        }
    }
}
