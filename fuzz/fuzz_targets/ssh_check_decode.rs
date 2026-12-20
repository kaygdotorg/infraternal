//! Exercises bounded production SSH destination, method-receipt and diagnostic decoders [40][156], #87.
#![no_main]

use infraternal_plugin_ssh::{
    auth_evidence::MethodReceipt,
    model::{Destination, FailureKind, MeshEvidence},
    openssh::{classify, scan_destination},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let mut whole = MethodReceipt::default();
    whole.feed(bytes);
    let mut split = MethodReceipt::default();
    for byte in bytes {
        split.feed(&[*byte]);
    }
    assert_eq!(whole.network(), split.network());
    for ssh_failure in [false, true] {
        for is_peer in [false, true] {
            for reachable_otherwise in [false, true] {
                let failure = classify(
                    bytes,
                    ssh_failure,
                    MeshEvidence {
                        is_peer,
                        reachable_otherwise,
                    },
                );
                assert!(failure.message.len() <= 160);
                assert_eq!(failure.fingerprints, Vec::<String>::new());
                // A command failure is an install failure, except the one
                // line the NetBird SSH server ends a session with when the
                // login name has no account (#394): that whole stderr, and
                // only that, is NoAccount whatever the exit path.
                let no_account = String::from_utf8_lossy(&bytes[..bytes.len().min(8192)]).trim()
                    == "User authentication failed";
                if no_account {
                    assert_eq!(failure.kind, FailureKind::NoAccount);
                } else if !ssh_failure {
                    assert_eq!(failure.kind, FailureKind::Install);
                }
            }
        }
    }
    let original = Destination::parse("user@fixture").unwrap();
    if let Some(endpoint) = scan_destination(&original, bytes) {
        assert!(bytes.len() <= 65536);
        assert_eq!(endpoint.user(), "user");
        assert!(endpoint.port().is_some_and(|port| port != 0));
        assert!(endpoint.host().len() <= 253);
    }
    if let Ok(text) = std::str::from_utf8(bytes)
        && let Ok(endpoint) = Destination::parse(text)
    {
        assert!(text.len() <= 320);
        assert!(!endpoint.host().starts_with('-'));
    }
});
