//! Checks the QR unlock text and message parsers for arbitrary input (#609): they
//! never panic, an accepted code has the one exact form, and an accepted
//! message passes only if its own checks do.
#![no_main]
#![forbid(unsafe_code)]

use infraternal_plugin_secrets::unlock::qr::{QrAnswer, QrApproval, QrRequest, QrScan, QrStart};
use libfuzzer_sys::fuzz_target;

/// The origin of the code in `contracts/vectors/secrets`, which seeds the corpus.
const ORIGIN: &str = "https://infraternal.example:8443";

fuzz_target!(|input: &[u8]| {
    if input.len() > 4096 {
        return;
    }
    let Ok(source) = std::str::from_utf8(input) else {
        return;
    };
    if let Ok(scan) = QrScan::parse(source, ORIGIN) {
        let prefix = format!("{ORIGIN}/unlock#v=1&r={}&h=", scan.request_id());
        assert!(source.starts_with(&prefix));
        assert_eq!(
            source.len(),
            ORIGIN.len() + "/unlock#v=1&r=&h=&s=".len() + 3 * 43
        );
    }
    if let Ok(start) = serde_json::from_str::<QrStart>(source) {
        let _ = start.validate();
    }
    if let Ok(record) = serde_json::from_str::<QrRequest>(source)
        && record.validate().is_ok()
    {
        assert!(record.expires_at.saturating_sub(record.created_at) <= 60);
    }
    if let Ok(approval) = serde_json::from_str::<QrApproval>(source) {
        let _ = approval.validate();
    }
    let _ = serde_json::from_str::<QrAnswer>(source);
});
