//! Checks RFB boundaries, server header round trips and fragmented client updates.
#![no_main]

use infraternal_plugin_vnc::client::exercise_client;
use infraternal_plugin_vnc::wire::{DecodeError, RectangleHeader, ServerInit};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|wire: &[u8]| {
    if let Some((&chunk, updates)) = wire.split_first() {
        let _ = exercise_client(updates, chunk);
    }
    if let Ok((init, used)) = ServerInit::decode(wire) {
        assert!((24..=wire.len()).contains(&used));
        assert_eq!(
            ServerInit::decode(&wire[..used - 1]),
            Err(DecodeError::Incomplete)
        );
        let mut encoded = Vec::new();
        init.append(&mut encoded).unwrap();
        assert_eq!(ServerInit::decode(&encoded), Ok((init, used)));
    }
    if let Ok(header) = RectangleHeader::decode(wire) {
        assert_eq!(
            RectangleHeader::decode(&wire[..11]),
            Err(DecodeError::Incomplete)
        );
        let mut encoded = Vec::new();
        header.append(&mut encoded);
        assert_eq!(encoded, wire[..12]);
    }
});
