//! Checks direct raw/mux decoding and successful borrowed-frame round trips.
#![no_main]
#![forbid(unsafe_code)]
use infraternal_protocol::{
    decode_frame, decode_muxed_frame, encode_frame_into, encode_muxed_frame_into,
};
use libfuzzer_sys::fuzz_target;

/// Exercise the private control parser with exact, short and trailing bodies.
fn relay_wake_body(data: &[u8]) {
    if let Ok(length) = u8::try_from(data.len() + 1)
        && length < 128
    {
        let mut wire = vec![0, length, 0x34];
        wire.extend_from_slice(data);
        let decoded = decode_muxed_frame(&wire);
        assert_eq!(decoded.is_ok(), data.len() == 32);
        if let Ok(decoded) = decoded {
            let mut encoded = Vec::new();
            encode_muxed_frame_into(decoded.stream_id, &decoded.frame, &mut encoded).unwrap();
            assert_eq!(encoded, wire);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    relay_wake_body(data);
    if let Ok(decoded) = decode_frame(data) {
        let mut encoded = Vec::new();
        encode_frame_into(&decoded.frame, &mut encoded).unwrap();
        assert_eq!(encoded, data[..decoded.wire_len]);
    }
    if let Ok(decoded) = decode_muxed_frame(data) {
        let mut encoded = Vec::new();
        encode_muxed_frame_into(decoded.stream_id, &decoded.frame, &mut encoded).unwrap();
        assert_eq!(encoded, data[..decoded.wire_len]);
    }
});
