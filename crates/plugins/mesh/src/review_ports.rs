//! Lossless bounded wire representation for effective port unions.

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use infraternal_mesh::rules::{Protocol, TrafficPolicy};
use serde_json::{Value, json};

/// Policy values stay in their ordinary shape for short lists. Large lists
/// use one bitmap per protocol. Port n is bit n % 8 of byte n / 8, low bit
/// first. The two base64 bitmaps total about 22 KiB even with every port.
pub(crate) fn wire_policy(policy: &TrafficPolicy) -> Value {
    if let TrafficPolicy::Ports(ports) = policy
        && ports.len() > 256
    {
        let mut tcp = vec![0_u8; 8192];
        let mut udp = vec![0_u8; 8192];
        for port in ports {
            let bytes = match port.protocol {
                Protocol::Tcp => &mut tcp,
                Protocol::Udp => &mut udp,
            };
            let number = usize::from(port.number);
            bytes[number / 8] |= 1 << (number % 8);
        }
        trim(&mut tcp);
        trim(&mut udp);
        return json!({"PortBits":{"tcp":STANDARD_NO_PAD.encode(tcp),"udp":STANDARD_NO_PAD.encode(udp),"count":ports.len()}});
    }
    json!(policy)
}

/// Omit trailing all-zero bytes. Missing bytes represent closed ports.
fn trim(bytes: &mut Vec<u8>) {
    let len = bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |index| index + 1);
    bytes.truncate(len);
}
