//! Handles the bounded Apple session offer after the framebuffer description.

use super::super::{invalid, read, word};
use crate::wire::server_name_length;
use std::io::{self, Read, Write};

/// The two session choices that may be shown after successful account login.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MacSessionChoice {
    /// Ask the person at the Mac to approve sharing its display.
    RequestShare,
    /// Join the display when the Mac offers direct sharing.
    ShareDisplay,
    /// Open a session for the authenticated account.
    LoginSession,
}

/// Choices offered by the Mac. The console account label stays inside the exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MacSessionOffer {
    /// The server permits a request that can prompt for local approval.
    pub request_share: bool,
    /// The server permits joining the Mac's display directly.
    pub share_display: bool,
    /// The server permits a separate session for the authenticated account.
    pub login_session: bool,
}

/// The marker, flags and capability bits that precede an extended desktop label.
const EXTENDED_NAME_BYTES: usize = 22;
/// The capability flag that puts a choice after the extended desktop label.
const SESSION_CHOICE: u8 = 0x04;
/// The largest supported offer includes a fixed header and the peer's label.
const MAX_OFFER_BYTES: usize = 74;
/// A version-1 result can include up to 74 reserved bytes.
const MAX_RESULT_BYTES: usize = 80;
/// Bound the number of notices as well as the transport's elapsed startup time.
const MAX_RESULT_NOTICES: usize = 16;

/// Reads the private label and, if flagged, asks for and sends one offered choice.
pub(super) fn select_after_init(
    stream: &mut (impl Read + Write),
    name_length: &[u8],
    choose: impl FnOnce(MacSessionOffer) -> Option<MacSessionChoice>,
) -> io::Result<bool> {
    let length = usize::try_from(server_name_length(name_length)?)
        .map_err(|_| invalid("Mac desktop label length is out of range"))?;
    let mut label = vec![0; length];
    stream.read_exact(&mut label)?;
    if label.len() < 6 || label[0] != 0 || label[5] & SESSION_CHOICE == 0 {
        return Ok(false);
    }
    if label.len() < EXTENDED_NAME_BYTES {
        return Err(invalid("The Mac session choice marker is truncated"));
    }
    answer_offer(stream, choose)?;
    Ok(true)
}

/// Obtains a choice without retaining or exposing the console user's label.
fn answer_offer(
    stream: &mut (impl Read + Write),
    choose: impl FnOnce(MacSessionOffer) -> Option<MacSessionChoice>,
) -> io::Result<()> {
    let (packet, length) = read_packet::<MAX_OFFER_BYTES>(stream, 10)?;
    let label = &packet[10..length];
    let label = label.split(|&byte| byte == 0).next().unwrap_or_default();
    if label.len() >= 64 {
        return Err(invalid("Mac session label is missing its terminator"));
    }
    let allowed = packet[5];
    let offer = MacSessionOffer {
        request_share: allowed & 1 != 0,
        share_display: allowed & 2 != 0,
        login_session: allowed & 4 != 0,
    };
    if !offer.request_share && !offer.share_display && !offer.login_session {
        return Err(invalid(
            "The Mac offered no supported Screen Sharing session",
        ));
    }
    let command = match choose(offer) {
        Some(MacSessionChoice::RequestShare) if offer.request_share => 0,
        Some(MacSessionChoice::ShareDisplay) if offer.share_display => 1,
        Some(MacSessionChoice::LoginSession) if offer.login_session => 2,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "No offered Mac session was selected",
            ));
        }
    };
    let mut request = [0; 74];
    request[..4].copy_from_slice(&[0, 72, 0, 1]);
    request[8] = command;
    request[10..10 + label.len()].copy_from_slice(label);
    stream.write_all(&request)?;
    stream.flush()?;
    wait_for_grant(stream)
}

/// Waits for the Mac's grant without sending another command on a pending result.
fn wait_for_grant(stream: &mut impl Read) -> io::Result<()> {
    for _ in 0..MAX_RESULT_NOTICES {
        let (packet, _) = read_packet::<MAX_RESULT_BYTES>(stream, 6)?;
        let status = u32::from_be_bytes([packet[2], packet[3], packet[4], packet[5]]);
        match status {
            0 | 4 => return Ok(()),
            2 | 3 => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "The Mac refused the Screen Sharing session",
                ));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "The Mac did not grant the Screen Sharing session",
    ))
}

/// Checks a version-1 packet's length before reading into fixed storage.
fn read_packet<const N: usize>(
    stream: &mut impl Read,
    minimum: usize,
) -> io::Result<([u8; N], usize)> {
    let length = usize::from(u16::from_be_bytes(read(stream)?));
    if !(minimum..=N).contains(&length) {
        return Err(invalid("Mac session packet length is out of range"));
    }
    let mut packet = [0; N];
    stream.read_exact(&mut packet[..length])?;
    if word(&packet[..2]) != 1 {
        return Err(invalid("Unsupported Mac session packet version"));
    }
    Ok((packet, length))
}
