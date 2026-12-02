//! RFB wire examples and boundary tests independent of the operating system.

use super::*;

/// Desktop diagnostics hide the unused label while retaining the picture dimensions.
#[test]
fn desktop_name_debug_redacts_contents() {
    let init = ServerInit {
        width: 2,
        height: 1,
        pixel_format: PixelFormat::XRGB8888_LE,
        name: b"one",
    };
    let other = ServerInit {
        name: b"two",
        ..init
    };
    assert_eq!(format!("{init:?}"), format!("{other:?}"));
    assert!(format!("{init:?}").contains("width"));
}

/// The server advertises the exact RFB 3.8 banner, including its final newline.
#[test]
fn advertises_rfb_3_8() {
    assert_eq!(VERSION_3_8, b"RFB 003.008\n");
}

/// A standard big-endian RGB565 pixel occupies two bytes and retains its wire layout.
#[test]
fn pixel_format_accepts_rgb565() -> Result<(), DecodeError> {
    let rgb565 = [16, 16, 1, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0];
    let format = PixelFormat::from_wire(rgb565)?;
    assert_eq!(format.bytes_per_pixel(), 2);
    assert_eq!(format.to_wire(), rgb565);
    Ok(())
}

/// Reject overlapping colour channels and invalid shifts without shifting out of range.
#[test]
fn pixel_format_requires_non_overlapping_channels() -> Result<(), DecodeError> {
    let valid = PixelFormat::XRGB8888_LE.to_wire();
    let mut invalid = valid;
    invalid[11] = invalid[10];
    assert_eq!(
        PixelFormat::from_wire(invalid),
        Err(DecodeError::PixelFormat)
    );
    invalid[11] = 33;
    assert_eq!(
        PixelFormat::from_wire(invalid),
        Err(DecodeError::PixelFormat)
    );
    assert_eq!(PixelFormat::from_wire(valid)?.bytes_per_pixel(), 4);
    Ok(())
}

/// Outbound rectangles use network order for both dimensions and signed encoding IDs.
#[test]
fn rectangle_header_uses_network_order() -> Result<(), DecodeError> {
    let coordinates = [0, 1, 0, 2, 0, 3, 0, 4];
    let mut bytes = Vec::new();
    let header = RectangleHeader {
        rect: Rect::from_wire(coordinates),
        encoding: Encoding::ZLIB,
    };
    header.append(&mut bytes);
    assert_eq!(bytes, [0, 1, 0, 2, 0, 3, 0, 4, 0, 0, 0, 6]);
    assert_eq!(
        RectangleHeader::decode(&bytes[..11]),
        Err(DecodeError::Incomplete)
    );
    assert_eq!(RectangleHeader::decode(&bytes)?, header);
    Ok(())
}

/// The two handshake directions agree on the byte order and name length.
#[test]
fn server_init_round_trips_with_following_bytes() -> Result<(), DecodeError> {
    let init = ServerInit {
        width: 2560,
        height: 1600,
        pixel_format: PixelFormat::XRGB8888_LE,
        name: b"Test Mac",
    };
    let mut wire = Vec::new();
    init.append(&mut wire)?;
    let len = wire.len();
    assert_eq!(&wire[..4], &[10, 0, 6, 64]);
    assert_eq!(
        ServerInit::decode(&wire[..len - 1]),
        Err(DecodeError::Incomplete)
    );
    wire.extend_from_slice(&[0, 0, 0, 1]);
    assert_eq!(ServerInit::decode(&wire)?, (init, len));

    wire[20..24].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(ServerInit::decode(&wire[..24]), Err(DecodeError::Limit));
    Ok(())
}

/// An exact 4 KiB name round trips, and a larger name cannot modify the output.
#[test]
fn server_init_accepts_its_exact_name_limit() -> Result<(), DecodeError> {
    let name = [b'x'; 4097];
    let mut init = ServerInit {
        width: 1,
        height: 1,
        pixel_format: PixelFormat::XRGB8888_LE,
        name: &name[..4096],
    };
    let mut wire = Vec::new();
    init.append(&mut wire)?;
    assert_eq!(wire.len(), 4120);
    assert_eq!(ServerInit::decode(&wire), Ok((init, 4120)));
    init.name = &name;
    assert_eq!(init.append(&mut wire), Err(DecodeError::Limit));
    assert_eq!(wire.len(), 4120);
    wire[20..24].copy_from_slice(&4097_u32.to_be_bytes());
    assert_eq!(ServerInit::decode(&wire[..24]), Err(DecodeError::Limit));
    Ok(())
}

/// True-colour channel maxima must be one less than a power of two.
#[test]
fn pixel_format_rejects_non_power_of_two_channel_range() {
    let mut wire = PixelFormat::XRGB8888_LE.to_wire();
    wire[5] = 254;
    assert_eq!(PixelFormat::from_wire(wire), Err(DecodeError::PixelFormat));
}

/// The wire parser supports true colour and rejects indexed colour.
#[test]
fn pixel_format_rejects_indexed_colour() {
    let mut wire = PixelFormat::XRGB8888_LE.to_wire();
    wire[3] = 0;
    assert_eq!(PixelFormat::from_wire(wire), Err(DecodeError::PixelFormat));
}

/// A 24-bit colour depth uses a supported container width.
#[test]
fn pixel_format_rejects_24_bit_container() {
    let mut wire = PixelFormat::XRGB8888_LE.to_wire();
    wire[0] = 24;
    assert_eq!(PixelFormat::from_wire(wire), Err(DecodeError::PixelFormat));
}

/// An eight-bit channel may end at bit 31, but cannot extend into bit 32.
#[test]
fn pixel_format_checks_the_last_channel_bit() -> Result<(), DecodeError> {
    let mut wire = PixelFormat::XRGB8888_LE.to_wire();
    wire[10] = 24;
    assert_eq!(PixelFormat::from_wire(wire)?.to_wire(), wire);
    wire[10] = 25;
    assert_eq!(PixelFormat::from_wire(wire), Err(DecodeError::PixelFormat));
    Ok(())
}

/// Three eight-bit channels require a colour depth of at least 24 bits.
#[test]
fn pixel_format_rejects_depth_smaller_than_channel_bits() {
    let mut wire = PixelFormat::XRGB8888_LE.to_wire();
    wire[1] = 23;
    assert_eq!(PixelFormat::from_wire(wire), Err(DecodeError::PixelFormat));
}

/// Padding from the peer is cleared in the canonical wire form.
#[test]
fn pixel_format_clears_wire_padding() -> Result<(), DecodeError> {
    let canonical = PixelFormat::XRGB8888_LE.to_wire();
    let mut wire = canonical;
    wire[13..].copy_from_slice(&[1, 2, 3]);
    assert_eq!(PixelFormat::from_wire(wire)?.to_wire(), canonical);
    Ok(())
}

/// A non-zero big-endian flag is written as one in the canonical wire form.
#[test]
fn pixel_format_normalizes_big_endian_flag() -> Result<(), DecodeError> {
    let mut wire = PixelFormat::XRGB8888_LE.to_wire();
    wire[2] = 7;
    let mut canonical = wire;
    canonical[2] = 1;
    assert_eq!(PixelFormat::from_wire(wire)?.to_wire(), canonical);
    Ok(())
}
