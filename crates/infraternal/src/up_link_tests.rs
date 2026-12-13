//! Link mode against the contract vectors (`contracts/vectors/join-link/vectors.txt`) and the
//! refusal order of §4 and §7.

use super::*;

/// The vector file, read at build time so the test always uses the committed bytes.
const VECTORS: &str = include_str!("../../../contracts/vectors/join-link/vectors.txt");

/// The value of `key=` on the first line of the vector file that starts with it.
fn vector(key: &str) -> &'static str {
    VECTORS
        .lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or_else(|| panic!("vector {key} missing"))
}

/// The secret from the vectors, through the shared core.
fn fixed_secret(hex: &str) -> join_link::JoinSecret {
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
    }
    join_link::JoinSecret::from_bytes(&bytes).unwrap()
}

/// The configured server URL, with or without its trailing slash, gives exactly the vector
/// link; a server URL that is not a bare `https` origin gives no link. The shared core's own
/// tests cover every origin vector; this checks only how `up` feeds it.
#[test]
fn the_link_for_the_configured_server_matches_the_contract_vector() {
    let secret = fixed_secret(vector("secret"));
    let origin = vector("origin");
    for server in [origin.to_owned(), format!("{origin}/")] {
        let link = link_text(&server, vector("user_code"), &secret).unwrap();
        assert_eq!(link.as_str(), vector("link"), "{server}");
    }
    for refused in ["http://mesh.example.org/", "https://mesh.example.org/path"] {
        assert!(
            link_text(refused, vector("user_code"), &secret).is_err(),
            "{refused}"
        );
    }
}

/// The machine-readable names of a link's end are stable: scripts read them from the command
/// output's `data.link` (Astra r6 P2-6).
#[test]
fn link_end_names_are_stable() {
    assert_eq!(LinkEndKind::Expired.as_str(), "expired");
    assert_eq!(LinkEndKind::CommitUnknown.as_str(), "commit_unknown");
    assert_eq!(LinkEndKind::Ended.as_str(), "ended");
}

/// Refusals come in the contract's order: terminal first, then the relayed session, then a
/// held anchor without `--rejoin`.
#[test]
fn link_mode_refuses_in_order() {
    let ok = LinkSituation {
        terminal: true,
        relayed: false,
        holds_anchor: false,
        rejoin: false,
    };
    assert_eq!(check_link_mode(ok), Ok(()));
    let everything_wrong = LinkSituation {
        terminal: false,
        relayed: true,
        holds_anchor: true,
        rejoin: false,
    };
    assert_eq!(
        check_link_mode(everything_wrong),
        Err(LinkRefusal::NoTerminal)
    );
    assert_eq!(
        check_link_mode(LinkSituation {
            terminal: true,
            ..everything_wrong
        }),
        Err(LinkRefusal::RelayedSession)
    );
    // --rejoin does not lift the terminal checks.
    assert_eq!(
        check_link_mode(LinkSituation {
            terminal: true,
            rejoin: true,
            ..everything_wrong
        }),
        Err(LinkRefusal::RelayedSession)
    );
    assert_eq!(
        check_link_mode(LinkSituation {
            holds_anchor: true,
            ..ok
        }),
        Err(LinkRefusal::AlreadyInRoster)
    );
    assert_eq!(
        check_link_mode(LinkSituation {
            holds_anchor: true,
            rejoin: true,
            ..ok
        }),
        Ok(())
    );
}

/// Drawing a secret forbids core dumps first, and two draws differ.
#[test]
fn drawing_a_secret_forbids_core_dumps() {
    let first = draw_secret().unwrap();
    let second = draw_secret().unwrap();
    assert_ne!(first.expose(), second.expose());
    let (soft, hard) =
        nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_CORE).unwrap();
    assert_eq!((soft, hard), (0, 0));
    #[cfg(target_os = "linux")]
    assert!(!nix::sys::prctl::get_dumpable().unwrap());
}

/// The QR code holds the exact link as one byte-mode segment at level M, and the terminal
/// rendering has the quiet zone and two module rows per line.
#[test]
fn the_qr_code_is_byte_mode_at_level_m() {
    let link = vector("link");
    let segments = [qrcodegen::QrSegment::make_bytes(link.as_bytes())];
    let reference =
        qrcodegen::QrCode::encode_segments(&segments, qrcodegen::QrCodeEcc::Medium).unwrap();
    let code = link_code(link).unwrap();
    assert!(
        code == reference,
        "the link code differs from byte mode at level M"
    );
    assert_eq!(code.error_correction_level(), qrcodegen::QrCodeEcc::Medium);
    let rendered = link_qr(link).unwrap();
    let width = usize::try_from(reference.size()).unwrap() + 8;
    let lines: Vec<&str> = rendered.lines().collect();
    assert_eq!(lines.len(), width.div_ceil(2));
    assert!(lines.iter().all(|line| line.chars().count() == width));
}

/// The terminal gets the trusted-terminal warning first, exactly [`TRUSTED_TERMINAL`], and
/// only then the link, the QR code and the closing warning (Astra #901 r8).
#[test]
fn the_terminal_shows_the_warning_before_the_link_and_qr() {
    let link = "https://x.example/#join=a&k=b";
    let mut terminal = Vec::new();
    show_on_terminal(&mut terminal, link, "QR\n").unwrap();
    let shown = String::from_utf8(terminal).unwrap();
    let (warning, rest) = shown.split_once("\n\n").unwrap();
    assert_eq!(warning, TRUSTED_TERMINAL);
    let link_at = shown.find(link).unwrap();
    let qr_at = shown.find("QR\n").unwrap();
    assert!(TRUSTED_TERMINAL.len() < link_at && link_at < qr_at);
    assert!(rest.starts_with("Open this link"));
    assert!(shown.contains("Don't paste this link anywhere but your own device"));
}
