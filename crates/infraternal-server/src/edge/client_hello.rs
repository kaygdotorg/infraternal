//! Reads the site name (SNI) and the offered protocols (ALPN) from the first bytes of a TLS connection, without
//! taking part in the handshake (#1124, E1).
//!
//! # Why the edge peeks and never decrypts
//!
//! Port 443 belongs to the edge (D537). Every service behind it ends its own TLS (D477), so the edge holds no
//! certificate and no key. It only needs to know where a new connection should go: the server, the relay, a
//! published service, or the server's certificate challenge responder (ALPN exactly `acme-tls/1`, E2). Both answers
//! sit in plain text in the client's first flight, the `ClientHello`. The edge looks at those bytes (with `MSG_PEEK`,
//! so they stay in the socket), picks the destination, and hands the untouched socket over. The service then runs
//! the whole handshake itself, from the first byte, and sees the client's real address (D436).
//!
//! A TLS library cannot do this job: its acceptor consumes the bytes it reads, and the edge must leave them in place.
//! So this is a small parser of our own, fuzzed like every other parser of untrusted bytes (ENGINEERING P5).
//!
//! # What it promises
//!
//! - **Pure.** [`peek`] looks only at the bytes it is given. Call it again with a longer prefix of the same stream
//!   whenever [`Peek::NeedMore`] says more bytes are needed.
//! - **Bounded.** It never asks for more than [`MAX_PEEK`] bytes in total and never allocates; a `ClientHello` that
//!   spans several records is put back together in the caller's [`Scratch`], which is allocated once.
//! - **Panic-free and loop-bounded.** Every read is checked (the lints below forbid indexing and unchecked
//!   arithmetic), every loop advances by at least one byte of its bounded input.
//! - **Strict where routing depends on it.** A second `server_name` or `application_layer_protocol_negotiation`
//!   extension, a second host name, an IP address or a name that is not a valid DNS host name makes the hello
//!   [`Peek::Malformed`]. The edge must never route on a name the service's TLS stack would read differently.
//!   Everything the edge does not route on (cipher suites, key shares, other extensions) is checked only for its
//!   framing; the service's own TLS stack judges the rest.
//!
//! The module needs nothing outside the standard library, so the fuzz harness compiles this exact file (`fuzz/fuzz_targets/edge_client_hello.rs`).
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

/// The most bytes [`peek`] ever needs from one connection: the record headers plus the `ClientHello` they carry.
///
/// That is one full record: a `ClientHello` may legally fill a whole record, and real ones are 0.2 to 2 KiB (a browser
/// offering post-quantum key shares sends about 1.9 KiB). A hello split over several records must fit in the same
/// budget. Anything that needs more is refused with [`Malformed::TooLarge`], so this is also the most a peeking
/// connection ever holds in memory.
pub const MAX_PEEK: usize = MAX_RECORD + RECORD_HEADER;

/// The largest plaintext TLS record payload (2^14 bytes, RFC 8446 section 5.1). A longer record is malformed.
pub const MAX_RECORD: usize = 16 * 1024;

/// How many offered ALPN protocols [`Alpn`] keeps. Later ones are counted in [`Alpn::offered`] but not kept.
pub const MAX_ALPN: usize = 8;

/// The longest host name (RFC 1035: 253 characters written without the final dot).
pub const MAX_NAME: usize = 253;

/// The longest label of a host name (RFC 1035).
pub const MAX_LABEL: usize = 63;

/// The most TLS records one `ClientHello` may be split across. A hello that needs more is refused with
/// [`Malformed::TooManyRecords`].
///
/// Real clients send the hello in one record; a large post-quantum hello may need two. Without a cap, a client could
/// split its hello into thousands of tiny records (6 bytes each fit in [`MAX_PEEK`]), and every new byte would make
/// [`peek`] walk all of them again from the start. Thirty-two leaves wide room for odd but honest clients.
pub const MAX_RECORDS: usize = 32;

/// Size of a TLS record header: type, version, length.
const RECORD_HEADER: usize = 5;
/// Size of a handshake message header: type and 24-bit length.
const HANDSHAKE_HEADER: usize = 4;
/// TLS record content type `handshake`.
const CONTENT_HANDSHAKE: u8 = 22;
/// Handshake message type `client_hello`.
const CLIENT_HELLO: u8 = 1;
/// Extension `server_name` (RFC 6066).
const EXT_SERVER_NAME: u16 = 0;
/// Extension `application_layer_protocol_negotiation` (RFC 7301).
const EXT_ALPN: u16 = 16;
/// Extension `supported_versions` (RFC 8446).
const EXT_SUPPORTED_VERSIONS: u16 = 43;
/// `NameType` `host_name`, the only name type defined (RFC 6066).
const HOST_NAME: u8 = 0;
/// `TLS_FALLBACK_SCSV` (RFC 7507): the client retried with a lower version after a failure.
const FALLBACK_SCSV: [u8; 2] = [0x56, 0x00];
/// The TLS 1.3 version number as it appears in `supported_versions`.
const TLS13: [u8; 2] = [0x03, 0x04];

/// What the first bytes of a connection say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peek<'a> {
    /// The answer needs more bytes: wait until the stream has at least this many bytes in total (never more than
    /// [`MAX_PEEK`]) and call [`peek`] again with all of them.
    NeedMore(usize),
    /// A complete, well-formed `ClientHello`.
    Parsed(ClientHello<'a>),
    /// The stream does not start with a TLS handshake record (for example plain HTTP, or an SSL 2 style hello).
    NotTls,
    /// It starts like TLS but breaks a rule; the edge closes it.
    Malformed(Malformed),
}

/// Why a stream that starts like TLS was refused. Each variant is one rule, so logs and tests can name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Malformed {
    /// A record longer than [`MAX_RECORD`].
    RecordTooLong,
    /// A handshake record with no bytes (forbidden by RFC 8446 section 5.1).
    EmptyRecord,
    /// A record of another type, or another version, before the `ClientHello` was complete.
    UnexpectedRecord,
    /// The first handshake message is not a `ClientHello`.
    NotClientHello,
    /// The `ClientHello` and its records need more than [`MAX_PEEK`] bytes.
    TooLarge,
    /// The `ClientHello` is split across more than [`MAX_RECORDS`] records.
    TooManyRecords,
    /// A length runs past the end of what contains it.
    Truncated,
    /// Bytes left over after a structure that should fill its container exactly.
    TrailingBytes,
    /// Another handshake message follows the `ClientHello` in the same record.
    TrailingHandshake,
    /// A session id longer than 32 bytes.
    BadSessionId,
    /// No cipher suite, or an odd number of bytes of them.
    BadCipherSuites,
    /// No compression method, or none of them is `null`.
    BadCompression,
    /// A second `server_name` extension.
    DuplicateServerName,
    /// A second ALPN extension.
    DuplicateAlpn,
    /// A second `supported_versions` extension.
    DuplicateSupportedVersions,
    /// An empty name list, a name type other than `host_name`, or two host names.
    BadServerName,
    /// The host name is an IPv4 or IPv6 address (RFC 6066 forbids literal addresses in SNI).
    IpLiteralName,
    /// The host name is longer than [`MAX_NAME`].
    NameTooLong,
    /// A label of the host name is longer than [`MAX_LABEL`].
    LabelTooLong,
    /// An empty label (two dots, a leading or a trailing dot), or a label that starts or ends with `-`.
    BadLabel,
    /// A byte that is not a letter, a digit, `-` or `.`.
    BadNameCharacter,
    /// An empty ALPN list or an empty protocol name.
    BadAlpn,
    /// An empty or odd-length `supported_versions` list.
    BadSupportedVersions,
}

impl Malformed {
    /// A short, stable name for logs and counters.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RecordTooLong => "record too long",
            Self::EmptyRecord => "empty record",
            Self::UnexpectedRecord => "unexpected record",
            Self::NotClientHello => "not a client hello",
            Self::TooLarge => "client hello too large",
            Self::TooManyRecords => "client hello split into too many records",
            Self::Truncated => "truncated",
            Self::TrailingBytes => "trailing bytes",
            Self::TrailingHandshake => "trailing handshake message",
            Self::BadSessionId => "bad session id",
            Self::BadCipherSuites => "bad cipher suites",
            Self::BadCompression => "bad compression methods",
            Self::DuplicateServerName => "duplicate server name extension",
            Self::DuplicateAlpn => "duplicate alpn extension",
            Self::DuplicateSupportedVersions => "duplicate supported versions extension",
            Self::BadServerName => "bad server name list",
            Self::IpLiteralName => "ip address as server name",
            Self::NameTooLong => "server name too long",
            Self::LabelTooLong => "server name label too long",
            Self::BadLabel => "bad server name label",
            Self::BadNameCharacter => "bad server name character",
            Self::BadAlpn => "bad alpn list",
            Self::BadSupportedVersions => "bad supported versions",
        }
    }
}

/// The parts of a `ClientHello` the edge routes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHello<'a> {
    /// The host name the client asked for, exactly as sent (letters may be upper case: compare with
    /// `eq_ignore_ascii_case`). `None` when the client sent no `server_name`, as clients do for IP addresses.
    pub server_name: Option<&'a str>,
    /// The offered application protocols, in the client's order.
    pub alpn: Alpn<'a>,
    /// What an old or retrying client looks like, for a fallback route and for logs.
    pub legacy: Legacy,
    /// How many bytes of the stream the `ClientHello`'s records take. Bytes after them (early data, for example)
    /// belong to the service.
    pub len: usize,
}

/// The ALPN protocols a client offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alpn<'a> {
    /// The first [`MAX_ALPN`] protocols; slots past `kept` are empty.
    first: [&'a [u8]; MAX_ALPN],
    /// How many of `first` are filled.
    kept: usize,
    /// How many protocols the client offered in total.
    offered: usize,
}

impl<'a> Alpn<'a> {
    /// No ALPN extension.
    const NONE: Self = Self {
        first: [&[]; MAX_ALPN],
        kept: 0,
        offered: 0,
    };

    /// The kept protocols (at most [`MAX_ALPN`]), in the client's order.
    #[must_use]
    pub fn protocols(&self) -> &[&'a [u8]] {
        self.first.get(..self.kept).unwrap_or_default()
    }

    /// How many protocols the client offered, including any past [`MAX_ALPN`].
    #[must_use]
    pub fn offered(&self) -> usize {
        self.offered
    }

    /// Whether the client offered exactly one protocol and it is `protocol`. The certificate challenge is routed on
    /// `is_only(b"acme-tls/1")` (RFC 8737 requires the CA to offer only that protocol).
    #[must_use]
    pub fn is_only(&self, protocol: &[u8]) -> bool {
        self.offered == 1 && self.protocols() == [protocol]
    }
}

/// Version facts of a `ClientHello`: enough to send an old client to a fallback route, and to log a retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Legacy {
    /// The version in the first record header (usually `0x0301`).
    pub record_version: u16,
    /// The `ClientHello`'s `legacy_version` (`0x0303` for TLS 1.2 and 1.3 clients).
    pub client_version: u16,
    /// Whether `supported_versions` offers TLS 1.3.
    pub offers_tls13: bool,
    /// Whether the cipher suites carry `TLS_FALLBACK_SCSV`: the client retried with a lower version.
    pub fallback_scsv: bool,
    /// Whether the hello has an extensions block at all (very old clients send none, and so no name).
    pub has_extensions: bool,
}

/// Room to put a `ClientHello` back together when it spans several records. Allocate one per peeking connection (or
/// keep a pool); [`peek`] itself never allocates.
pub struct Scratch {
    /// [`MAX_PEEK`] bytes: the reassembled handshake message is always shorter than the input it came from.
    bytes: Box<[u8]>,
}

impl Scratch {
    /// Allocates the [`MAX_PEEK`] bytes once.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: vec![0; MAX_PEEK].into_boxed_slice(),
        }
    }
}

impl Default for Scratch {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads the `ClientHello` at the start of `input`, a prefix of a TCP stream.
///
/// The answer depends only on `input`; with a longer prefix of the same stream, [`Peek::NeedMore`] turns into one of
/// the other answers and never back. Bytes past the `ClientHello`'s records are not looked at.
#[must_use]
pub fn peek<'a>(input: &'a [u8], scratch: &'a mut Scratch) -> Peek<'a> {
    let found = match locate(input, scratch) {
        Ok(found) => found,
        Err(stop) => return stop.into(),
    };
    let scratch: &'a Scratch = scratch;
    let source: &'a [u8] = if found.in_scratch {
        &scratch.bytes
    } else {
        input
    };
    let Some(body) = source.get(found.body.0..found.body.1) else {
        return Peek::Malformed(Malformed::TooLarge);
    };
    match parse_body(body) {
        Ok(parts) => Peek::Parsed(ClientHello {
            server_name: parts.server_name,
            alpn: parts.alpn,
            legacy: Legacy {
                record_version: found.record_version,
                client_version: parts.client_version,
                offers_tls13: parts.offers_tls13,
                fallback_scsv: parts.fallback_scsv,
                has_extensions: parts.has_extensions,
            },
            len: found.len,
        }),
        Err(reason) => Peek::Malformed(reason),
    }
}

/// Why the record walk stopped without a whole message: every [`Peek`] answer except a parsed hello.
///
/// The helpers return this instead of a [`Peek`] so their `Result`s stay a few bytes; a [`Peek`] carries a whole
/// [`ClientHello`] (about 180 bytes) that an error path never needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// [`Peek::NeedMore`].
    NeedMore(usize),
    /// [`Peek::NotTls`].
    NotTls,
    /// [`Peek::Malformed`].
    Malformed(Malformed),
}

impl From<Stop> for Peek<'_> {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::NeedMore(n) => Self::NeedMore(n),
            Stop::NotTls => Self::NotTls,
            Stop::Malformed(reason) => Self::Malformed(reason),
        }
    }
}

/// Where the `ClientHello` body was found.
struct Found {
    /// Whether `body` indexes the scratch (several records) or the input (one record, no copy).
    in_scratch: bool,
    /// Start and end of the `ClientHello` body (after its handshake header).
    body: (usize, usize),
    /// Bytes of input the records take.
    len: usize,
    /// The first record's version.
    record_version: u16,
}

/// Walks the records at the start of `input` until they hold one whole handshake message.
///
/// The common case, a `ClientHello` in one record, is answered without copying. Otherwise each record's payload is
/// copied into `scratch`. The walk ends within [`MAX_PEEK`] bytes and [`MAX_RECORDS`] records: every record moves `pos`
/// forward by at least six, and the record count is checked before each new record is read.
fn locate(input: &[u8], scratch: &mut Scratch) -> Result<Found, Stop> {
    let mut pos = 0_usize;
    let mut gathered = 0_usize;
    let mut first_version: Option<u16> = None;
    let mut records = 0_usize;
    loop {
        // The message is still incomplete here, so it needs one more record; refuse before even reading its header.
        records = records.saturating_add(1);
        if records > MAX_RECORDS {
            return Err(Stop::Malformed(Malformed::TooManyRecords));
        }
        let rest = input.get(pos..).unwrap_or_default();
        let (version, len) = record_header(rest, first_version, pos)?;
        let first = first_version.is_none();
        first_version = Some(version);
        let payload_start = pos.saturating_add(RECORD_HEADER);
        let record_end = payload_start.saturating_add(len);
        if record_end > MAX_PEEK {
            return Err(Stop::Malformed(Malformed::TooLarge));
        }
        let tail = input.get(payload_start..).unwrap_or_default();
        let available = tail.get(..len).unwrap_or(tail);
        if first && let Some(found) = whole_in_first(available, len, version)? {
            return Ok(found);
        }
        let end = gathered.saturating_add(available.len());
        let Some(room) = scratch.bytes.get_mut(gathered..end) else {
            return Err(Stop::Malformed(Malformed::TooLarge));
        };
        room.copy_from_slice(available);
        gathered = end;
        let message = handshake_header(scratch.bytes.get(..gathered).unwrap_or_default())?;
        if available.len() < len {
            return Err(Stop::NeedMore(record_end));
        }
        if let Some(total) = message
            && gathered >= total
        {
            if gathered != total {
                return Err(Stop::Malformed(Malformed::TrailingHandshake));
            }
            return Ok(Found {
                in_scratch: true,
                body: (HANDSHAKE_HEADER, total),
                len: record_end,
                record_version: version,
            });
        }
        pos = record_end;
    }
}

/// Checks the record header at the start of `rest` (a record that begins at offset `pos` of the stream), as far as
/// its bytes have arrived, and returns its version and payload length.
///
/// The first record decides whether this is TLS at all; a later record that differs is malformed, because nothing
/// may come between the fragments of a `ClientHello`.
fn record_header(
    rest: &[u8],
    first_version: Option<u16>,
    pos: usize,
) -> Result<(u16, usize), Stop> {
    let header_end = pos.saturating_add(RECORD_HEADER);
    if header_end > MAX_PEEK {
        return Err(Stop::Malformed(Malformed::TooLarge));
    }
    let wrong = if first_version.is_none() {
        Stop::NotTls
    } else {
        Stop::Malformed(Malformed::UnexpectedRecord)
    };
    let mut bytes = rest.iter().copied();
    if bytes.next().is_some_and(|kind| kind != CONTENT_HANDSHAKE) {
        return Err(wrong);
    }
    if bytes.next().is_some_and(|major| major != 3) {
        return Err(wrong);
    }
    if bytes.next().is_some_and(|minor| minor > 4) {
        return Err(wrong);
    }
    let Some((&[_, major, minor, high, low], _)) = rest.split_first_chunk::<RECORD_HEADER>() else {
        return Err(Stop::NeedMore(header_end));
    };
    let version = u16::from_be_bytes([major, minor]);
    if first_version.is_some_and(|first| first != version) {
        return Err(Stop::Malformed(Malformed::UnexpectedRecord));
    }
    let len = usize::from(u16::from_be_bytes([high, low]));
    if len == 0 {
        return Err(Stop::Malformed(Malformed::EmptyRecord));
    }
    if len > MAX_RECORD {
        return Err(Stop::Malformed(Malformed::RecordTooLong));
    }
    Ok((version, len))
}

/// Reads the handshake header from the gathered handshake bytes, as far as they go: the type must be
/// `client_hello`, and once the length is known, returns the whole message's size (header included).
fn handshake_header(gathered: &[u8]) -> Result<Option<usize>, Stop> {
    if gathered.first().is_some_and(|&kind| kind != CLIENT_HELLO) {
        return Err(Stop::Malformed(Malformed::NotClientHello));
    }
    let Some((&[_, a, b, c], _)) = gathered.split_first_chunk::<HANDSHAKE_HEADER>() else {
        return Ok(None);
    };
    let total = usize::try_from(u32::from_be_bytes([0, a, b, c]))
        .unwrap_or(usize::MAX)
        .saturating_add(HANDSHAKE_HEADER);
    // The records add at least one header, so a message this long can never fit in `MAX_PEEK`.
    if total > MAX_PEEK.saturating_sub(RECORD_HEADER) {
        return Err(Stop::Malformed(Malformed::TooLarge));
    }
    Ok(Some(total))
}

/// The fast path: when the first record (of `len` bytes, of which `available` have arrived) holds the whole message,
/// answers from the input with no copy. `Ok(None)` means the message continues in later records.
fn whole_in_first(available: &[u8], len: usize, version: u16) -> Result<Option<Found>, Stop> {
    let Some(total) = handshake_header(available)? else {
        return Ok(None);
    };
    if total > len {
        return Ok(None);
    }
    // Decided by the two headers alone: a record longer than its message holds something after the hello, whatever
    // its remaining bytes turn out to be, so the edge need not wait for them.
    if total != len {
        return Err(Stop::Malformed(Malformed::TrailingHandshake));
    }
    let record_end = RECORD_HEADER.saturating_add(len);
    if available.len() < len {
        return Err(Stop::NeedMore(record_end));
    }
    Ok(Some(Found {
        in_scratch: false,
        body: (RECORD_HEADER.saturating_add(HANDSHAKE_HEADER), record_end),
        len: record_end,
        record_version: version,
    }))
}

/// The fields of a `ClientHello` body the edge keeps.
struct Parts<'a> {
    /// `legacy_version`.
    client_version: u16,
    /// The validated host name, if any.
    server_name: Option<&'a str>,
    /// The offered protocols.
    alpn: Alpn<'a>,
    /// `supported_versions` offers TLS 1.3.
    offers_tls13: bool,
    /// The cipher suites carry `TLS_FALLBACK_SCSV`.
    fallback_scsv: bool,
    /// An extensions block is present.
    has_extensions: bool,
}

/// Parses a `ClientHello` body (RFC 8446 section 4.1.2, which also covers TLS 1.0 to 1.2 hellos).
fn parse_body(body: &[u8]) -> Result<Parts<'_>, Malformed> {
    let mut reader = Reader(body);
    let client_version = reader.u16()?;
    reader.take(32)?;
    if reader.vec8()?.len() > 32 {
        return Err(Malformed::BadSessionId);
    }
    let suites = reader.vec16()?;
    let (pairs, odd) = suites.as_chunks::<2>();
    if suites.is_empty() || !odd.is_empty() {
        return Err(Malformed::BadCipherSuites);
    }
    let fallback_scsv = pairs.contains(&FALLBACK_SCSV);
    if !reader.vec8()?.contains(&0) {
        return Err(Malformed::BadCompression);
    }
    let mut parts = Parts {
        client_version,
        server_name: None,
        alpn: Alpn::NONE,
        offers_tls13: false,
        fallback_scsv,
        has_extensions: false,
    };
    if reader.0.is_empty() {
        return Ok(parts);
    }
    parts.has_extensions = true;
    let mut extensions = Reader(reader.vec16()?);
    reader.end()?;
    let (mut seen_name, mut seen_alpn, mut seen_versions) = (false, false, false);
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vec16()?;
        match kind {
            EXT_SERVER_NAME => {
                if seen_name {
                    return Err(Malformed::DuplicateServerName);
                }
                seen_name = true;
                parts.server_name = Some(server_name(data)?);
            }
            EXT_ALPN => {
                if seen_alpn {
                    return Err(Malformed::DuplicateAlpn);
                }
                seen_alpn = true;
                parts.alpn = alpn(data)?;
            }
            EXT_SUPPORTED_VERSIONS => {
                if seen_versions {
                    return Err(Malformed::DuplicateSupportedVersions);
                }
                seen_versions = true;
                parts.offers_tls13 = offers_tls13(data)?;
            }
            _ => {}
        }
    }
    Ok(parts)
}

/// Reads the `server_name` extension: exactly one entry, of type `host_name`, holding a valid host name.
fn server_name(data: &[u8]) -> Result<&str, Malformed> {
    let mut outer = Reader(data);
    let mut list = Reader(outer.vec16()?);
    outer.end()?;
    let mut name = None;
    while !list.0.is_empty() {
        let kind = list.u8()?;
        let entry = list.vec16()?;
        if kind != HOST_NAME || name.is_some() {
            return Err(Malformed::BadServerName);
        }
        name = Some(entry);
    }
    host_name(name.ok_or(Malformed::BadServerName)?)
}

/// Whether `name` passes the same host name rules [`peek`] applies to a hello's name.
///
/// The edge's route table checks its configured names with this, so a table can never hold a name no accepted hello
/// could carry (a final dot, an empty or dash-edged label, an address, an overlong name or label).
#[must_use]
pub(crate) fn is_host_name(name: &str) -> bool {
    host_name(name.as_bytes()).is_ok()
}

/// Checks that `name` is a DNS host name a certificate can be issued for, and returns it as text.
///
/// Letters, digits and `-` in labels of 1 to 63 bytes, separated by single dots, at most 253 bytes, no final dot
/// (RFC 6066), no label starting or ending with `-`. Internationalised names arrive in their ASCII (`xn--`) form. A
/// name whose last label is all digits is an IPv4 address in disguise (no top-level domain is numeric), and a `:`
/// marks an IPv6 address; both are refused because RFC 6066 forbids addresses here.
fn host_name(name: &[u8]) -> Result<&str, Malformed> {
    if name.len() > MAX_NAME {
        return Err(Malformed::NameTooLong);
    }
    if name.contains(&b':') {
        return Err(Malformed::IpLiteralName);
    }
    if !name
        .iter()
        .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
    {
        return Err(Malformed::BadNameCharacter);
    }
    for label in name.split(|&byte| byte == b'.') {
        if label.len() > MAX_LABEL {
            return Err(Malformed::LabelTooLong);
        }
        if label.is_empty() || label.starts_with(b"-") || label.ends_with(b"-") {
            return Err(Malformed::BadLabel);
        }
    }
    if name
        .rsplit(|&byte| byte == b'.')
        .next()
        .is_some_and(|last| last.iter().all(u8::is_ascii_digit))
    {
        return Err(Malformed::IpLiteralName);
    }
    core::str::from_utf8(name).map_err(|_| Malformed::BadNameCharacter)
}

/// Reads the ALPN extension: a non-empty list of non-empty protocol names.
fn alpn(data: &[u8]) -> Result<Alpn<'_>, Malformed> {
    let mut outer = Reader(data);
    let mut list = Reader(outer.vec16()?);
    outer.end()?;
    if list.0.is_empty() {
        return Err(Malformed::BadAlpn);
    }
    let mut found = Alpn::NONE;
    while !list.0.is_empty() {
        let protocol = list.vec8()?;
        if protocol.is_empty() {
            return Err(Malformed::BadAlpn);
        }
        if let Some(slot) = found.first.get_mut(found.kept) {
            *slot = protocol;
            found.kept = found.kept.saturating_add(1);
        }
        found.offered = found.offered.saturating_add(1);
    }
    Ok(found)
}

/// Reads the `ClientHello` form of `supported_versions` and says whether it offers TLS 1.3.
fn offers_tls13(data: &[u8]) -> Result<bool, Malformed> {
    let mut outer = Reader(data);
    let versions = outer.vec8()?;
    outer.end()?;
    let (pairs, odd) = versions.as_chunks::<2>();
    if versions.is_empty() || !odd.is_empty() {
        return Err(Malformed::BadSupportedVersions);
    }
    Ok(pairs.contains(&TLS13))
}

/// A checked cursor over a byte slice: every read either succeeds within the slice or fails with
/// [`Malformed::Truncated`].
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Takes `n` bytes.
    fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(Malformed::Truncated)?;
        self.0 = rest;
        Ok(head)
    }

    /// Takes one byte.
    fn u8(&mut self) -> Result<u8, Malformed> {
        let (&byte, rest) = self.0.split_first().ok_or(Malformed::Truncated)?;
        self.0 = rest;
        Ok(byte)
    }

    /// Takes a big-endian `u16`.
    fn u16(&mut self) -> Result<u16, Malformed> {
        let (&bytes, rest) = self
            .0
            .split_first_chunk::<2>()
            .ok_or(Malformed::Truncated)?;
        self.0 = rest;
        Ok(u16::from_be_bytes(bytes))
    }

    /// Takes a vector with a one-byte length.
    fn vec8(&mut self) -> Result<&'a [u8], Malformed> {
        let len = self.u8()?;
        self.take(usize::from(len))
    }

    /// Takes a vector with a two-byte length.
    fn vec16(&mut self) -> Result<&'a [u8], Malformed> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }

    /// Requires that nothing is left.
    fn end(&self) -> Result<(), Malformed> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Malformed::TrailingBytes)
        }
    }
}

/// Real captured hellos, every refusal rule, record splitting and a seeded property run.
#[cfg(test)]
#[path = "client_hello_tests.rs"]
mod tests;
