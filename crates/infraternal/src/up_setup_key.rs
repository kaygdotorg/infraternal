//! Reads an unattended join credential from an open file or stdin (D343, D370).

use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
};
use zeroize::Zeroizing;

/// Bound input before reading it into memory, including a possible newline.
const MAX_BYTES: usize = 4 * 1024;

/// A credential held only while the installer needs it, with no Debug output.
pub(super) struct SetupKey {
    /// Bounded secret bytes. Zeroized when the request releases the input.
    bytes: Zeroizing<Vec<u8>>,
}

/// A safe error to show even when a literal credential was passed as the option value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum InputError {
    /// The option value did not describe an input source.
    Source,
    /// The file could not be opened safely.
    File,
    /// The supplied credential could not be read or used as a bearer.
    Credential,
}

impl SetupKey {
    /// Read from the installer input. The root helper gets its separate handoff, never this key.
    pub(super) fn read(source: &str) -> Result<Self, InputError> {
        if source == "-" {
            return Self::read_from(io::stdin().lock());
        }
        let path = source
            .strip_prefix("file:")
            .filter(|path| !path.is_empty())
            .ok_or(InputError::Source)?;
        let file = Self::open_file(path)?;
        Self::read_from(file)
    }

    /// Open once and check that same descriptor's mode before reading it.
    fn open_file(path: &str) -> Result<File, InputError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| InputError::File)?;
        let metadata = file.metadata().map_err(|_| InputError::File)?;
        let mode = metadata.permissions().mode();
        if !metadata.is_file() || mode & 0o002 != 0 {
            return Err(InputError::File);
        }
        if mode & 0o044 != 0 {
            eprintln!("The setup key file can be read by other users.");
        }
        Ok(file)
    }

    /// Copy at most one bounded credential. Validate before placing any bytes in a header.
    fn read_from(input: impl Read) -> Result<Self, InputError> {
        let mut bytes = Zeroizing::new(vec![0; MAX_BYTES + 1]);
        let mut input = input.take((MAX_BYTES + 1) as u64);
        let mut len = 0;
        while len < bytes.len() {
            match input.read(&mut bytes[len..]) {
                Ok(0) => break,
                Ok(read) => len += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(InputError::Credential),
            }
        }
        if len > MAX_BYTES {
            return Err(InputError::Credential);
        }
        let value = bytes[..len]
            .strip_suffix(b"\r\n")
            .or_else(|| bytes[..len].strip_suffix(b"\n"))
            .unwrap_or(&bytes[..len]);
        if value.is_empty()
            || !value
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(InputError::Credential);
        }
        let credential_len = value.len();
        bytes.truncate(credential_len);
        Ok(Self { bytes })
    }

    /// Borrow the credential for the one authenticated enrollment request.
    pub(super) fn bearer(&self) -> Result<&str, InputError> {
        std::str::from_utf8(&self.bytes).map_err(|_| InputError::Credential)
    }
}

/// Check parsing and private input independent of the installer or the network.
#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "the private fixture must be readable")]
mod tests {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    use super::{InputError, MAX_BYTES, SetupKey};

    /// Only the selected source is read and an invalid option value is never echoed.
    #[test]
    fn input_source_is_explicit() {
        assert_eq!(
            SetupKey::read("literal_value").err(),
            Some(InputError::Source)
        );
        assert_eq!(SetupKey::read("file:").err(), Some(InputError::Source));
    }

    /// Bound the input and reject header delimiters, empty values and additional lines.
    #[test]
    fn only_one_bounded_bearer_is_read() {
        let key = SetupKey::read_from(b"ifk_fixture\r\n".as_slice()).unwrap();
        assert_eq!(key.bearer().unwrap(), "ifk_fixture");
        for invalid in [b"".as_slice(), b"x\ny", b" x", b"x\0", b"x:y"] {
            assert_eq!(
                SetupKey::read_from(invalid).err(),
                Some(InputError::Credential)
            );
        }
        let oversized = vec![b'x'; MAX_BYTES + 1];
        assert_eq!(
            SetupKey::read_from(oversized.as_slice()).err(),
            Some(InputError::Credential)
        );
    }

    /// File input keeps the credential in the source file and checks the opened object.
    #[test]
    fn key_file_checks_permissions_and_refuses_a_symbolic_link() {
        let dir = infraternal_test_support::SocketTempDir::new("private").unwrap();
        let private = dir.path().join("private");
        fs::write(&private, "ifk_fixture\n").unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
        let source = format!("file:{}", private.display());
        let key = SetupKey::read(&source).unwrap();
        assert_eq!(key.bearer().unwrap(), "ifk_fixture");
        assert!(private.exists());

        let link = dir.path().join("alias");
        symlink(&private, &link).unwrap();
        assert_eq!(
            SetupKey::read(&format!("file:{}", link.display())).err(),
            Some(InputError::File)
        );
        fs::set_permissions(&private, fs::Permissions::from_mode(0o606)).unwrap();
        assert_eq!(SetupKey::read(&source).err(), Some(InputError::File));
    }
}
