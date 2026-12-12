//! Fixed-width identifiers and digests used throughout the roster.
//!
//! IDs are opaque random bytes chosen by whoever creates the thing they name.
//! They carry no meaning and never contain display names: names and
//! endpoints stay out of the roster (design: "Keep display names and
//! endpoints out of the roster").

use std::fmt;

/// Define a 16-byte opaque ID newtype with the same helpers everywhere.
macro_rules! opaque_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; 16]);

        impl $name {
            /// Draw a fresh random ID from the OS random source.
            ///
            /// # Errors
            ///
            /// Fails only when the OS random source fails.
            pub fn random() -> Result<Self, getrandom::Error> {
                let mut bytes = [0; 16];
                getrandom::fill(&mut bytes)?;
                Ok(Self(bytes))
            }
        }

        /// Show the ID as lowercase hex, which is how logs and tests name it.
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), hex(&self.0))
            }
        }
    };
}

opaque_id!(
    /// Stable ID of one installation of the infraternal agent or a device.
    /// A removed ID is retired for good and never admits another machine.
    InstallationId
);
opaque_id!(
    /// ID of one administrator device key (not the person: see [`AccountId`]).
    AdminId
);
opaque_id!(
    /// A person's account: it owns their administrator device keys, their
    /// person signing key and their hosts.
    AccountId
);
opaque_id!(
    /// An opaque tag. Tag names live in the coordinator's database.
    TagId
);
opaque_id!(
    /// ID of one service delegation (roster keeper, permit publisher).
    DelegationId
);
opaque_id!(
    /// ID of one setup policy (the roster half of a join key).
    PolicyId
);
opaque_id!(
    /// ID an installer picks for one join attempt. A retry reuses it and
    /// gets the same receipt; another machine key under it is refused.
    RequestId
);

/// The random 32-byte ID of one deployment (one mesh). Every signed roster
/// object names it, so objects of one deployment never verify in another.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeploymentId(pub [u8; 32]);

impl DeploymentId {
    /// Draw a fresh deployment ID at genesis.
    ///
    /// # Errors
    ///
    /// Fails only when the OS random source fails.
    pub fn random() -> Result<Self, getrandom::Error> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes)?;
        Ok(Self(bytes))
    }
}

/// Show the deployment ID as hex.
impl fmt::Debug for DeploymentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeploymentId({})", hex(&self.0))
    }
}

/// A SHA-512 digest: a generation ID, a genesis digest or a state digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest(pub [u8; 64]);

impl Digest {
    /// The all-zero parent of genesis.
    pub const ZERO: Self = Self([0; 64]);

    /// Hash `parts` under a domain label, so digests of different object
    /// kinds can never collide by construction.
    #[must_use]
    pub fn of(domain: &[u8], parts: &[&[u8]]) -> Self {
        use sha2::Digest as _;
        let mut hasher = sha2::Sha512::new();
        // Length-prefix the domain so no domain is a prefix of another.
        hasher.update([u8::try_from(domain.len()).unwrap_or(u8::MAX)]);
        hasher.update(domain);
        for part in parts {
            hasher.update(part);
        }
        Self(hasher.finalize().into())
    }
}

/// Show the first 8 bytes in hex; enough to tell digests apart in logs.
impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({}…)", hex(&self.0[..8]))
    }
}

/// Lowercase hex for debug output.
fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
