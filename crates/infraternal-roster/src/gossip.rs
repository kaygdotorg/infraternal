//! Head exchange for roster gossip.
//!
//! Peers send their [`HeadTuple`] in reconnect control traffic and on live
//! control streams after a commit. [`compare`] says what to do next. Equal
//! heads need no extra round trip and no verification, so an unchanged
//! roster costs a 108-byte field per reconnect and nothing else.
//!
//! There is no roster timer, periodic poll or expiry wakeup: gossip runs on
//! reconnect, on a commit, and on delivery or reachability events. The
//! transport wiring is a later slice; this module is the decision logic and
//! the wire form it will use.

use crate::codec::{Reader, Writer};
use crate::error::DecodeError;
use crate::ids::{DeploymentId, Digest};
use crate::object::FORMAT_MARKER;

/// A peer's head: deployment, generation and generation ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadTuple {
    /// Deployment the head belongs to.
    pub deployment: DeploymentId,
    /// Head generation.
    pub generation: u64,
    /// Head digest.
    pub digest: Digest,
}

impl HeadTuple {
    /// Encoded size: marker, deployment, generation, digest.
    pub const BYTES: usize = 4 + 32 + 8 + 64;

    /// Encode the tuple.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut w = Writer::with_capacity(Self::BYTES);
        w.raw(&FORMAT_MARKER);
        w.raw(&self.deployment.0);
        w.u64(self.generation);
        w.raw(&self.digest.0);
        let mut out = [0; Self::BYTES];
        out.copy_from_slice(w.as_slice());
        out
    }

    /// Decode a tuple.
    ///
    /// # Errors
    ///
    /// Any decode error, including trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.array::<4>()? != FORMAT_MARKER {
            return Err(DecodeError::WrongFormat);
        }
        let head = Self {
            deployment: DeploymentId(r.array()?),
            generation: r.u64()?,
            digest: Digest(r.array()?),
        };
        r.finish()?;
        Ok(head)
    }
}

/// What a peer does after comparing heads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Same head: nothing to do.
    InSync,
    /// The remote is behind: offer it the changes after its generation.
    SendSuffix {
        /// Remote generation; send changes after it.
        after: u64,
    },
    /// The remote is ahead: ask for the changes after ours. Its claim
    /// authorizes nothing until the changes verify. The remote answers
    /// with [`crate::Verifier::changes_for_peer`], which still sends its
    /// newest changes when the suffix is gone.
    RequestSuffix {
        /// Local generation; request changes after it.
        after: u64,
    },
    /// Same generation, different digest: a suspected fork. Fetch the
    /// remote's change at that generation and offer it; the verifier flags
    /// a fork only when both sides verify.
    Conflict,
    /// Another deployment: ignore.
    ForeignDeployment,
}

/// Decide the next gossip step from the local and remote heads.
#[must_use]
pub fn compare(local: &HeadTuple, remote: &HeadTuple) -> Next {
    use std::cmp::Ordering;
    if local.deployment != remote.deployment {
        return Next::ForeignDeployment;
    }
    match local.generation.cmp(&remote.generation) {
        Ordering::Equal if local.digest == remote.digest => Next::InSync,
        Ordering::Equal => Next::Conflict,
        Ordering::Greater => Next::SendSuffix {
            after: remote.generation,
        },
        Ordering::Less => Next::RequestSuffix {
            after: local.generation,
        },
    }
}
