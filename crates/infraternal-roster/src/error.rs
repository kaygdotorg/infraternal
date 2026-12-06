//! Errors for decoding, verifying and applying roster objects.
//!
//! The variants are deliberately specific: a refused roster change is a
//! security event, and the log line must say exactly which rule refused it.

/// The bytes are not the canonical form of a roster object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The input ended inside a field.
    #[error("roster bytes end early")]
    Truncated,
    /// Bytes remain after the object.
    #[error("roster bytes continue after the object")]
    TrailingBytes,
    /// A count or length is above its fixed limit.
    #[error("roster limit exceeded: {0}")]
    OverLimit(&'static str),
    /// A keyed array is not strictly ascending.
    #[error("roster array is not sorted and unique: {0}")]
    Unsorted(&'static str),
    /// A type byte, flag or field value is not one of the defined values.
    #[error("roster field has an invalid value: {0}")]
    InvalidValue(&'static str),
    /// The format marker does not match this format.
    #[error("not an infraternal roster object")]
    WrongFormat,
}

/// A well-formed roster object that the current state does not authorize.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RosterError {
    /// The bytes are not canonical.
    #[error(transparent)]
    Decode(#[from] DecodeError),
    /// The object names another deployment.
    #[error("roster object belongs to another deployment")]
    WrongDeployment,
    /// The object type is not the one this call accepts.
    #[error("unexpected roster object type")]
    WrongObjectType,
    /// The generation is not exactly one above the parent.
    #[error("roster generation {got} does not follow {head}")]
    WrongGeneration {
        /// Generation of the current head.
        head: u64,
        /// Generation carried by the object.
        got: u64,
    },
    /// The parent digest does not match the current head.
    #[error("roster change does not extend the current head")]
    WrongParent,
    /// A signature is missing, made by an unknown signer, or does not verify.
    #[error("roster signature refused: {0}")]
    Signature(&'static str),
    /// The operation is invalid in the current state.
    #[error("roster operation refused: {0}")]
    Refused(&'static str),
    /// The setup key has already admitted its allowed number of machines.
    #[error("setup policy has no uses left")]
    SetupUsesExhausted,
    /// Applying the operation would exceed a fixed state limit.
    #[error("roster limit exceeded: {0}")]
    OverLimit(&'static str),
    /// A digest-pinned object does not match its pin.
    #[error("roster object does not match the pinned digest")]
    PinMismatch,
    /// The verifier saw two ordered children of one parent and stopped.
    #[error("roster fork detected; changes are halted until re-pairing")]
    Halted,
}
