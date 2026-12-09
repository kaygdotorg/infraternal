//! Creates composite release signature fixtures with throwaway keys held only in memory
//! [224,226,434], #157, #823.

/// Sign `manifest` (a `SHA256SUMS`) with a fresh composite key. Returns the raw
/// `SHA256SUMS.csig` bytes and the one `release/composite_signers` line that trusts the key.
pub fn sign(manifest: &[u8]) -> (Vec<u8>, String) {
    let signer = infraternal_sig::release::testing::Throwaway::new();
    (signer.sign(manifest), signer.trust)
}
