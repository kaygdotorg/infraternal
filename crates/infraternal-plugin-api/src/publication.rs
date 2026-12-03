//! The publication removal request and selector shared by the dispatcher and Proxy writer.

/// Select the publication by its local port or exact published DNS name.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnpublishRequest {
    /// Numeric local port or exact published DNS name.
    pub target: String,
}

/// Reject input the Proxy writer cannot use as a publication selector.
#[must_use]
pub fn valid_selector(target: &str) -> bool {
    if target.is_empty() || target.len() > 253 {
        return false;
    }
    if target.bytes().all(|byte| byte.is_ascii_digit()) {
        return target.parse::<u16>().is_ok_and(|port| port > 0);
    }
    target.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
            && (bytes[bytes.len() - 1].is_ascii_lowercase()
                || bytes[bytes.len() - 1].is_ascii_digit())
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
    })
}

/// Unit tests for the shared publication removal request and selector validation.
#[cfg(test)]
mod tests {
    use super::{UnpublishRequest, valid_selector};

    /// Reject unknown fields on the shared publication removal request.
    #[test]
    fn unpublish_request_denies_unknown_fields() {
        let valid: UnpublishRequest =
            serde_json::from_slice(br#"{"target":"3001"}"#).expect("known field decodes");
        assert_eq!(valid.target, "3001");
        assert!(valid_selector(&valid.target));
        assert!(
            serde_json::from_slice::<UnpublishRequest>(br#"{"target":"3001","extra":true}"#)
                .is_err()
        );
    }
}
