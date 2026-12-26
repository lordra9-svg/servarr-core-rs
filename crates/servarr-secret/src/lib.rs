//! Shared secret-masking helpers for the Rust *arr applications.
//!
//! API responses replace stored secrets with a fixed placeholder. Update
//! handlers use these helpers to recognize the placeholder and preserve the
//! stored secret unless the caller supplies a replacement.

/// Placeholder returned in API responses instead of a stored secret.
pub const MASKED_SECRET: &str = "********";

/// Return the masked-secret placeholder.
pub fn mask_secret() -> &'static str {
    MASKED_SECRET
}

/// Return true when a submitted value is the masked-secret placeholder.
pub fn is_masked_secret(value: &str) -> bool {
    value.trim() == MASKED_SECRET
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_recognizes_the_placeholder_only() {
        assert_eq!(mask_secret(), "********");
        assert!(is_masked_secret("********"));
        assert!(is_masked_secret("  ********  "));
        assert!(!is_masked_secret(""));
        assert!(!is_masked_secret("real-secret"));
        assert!(!is_masked_secret("*******"));
    }
}
