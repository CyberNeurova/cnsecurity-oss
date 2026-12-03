//! PKCE (RFC 7636) helpers for the CyberNeurova OAuth flow.
//!
//! The CyberNeurova OAuth server accepts only the `S256` PKCE method.
//!
//! Flow:
//! 1. Generate a random `code_verifier` (43–128 chars from `[A-Z][a-z][0-9]_~.-]`).
//! 2. Compute `code_challenge = base64url(sha256(code_verifier))`.
//! 3. Send `code_challenge` + `code_challenge_method=S256` in the authorize request.
//! 4. Send `code_verifier` in the token-exchange request; server SHA-256s it
//!    and compares to the stored challenge.
//!
//! See the server's API docs.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::Rng;
use sha2::{Digest, Sha256};

/// A freshly-generated PKCE pair. The `verifier` is sensitive — keep it on the
/// client until the token-exchange step, then drop it.
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

impl PkcePair {
    /// Generate a fresh PKCE pair using 32 bytes of entropy from the OS RNG,
    /// base64url-encoded into a 43-char verifier.
    pub fn generate() -> Self {
        let mut rng = rand::thread_rng();
        // 32 bytes → 43 base64url chars (no padding). Within RFC 7636's allowed
        // 43-128 range.
        let bytes: [u8; 32] = rng.gen();
        let verifier = URL_SAFE_NO_PAD.encode(bytes);
        let challenge = compute_challenge(&verifier);
        Self {
            verifier,
            challenge,
        }
    }
}

/// Compute the S256 challenge from a verifier. Exposed for tests.
pub fn compute_challenge(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let digest = hasher.finalize();
    URL_SAFE_NO_PAD.encode(digest)
}

/// Generate a cryptographically random `state` parameter for CSRF protection
/// during the OAuth redirect dance. Different PRNG draw from the verifier.
pub fn generate_state() -> String {
    let mut rng = rand::thread_rng();
    let bytes: [u8; 24] = rng.gen();
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test vector from RFC 7636 Appendix B.
    #[test]
    fn rfc7636_test_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_challenge(verifier), expected);
    }

    #[test]
    fn generated_pair_has_correct_lengths() {
        let pair = PkcePair::generate();
        // 32 bytes → 43 base64url chars (no padding).
        assert_eq!(pair.verifier.len(), 43);
        // SHA-256 → 32 bytes → 43 base64url chars.
        assert_eq!(pair.challenge.len(), 43);
    }

    #[test]
    fn generated_pair_round_trip() {
        let pair = PkcePair::generate();
        // Re-deriving the challenge from the verifier must produce the same value.
        assert_eq!(compute_challenge(&pair.verifier), pair.challenge);
    }

    #[test]
    fn verifier_uses_url_safe_alphabet() {
        let pair = PkcePair::generate();
        for c in pair.verifier.chars() {
            assert!(
                c.is_ascii_alphanumeric() || c == '-' || c == '_',
                "verifier contains non-URL-safe char: {c}"
            );
        }
    }

    #[test]
    fn state_is_generated_with_entropy() {
        let s1 = generate_state();
        let s2 = generate_state();
        assert_ne!(s1, s2, "state values should differ between calls");
        assert!(s1.len() >= 32, "state too short: {} chars", s1.len());
    }
}
