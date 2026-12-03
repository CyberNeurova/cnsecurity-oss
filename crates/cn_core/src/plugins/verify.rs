//! Signature + hash verification for the plugin catalog and artifacts.
//!
//! Trust anchor: the embedded [`PLUGINS_PUBKEY`]. We hold ONLY the public key;
//! the private key lives on the server / an offline signer. Every check here is
//! **fail-closed** — anything that doesn't verify is an error and must not be
//! installed or run.

use std::path::Path;

use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// CyberNeurova plugin-signing **public** key (Ed25519, 32 bytes).
pub const PLUGINS_PUBKEY: [u8; 32] = [
    0xf2, 0x1b, 0x79, 0xca, 0x17, 0x44, 0x1e, 0x94, 0xdc, 0xce, 0xac, 0x8c, 0xba, 0xac, 0x5c, 0x46,
    0x6f, 0xad, 0x5d, 0x8a, 0x52, 0x1b, 0xcf, 0x1b, 0x55, 0x48, 0x02, 0x4c, 0x74, 0x69, 0x56, 0x58,
];

/// Why a verification failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The file's sha256 did not match the catalog's expected value.
    HashMismatch { expected: String, got: String },
    /// The signature string wasn't valid base64 / wrong length.
    BadSignatureEncoding,
    /// The embedded public key isn't a valid Ed25519 key.
    BadPublicKey,
    /// The signature did not validate against the public key.
    SignatureInvalid,
    /// The catalog/artifact carried no signature but one is required.
    MissingSignature,
    /// Filesystem error while hashing.
    Io(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::HashMismatch { expected, got } => {
                write!(f, "sha256 mismatch (expected {expected}, got {got})")
            }
            VerifyError::BadSignatureEncoding => write!(f, "malformed signature encoding"),
            VerifyError::BadPublicKey => write!(f, "invalid signing public key"),
            VerifyError::SignatureInvalid => write!(f, "signature did not verify"),
            VerifyError::MissingSignature => write!(f, "required signature is missing"),
            VerifyError::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Lowercase hex sha256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Lowercase hex sha256 of a file, streamed (does not load the whole file into
/// memory — safe for large artifacts).
pub fn sha256_file(path: &Path) -> Result<String, VerifyError> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| VerifyError::Io(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| VerifyError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verify a base64 Ed25519 signature over `message` against the embedded
/// [`PLUGINS_PUBKEY`].
pub fn verify_signature(message: &[u8], sig_b64: &str) -> Result<(), VerifyError> {
    verify_signature_with(message, sig_b64, &PLUGINS_PUBKEY)
}

/// Verify a base64 Ed25519 signature over `message` against an explicit public
/// key. `verify_strict` rejects weak/small-order keys and non-canonical
/// signatures.
pub fn verify_signature_with(
    message: &[u8],
    sig_b64: &str,
    pubkey: &[u8; 32],
) -> Result<(), VerifyError> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| VerifyError::BadPublicKey)?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .map_err(|_| VerifyError::BadSignatureEncoding)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| VerifyError::BadSignatureEncoding)?;
    vk.verify_strict(message, &sig)
        .map_err(|_| VerifyError::SignatureInvalid)
}

/// Verify a detached signature over the exact catalog bytes. Call this BEFORE
/// parsing the catalog — an unverified catalog is untrusted.
pub fn verify_catalog(catalog_bytes: &[u8], sig_b64: &str) -> Result<(), VerifyError> {
    verify_signature(catalog_bytes, sig_b64)
}

/// Verify a downloaded artifact, fail-closed: its sha256 must match the
/// catalog's `expected_sha256` AND the signature (over that lowercase-hex
/// sha256) must validate against our key.
pub fn verify_artifact(
    path: &Path,
    expected_sha256: &str,
    sig_b64: Option<&str>,
) -> Result<(), VerifyError> {
    let got = sha256_file(path)?;
    if !got.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(VerifyError::HashMismatch {
            expected: expected_sha256.trim().to_lowercase(),
            got,
        });
    }
    let sig = sig_b64.ok_or(VerifyError::MissingSignature)?;
    // The server signs the lowercase-hex sha256 string's UTF-8 bytes.
    verify_signature(got.as_bytes(), sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn sign_b64(sk: &SigningKey, msg: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(sk.sign(msg).to_bytes())
    }

    #[test]
    fn sha256_hex_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn round_trip_signature_verifies_and_rejects_tampering() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key().to_bytes();
        let msg = b"plugin artifact sha256";
        let sig = sign_b64(&sk, msg);

        assert!(verify_signature_with(msg, &sig, &vk).is_ok());
        // Tampered message → reject.
        assert_eq!(
            verify_signature_with(b"plugin artifact sha255", &sig, &vk),
            Err(VerifyError::SignatureInvalid)
        );
        // Different key → reject.
        let other = SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes();
        assert_eq!(
            verify_signature_with(msg, &sig, &other),
            Err(VerifyError::SignatureInvalid)
        );
        // Garbage signature → encoding error.
        assert_eq!(
            verify_signature_with(msg, "not base64!!", &vk),
            Err(VerifyError::BadSignatureEncoding)
        );
    }

    #[test]
    fn embedded_pubkey_rejects_foreign_signatures() {
        // A signature from any key other than the embedded PLUGINS_PUBKEY's
        // private half must not verify — fail-closed against impostors.
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let sig = sign_b64(&sk, b"x");
        assert!(verify_signature(b"x", &sig).is_err());
    }

    #[test]
    fn embedded_pubkey_is_a_valid_ed25519_key() {
        // The embedded bytes must parse as a canonical Ed25519 verifying key,
        // otherwise every real verification would fail with BadPublicKey.
        assert!(VerifyingKey::from_bytes(&PLUGINS_PUBKEY).is_ok());
        // And it is not the all-zero placeholder.
        assert_ne!(PLUGINS_PUBKEY, [0u8; 32]);
    }

    #[test]
    fn artifact_hash_mismatch_is_rejected_before_signature() {
        let dir = std::env::temp_dir().join(format!("cn-verify-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.bin");
        std::fs::write(&f, b"hello").unwrap();
        // Wrong expected hash → HashMismatch regardless of signature.
        let err = verify_artifact(&f, "00".repeat(32).as_str(), Some("QQ==")).unwrap_err();
        assert!(matches!(err, VerifyError::HashMismatch { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
