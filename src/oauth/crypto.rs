//! Small crypto helpers for the stage-2 OAuth server.
//!
//! Rules that matter here (SPEC §7, CONTRACT §6):
//! - Refresh tokens are stored only as SHA-256 digests, never in clear.
//! - Token values never enter logs; log only a 12-hex-char fingerprint
//!   (first 12 chars of the SHA-256 hex digest).
//! - Comparisons of secrets/digests/CSRF tokens are constant-time.
//! - Admin passwords are scrypt PHC strings (same primitive 1MCP uses).

use base64::engine::{general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::RngCore;
use scrypt::password_hash::{PasswordHasher, PasswordVerifier};
use scrypt::phc::PasswordHash;
use scrypt::Scrypt;
use sha2::{Digest, Sha256};

/// Random bytes.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::rng().fill_bytes(&mut buf);
    buf
}

/// 32 random bytes, base64url without padding (43 chars).
pub fn random_b64url_32() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(32))
}

/// Random bytes, base64url without padding.
pub fn random_b64url(n: usize) -> String {
    let mut buf = vec![0u8; n];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// SHA-256 hex digest of `value`.
pub fn sha256_hex(value: &str) -> String {
    let mut h = Sha256::new();
    h.update(value.as_bytes());
    hex_encode(&h.finalize())
}

/// Lowercase hex encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Log-safe fingerprint: first 12 hex chars of the SHA-256 digest.
/// Never log a raw token; log this instead.
pub fn fingerprint(value: &str) -> String {
    sha256_hex(value).chars().take(12).collect()
}

/// Constant-time equality for secrets (digests, CSRF tokens, client secrets).
pub fn ct_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Hash an admin password with scrypt; returns the PHC string
/// (`$scrypt$ln=15,r=8,p=1$<salt>$<hash>`). The string is self-describing;
/// store it, never the password. Salt is 16 fresh random bytes
/// (password-hash 0.6 has no SaltString; salts are raw bytes).
pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = random_bytes(16);
    Scrypt::new()
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("scrypt hash failed: {e}"))
}

/// Verify a password against a stored scrypt PHC string.
pub fn verify_password(password: &str, phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    Scrypt::new()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// PKCE S256: recompute the challenge from the verifier using the oauth2
/// crate's own types (the protocol skeleton), and compare constant-time.
/// Returns true iff `verifier` produces `expected_challenge`.
/// The oauth2 helper asserts the verifier is 43–128 chars (RFC 7636),
/// so the length is checked first: an attacker-controlled verifier of
/// any other length must fail closed as a mismatch, never panic the
/// token handler (OCR review 2026-12-08, Medium).
pub fn pkce_s256_matches(verifier: &str, expected_challenge: &str) -> bool {
    if verifier.len() < 43 || verifier.len() > 128 {
        return false;
    }
    let v = oauth2::PkceCodeVerifier::new(verifier.to_string());
    let computed = oauth2::PkceCodeChallenge::from_code_verifier_sha256(&v);
    ct_eq(computed.as_str(), expected_challenge)
}
