use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;

/// Maximum allowed clock skew in seconds between agent and server during handshake verification.
pub const HANDSHAKE_MAX_SKEW_SECS: i64 = 60;
/// Prefix applied to generated enrollment tokens.
pub const ENROLL_TOKEN_PREFIX: &str = "hanabi_enroll_";
/// Prefix applied to generated per-agent bearer secrets.
pub const AGENT_SECRET_PREFIX: &str = "hanabi_agent_";

/// Errors returned by Ed25519 key parsing and handshake signature verification.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Base64 decoding failed for a key or signature string.
    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(#[from] base64::DecodeError),
    /// Decoded key bytes were not 32 bytes long.
    #[error("invalid key length (expected 32 bytes, got {0})")]
    InvalidKeyLength(usize),
    /// Decoded public key bytes did not represent a valid Ed25519 verifying key.
    #[error("invalid ed25519 public key: {0}")]
    InvalidPublicKey(String),
    /// Decoded signature bytes were malformed or failed verification.
    #[error("invalid ed25519 signature: {0}")]
    InvalidSignature(String),
    /// Server handshake timestamp exceeded [`HANDSHAKE_MAX_SKEW_SECS`].
    #[error("handshake timestamp outside allowed +/-{HANDSHAKE_MAX_SKEW_SECS}s skew window")]
    ClockSkewExceeded,
}

/// Claims signed in a server-to-agent Ed25519 handshake payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeClaims<'a> {
    /// Unique identifier of the server issuing the handshake.
    pub server_id: Uuid,
    /// Identifier of the agent participating in the handshake.
    pub agent_id: &'a str,
    /// Fresh client-generated nonce echoed back by the server.
    pub client_nonce: &'a str,
    /// Unix timestamp in seconds when the server signed the payload.
    pub timestamp_unix_secs: i64,
    /// Effective agent configuration version string (`g<global>-o<override>`).
    pub config_version: &'a str,
}

/// Formats the canonical pipe-delimited handshake payload string for signing and verification.
pub fn build_handshake_payload(claims: &HandshakeClaims<'_>) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        claims.server_id,
        claims.agent_id,
        claims.client_nonce,
        claims.timestamp_unix_secs,
        claims.config_version
    )
}

/// Generates a fresh Ed25519 signing keypair and returns `(signing_key, pubkey_base64)`.
pub fn generate_ed25519_keypair() -> (SigningKey, String) {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_b64 = B64.encode(signing_key.verifying_key().as_bytes());
    (signing_key, pubkey_b64)
}

/// Constructs an Ed25519 [`SigningKey`] from a raw 32-byte seed slice.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidKeyLength`] if `seed.len() != 32`.
pub fn signing_key_from_seed_bytes(seed: &[u8]) -> Result<SigningKey, CryptoError> {
    let arr: [u8; 32] = seed
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength(seed.len()))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Decodes a base64-encoded 32-byte Ed25519 seed into a [`SigningKey`].
///
/// # Errors
///
/// Returns [`CryptoError`] if base64 decoding fails or the decoded length is not 32 bytes.
pub fn signing_key_from_base64(b64: &str) -> Result<SigningKey, CryptoError> {
    let bytes = B64.decode(b64.trim())?;
    signing_key_from_seed_bytes(&bytes)
}

/// Signs `claims` with the server's Ed25519 signing key and returns a standard base64 signature.
pub fn sign_handshake(signing_key: &SigningKey, claims: &HandshakeClaims<'_>) -> String {
    let payload = build_handshake_payload(claims);
    let sig = signing_key.sign(payload.as_bytes());
    B64.encode(sig.to_bytes())
}

/// Verifies an Ed25519 handshake signature and checks clock skew against `now_unix_secs`.
///
/// # Errors
///
/// Returns [`CryptoError`] if the timestamp skew exceeds [`HANDSHAKE_MAX_SKEW_SECS`],
/// the public key or signature cannot be decoded, or strict signature verification fails.
pub fn verify_handshake(
    pubkey_b64: &str,
    signature_b64: &str,
    claims: &HandshakeClaims<'_>,
    now_unix_secs: i64,
) -> Result<(), CryptoError> {
    if (now_unix_secs - claims.timestamp_unix_secs).abs() > HANDSHAKE_MAX_SKEW_SECS {
        return Err(CryptoError::ClockSkewExceeded);
    }

    let pub_bytes = B64.decode(pubkey_b64.trim())?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength(v.len()))?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;

    let sig_bytes = B64.decode(signature_b64.trim())?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| CryptoError::InvalidSignature(e.to_string()))?;

    let payload = build_handshake_payload(claims);
    verifying_key
        .verify_strict(payload.as_bytes(), &sig)
        .map_err(|e| CryptoError::InvalidSignature(e.to_string()))
}

/// Computes the lowercase hexadecimal SHA-256 digest of `input`.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Compares two strings in constant time to prevent timing side-channels on token hashes.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Generates a random 256-bit URL-safe token prefixed with `prefix`.
pub fn generate_prefixed_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", B64URL.encode(bytes))
}

/// Generates a random 256-bit standard base64 nonce for handshake replay protection.
pub fn generate_nonce() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    B64.encode(bytes)
}
