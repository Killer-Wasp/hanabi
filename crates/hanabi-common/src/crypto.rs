use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;

pub const HANDSHAKE_MAX_SKEW_SECS: i64 = 60;
pub const ENROLL_TOKEN_PREFIX: &str = "hanabi_enroll_";
pub const AGENT_SECRET_PREFIX: &str = "hanabi_agent_";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(#[from] base64::DecodeError),
    #[error("invalid key length (expected 32 bytes, got {0})")]
    InvalidKeyLength(usize),
    #[error("invalid ed25519 public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid ed25519 signature: {0}")]
    InvalidSignature(String),
    #[error("handshake timestamp outside allowed +/-{HANDSHAKE_MAX_SKEW_SECS}s skew window")]
    ClockSkewExceeded,
}

pub fn build_handshake_payload(
    server_id: Uuid,
    agent_id: &str,
    client_nonce: &str,
    timestamp_unix_secs: i64,
    config_version: &str,
) -> String {
    format!("{server_id}|{agent_id}|{client_nonce}|{timestamp_unix_secs}|{config_version}")
}

pub fn generate_ed25519_keypair() -> (SigningKey, String) {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_b64 = B64.encode(signing_key.verifying_key().as_bytes());
    (signing_key, pubkey_b64)
}

pub fn signing_key_from_seed_bytes(seed: &[u8]) -> Result<SigningKey, CryptoError> {
    let arr: [u8; 32] = seed
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength(seed.len()))?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn signing_key_from_base64(b64: &str) -> Result<SigningKey, CryptoError> {
    let bytes = B64.decode(b64.trim())?;
    signing_key_from_seed_bytes(&bytes)
}

pub fn sign_handshake(
    signing_key: &SigningKey,
    server_id: Uuid,
    agent_id: &str,
    client_nonce: &str,
    timestamp_unix_secs: i64,
    config_version: &str,
) -> String {
    let payload = build_handshake_payload(
        server_id,
        agent_id,
        client_nonce,
        timestamp_unix_secs,
        config_version,
    );
    let sig = signing_key.sign(payload.as_bytes());
    B64.encode(sig.to_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn verify_handshake(
    pubkey_b64: &str,
    signature_b64: &str,
    server_id: Uuid,
    agent_id: &str,
    client_nonce: &str,
    timestamp_unix_secs: i64,
    config_version: &str,
    now_unix_secs: i64,
) -> Result<(), CryptoError> {
    if (now_unix_secs - timestamp_unix_secs).abs() > HANDSHAKE_MAX_SKEW_SECS {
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

    let payload = build_handshake_payload(
        server_id,
        agent_id,
        client_nonce,
        timestamp_unix_secs,
        config_version,
    );
    verifying_key
        .verify_strict(payload.as_bytes(), &sig)
        .map_err(|e| CryptoError::InvalidSignature(e.to_string()))
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn generate_prefixed_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", B64URL.encode(bytes))
}

pub fn generate_nonce() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    B64.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_and_verify_round_trip() {
        let (signing_key, pubkey_b64) = generate_ed25519_keypair();
        let server_id = Uuid::new_v4();
        let agent_id = "agent-win-01";
        let nonce = generate_nonce();
        let ts = 1_700_000_000_i64;
        let cfg_ver = "g1-o0";

        let sig = sign_handshake(&signing_key, server_id, agent_id, &nonce, ts, cfg_ver);
        assert!(verify_handshake(&pubkey_b64, &sig, server_id, agent_id, &nonce, ts, cfg_ver, ts).is_ok());
        assert!(verify_handshake(&pubkey_b64, &sig, server_id, agent_id, &nonce, ts, cfg_ver, ts + 60).is_ok());
        assert!(verify_handshake(&pubkey_b64, &sig, server_id, agent_id, &nonce, ts, cfg_ver, ts - 60).is_ok());
    }

    #[test]
    fn ed25519_rejects_tampered_signature_fields_and_skew() {
        let (signing_key, pubkey_b64) = generate_ed25519_keypair();
        let server_id = Uuid::new_v4();
        let agent_id = "agent-win-01";
        let nonce = generate_nonce();
        let ts = 1_700_000_000_i64;
        let cfg_ver = "g1-o0";

        let sig = sign_handshake(&signing_key, server_id, agent_id, &nonce, ts, cfg_ver);

        assert!(verify_handshake(&pubkey_b64, &sig, Uuid::new_v4(), agent_id, &nonce, ts, cfg_ver, ts).is_err());
        assert!(verify_handshake(&pubkey_b64, &sig, server_id, "other-agent", &nonce, ts, cfg_ver, ts).is_err());
        assert!(verify_handshake(&pubkey_b64, &sig, server_id, agent_id, "wrong-nonce", ts, cfg_ver, ts).is_err());
        assert!(verify_handshake(&pubkey_b64, &sig, server_id, agent_id, &nonce, ts, "g2-o0", ts).is_err());

        assert!(verify_handshake(&pubkey_b64, &sig, server_id, agent_id, &nonce, ts, cfg_ver, ts + 61).is_err());
        assert!(verify_handshake(&pubkey_b64, &sig, server_id, agent_id, &nonce, ts, cfg_ver, ts - 61).is_err());

        let bad_sig = sign_handshake(&signing_key, server_id, agent_id, &nonce, ts + 1, cfg_ver);
        assert!(verify_handshake(&pubkey_b64, &bad_sig, server_id, agent_id, &nonce, ts, cfg_ver, ts).is_err());
    }

    #[test]
    fn tokens_and_hashing() {
        let enroll = generate_prefixed_token(ENROLL_TOKEN_PREFIX);
        let agent = generate_prefixed_token(AGENT_SECRET_PREFIX);
        assert!(enroll.starts_with("hanabi_enroll_"));
        assert!(agent.starts_with("hanabi_agent_"));
        assert_ne!(enroll, agent);

        let h1 = sha256_hex("secret");
        let h2 = sha256_hex("secret");
        let h3 = sha256_hex("other");
        assert_eq!(h1.len(), 64);
        assert!(constant_time_eq(&h1, &h2));
        assert!(!constant_time_eq(&h1, &h3));
    }
}
