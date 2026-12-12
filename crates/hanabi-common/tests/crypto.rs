use hanabi_common::crypto::{
    AGENT_SECRET_PREFIX, ENROLL_TOKEN_PREFIX, HandshakeClaims, constant_time_eq,
    generate_ed25519_keypair, generate_nonce, generate_prefixed_token, sha256_hex, sign_handshake,
    verify_handshake,
};
use uuid::Uuid;

#[test]
fn ed25519_sign_and_verify_round_trip() {
    let (signing_key, pubkey_b64) = generate_ed25519_keypair();
    let server_id = Uuid::new_v4();
    let agent_id = "agent-win-01";
    let nonce = generate_nonce();
    let ts = 1_700_000_000_i64;
    let cfg_ver = "g1-o0";
    let claims = HandshakeClaims {
        server_id,
        agent_id,
        client_nonce: &nonce,
        timestamp_unix_secs: ts,
        config_version: cfg_ver,
    };

    let sig = sign_handshake(&signing_key, &claims);
    assert!(verify_handshake(&pubkey_b64, &sig, &claims, ts).is_ok());
    assert!(verify_handshake(&pubkey_b64, &sig, &claims, ts + 60).is_ok());
    assert!(verify_handshake(&pubkey_b64, &sig, &claims, ts - 60).is_ok());
}

#[test]
fn ed25519_rejects_tampered_signature_fields_and_skew() {
    let (signing_key, pubkey_b64) = generate_ed25519_keypair();
    let server_id = Uuid::new_v4();
    let agent_id = "agent-win-01";
    let nonce = generate_nonce();
    let ts = 1_700_000_000_i64;
    let cfg_ver = "g1-o0";
    let claims = HandshakeClaims {
        server_id,
        agent_id,
        client_nonce: &nonce,
        timestamp_unix_secs: ts,
        config_version: cfg_ver,
    };

    let sig = sign_handshake(&signing_key, &claims);

    assert!(
        verify_handshake(
            &pubkey_b64,
            &sig,
            &HandshakeClaims {
                server_id: Uuid::new_v4(),
                ..claims
            },
            ts
        )
        .is_err()
    );
    assert!(
        verify_handshake(
            &pubkey_b64,
            &sig,
            &HandshakeClaims {
                agent_id: "other-agent",
                ..claims
            },
            ts
        )
        .is_err()
    );
    assert!(
        verify_handshake(
            &pubkey_b64,
            &sig,
            &HandshakeClaims {
                client_nonce: "wrong-nonce",
                ..claims
            },
            ts
        )
        .is_err()
    );
    assert!(
        verify_handshake(
            &pubkey_b64,
            &sig,
            &HandshakeClaims {
                config_version: "g2-o0",
                ..claims
            },
            ts
        )
        .is_err()
    );

    assert!(verify_handshake(&pubkey_b64, &sig, &claims, ts + 61).is_err());
    assert!(verify_handshake(&pubkey_b64, &sig, &claims, ts - 61).is_err());

    let bad_sig = sign_handshake(
        &signing_key,
        &HandshakeClaims {
            timestamp_unix_secs: ts + 1,
            ..claims
        },
    );
    assert!(verify_handshake(&pubkey_b64, &bad_sig, &claims, ts).is_err());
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
