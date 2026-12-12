//! Shared configuration, cryptography, log decoding, and wire DTOs for the Hanabi workspace.

/// Agent runtime configuration types, validation bounds, and merge-patch helpers.
pub mod config;
/// Ed25519 handshake signing/verification, token generation, and SHA-256 helpers.
pub mod crypto;
/// Multi-format log decoding, schema classification, and `rsigma` router construction.
pub mod decode;
/// Shared HTTP and SSE wire data transfer objects.
pub mod dto;
