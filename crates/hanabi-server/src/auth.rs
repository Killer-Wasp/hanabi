use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use hanabi_common::crypto::sha256_hex;
use sqlx_core::query::query;
use sqlx_core::row::Row;
use sqlx_postgres::Postgres;

use crate::AppState;
use crate::error::ApiError;

/// Extracts the bearer secret from the HTTP `Authorization` header.
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] if the header is absent, non-UTF-8, or lacks a bearer token.
pub fn extract_bearer_token(headers: &HeaderMap) -> Result<String, ApiError> {
    let raw = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("missing Authorization header".to_string()))?;

    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("invalid Bearer Authorization header".to_string()))?;

    Ok(token.to_string())
}

/// Axum request extractor authenticating a non-revoked enrolled agent via bearer secret.
#[derive(Debug, Clone)]
pub struct AuthenticatedAgent {
    /// Authenticated agent identifier.
    pub agent_id: String,
    /// Configured source type stored for the agent.
    pub source_type: String,
}

impl FromRequestParts<AppState> for AuthenticatedAgent {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_token(&parts.headers)?;
        let secret_hash = sha256_hex(&token);

        let row = query::<Postgres>(
            "SELECT agent_id, source_type FROM agents WHERE secret_hash = $1 AND revoked_at IS NULL",
        )
        .bind(secret_hash)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("invalid or revoked agent credential".to_string()))?;

        Ok(Self {
            agent_id: row.try_get("agent_id")?,
            source_type: row.try_get("source_type")?,
        })
    }
}
