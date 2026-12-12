use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::Value;
use sqlx_core::error::Error as SqlxError;

/// HTTP API error variants mapped to JSON status responses.
#[derive(Debug)]
pub enum ApiError {
    /// HTTP 400 Bad Request.
    BadRequest(String),
    /// HTTP 401 Unauthorized.
    Unauthorized(String),
    /// HTTP 403 Forbidden.
    Forbidden(String),
    /// HTTP 404 Not Found.
    NotFound(String),
    /// HTTP 409 Conflict (e.g., unique constraint violation).
    Conflict(String),
    /// HTTP 422 Unprocessable Entity with optional structured diagnostic details.
    Unprocessable(String, Option<Value>),
    /// HTTP 500 Internal Server Error.
    Internal(String),
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a Value>,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message, details) = match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m, None),
            ApiError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, m, None),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, m, None),
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, m, None),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, m, None),
            ApiError::Unprocessable(m, d) => (StatusCode::UNPROCESSABLE_ENTITY, m, d),
            ApiError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m, None),
        };

        let body = ErrorBody {
            error: &message,
            details: details.as_ref(),
        };
        (status, Json(body)).into_response()
    }
}

impl From<SqlxError> for ApiError {
    fn from(err: SqlxError) -> Self {
        match &err {
            SqlxError::RowNotFound => ApiError::NotFound("record not found".to_string()),
            SqlxError::Database(db_err) => {
                if db_err.code().as_deref() == Some("23505") {
                    ApiError::Conflict(format!("duplicate record: {}", db_err.message()))
                } else {
                    tracing::error!("database error: {err}");
                    ApiError::Internal("database error".to_string())
                }
            }
            _ => {
                tracing::error!("sqlx error: {err}");
                ApiError::Internal("database error".to_string())
            }
        }
    }
}
