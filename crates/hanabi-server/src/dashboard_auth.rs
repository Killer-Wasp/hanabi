//! Cookie-backed authentication for the single deployment administrator.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Argon2, Params};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hanabi_common::crypto::sha256_hex;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sqlx_core::query::query;
use sqlx_core::row::Row;
use sqlx_postgres::{PgPool, Postgres};
use std::net::SocketAddr;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::error::ApiError;

pub const SESSION_LIFETIME_SECS: i64 = 43_200;
const PASSWORD_MIN_BYTES: usize = 15;
const PASSWORD_MAX_BYTES: usize = 1024;
const LOGIN_LIMIT: usize = 8;
const LOGIN_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct DashboardAuth {
    pub pool: PgPool,
    pub secure_cookie: bool,
    pub password_slots: Arc<Semaphore>,
    attempts: Arc<Mutex<HashMap<String, (Instant, usize)>>>,
}

impl DashboardAuth {
    pub fn new(pool: PgPool, secure_cookie: bool) -> Self {
        Self {
            pool,
            secure_cookie,
            password_slots: Arc::new(Semaphore::new(4)),
            attempts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn allow_login(&self, email: &str) -> bool {
        let Ok(mut attempts) = self.attempts.lock() else {
            return false;
        };
        let now = Instant::now();
        attempts.retain(|_, (started, _)| now.duration_since(*started) < LOGIN_WINDOW);
        if !attempts.contains_key(email) && attempts.len() >= 4096 {
            return false;
        }
        let entry = attempts.entry(email.to_owned()).or_insert((now, 0));
        if now.duration_since(entry.0) >= LOGIN_WINDOW {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= LOGIN_LIMIT
    }
}

#[derive(Clone, Serialize)]
pub struct DashboardUser {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    email: String,
    password: String,
}

#[derive(Deserialize)]
pub struct ProfileRequest {
    display_name: String,
}

#[derive(Deserialize)]
pub struct PasswordRequest {
    current_password: String,
    new_password: String,
}

fn argon() -> Result<Argon2<'static>, ApiError> {
    let params = Params::new(19_456, 2, 1, None)
        .map_err(|_| ApiError::Internal("password hashing configuration error".into()))?;
    Ok(Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    ))
}

fn valid_password(password: &str) -> bool {
    (PASSWORD_MIN_BYTES..=PASSWORD_MAX_BYTES).contains(&password.len())
        && password.chars().count() >= 15
}

async fn hash_password(password: String, auth: &DashboardAuth) -> Result<String, ApiError> {
    if !valid_password(&password) {
        return Err(ApiError::BadRequest(format!(
            "password must contain at least {PASSWORD_MIN_BYTES} bytes and at most {PASSWORD_MAX_BYTES} bytes"
        )));
    }
    let permit = auth
        .password_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::Conflict("password service is busy".into()))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let salt = SaltString::generate(&mut OsRng);
        argon()?
            .hash_password(password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|_| ApiError::Internal("password hashing failed".into()))
    })
    .await
    .map_err(|_| ApiError::Internal("password hashing failed".into()))?
}

async fn verify_password(
    password: String,
    stored: String,
    auth: &DashboardAuth,
) -> Result<bool, ApiError> {
    let permit = auth
        .password_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::Conflict("password service is busy".into()))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let hash = PasswordHash::new(&stored)
            .map_err(|_| ApiError::Internal("stored password hash is invalid".into()))?;
        Ok(argon()?.verify_password(password.as_bytes(), &hash).is_ok())
    })
    .await
    .map_err(|_| ApiError::Internal("password verification failed".into()))?
}

pub async fn provision_admin(
    pool: &PgPool,
    email: Option<&str>,
    password: Option<&str>,
    display_name: &str,
    auth: &DashboardAuth,
) -> anyhow::Result<()> {
    let (Some(email), Some(password)) = (email, password) else {
        if email.is_some() || password.is_some() {
            anyhow::bail!(
                "HANABI_ADMIN_EMAIL and HANABI_ADMIN_PASSWORD must be configured together"
            );
        }
        return Ok(());
    };
    let mut tx = pool.begin().await?;
    query::<Postgres>("SELECT pg_advisory_xact_lock(782451209)")
        .execute(&mut *tx)
        .await?;
    let existing: bool = query("SELECT EXISTS (SELECT 1 FROM dashboard_users)")
        .fetch_one(&mut *tx)
        .await?
        .try_get(0)?;
    if !existing {
        if !valid_password(password) {
            anyhow::bail!(
                "HANABI_ADMIN_PASSWORD must contain at least {PASSWORD_MIN_BYTES} bytes and at most {PASSWORD_MAX_BYTES} bytes"
            );
        }
        let email = email.trim().to_lowercase();
        if email.is_empty() || email.len() > 320 || !email.contains('@') {
            anyhow::bail!("HANABI_ADMIN_EMAIL must be a valid email address");
        }
        let display_name = display_name.trim();
        if display_name.is_empty() || display_name.len() > 120 {
            anyhow::bail!("HANABI_ADMIN_DISPLAY_NAME must contain 1 to 120 characters");
        }
        let hash = hash_password(password.to_owned(), auth)
            .await
            .map_err(|err| anyhow::anyhow!("administrator password hashing failed: {err:?}"))?;
        query::<Postgres>(
            "INSERT INTO dashboard_users (email, display_name, password_hash) VALUES ($1,$2,$3)",
        )
        .bind(email)
        .bind(display_name)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

fn session_cookie(token: &str, secure: bool) -> String {
    format!(
        "hanabi_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_LIFETIME_SECS}{}",
        if secure { "; Secure" } else { "" }
    )
}

fn clear_cookie(secure: bool) -> String {
    format!(
        "hanabi_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    )
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|part| {
            let (name, value) = part.trim().split_once('=')?;
            (name == "hanabi_session" && !value.is_empty()).then(|| value.to_owned())
        })
}

async fn session_user(
    pool: &PgPool,
    headers: &HeaderMap,
) -> Result<Option<DashboardUser>, ApiError> {
    let Some(token) = cookie_token(headers) else {
        return Ok(None);
    };
    let row = query::<Postgres>("SELECT u.id, u.email, u.display_name FROM dashboard_sessions s JOIN dashboard_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now()")
        .bind(sha256_hex(&token)).fetch_optional(pool).await?;
    row.map(|r| {
        Ok(DashboardUser {
            id: r.try_get("id")?,
            email: r.try_get("email")?,
            display_name: r.try_get("display_name")?,
        })
    })
    .transpose()
}

pub async fn guard(
    State(state): State<crate::AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let auth = &state.dashboard_auth;
    if request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_none()
    {
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))));
    }
    let path = request.uri().path();
    let method = request.method().as_str();
    let exempt = path == "/healthz"
        || [
            "/api/v1/agents/enroll",
            "/api/v1/agents/handshake",
            "/api/v1/agents/rules",
            "/api/v1/agents/alerts",
            "/api/v1/agents/heartbeat",
        ]
        .contains(&path);
    let is_api = path.starts_with("/api/");
    let is_login = path == "/api/v1/auth/login";
    if exempt {
        return next.run(request).await;
    }
    if is_api {
        let mut response = if !matches!(method, "GET" | "HEAD" | "OPTIONS")
            && request
                .headers()
                .get("x-hanabi-dashboard")
                .and_then(|h| h.to_str().ok())
                != Some("1")
        {
            ApiError::Forbidden("dashboard request header required".into()).into_response()
        } else if is_login {
            next.run(request).await
        } else {
            match session_user(&auth.pool, request.headers()).await {
                Ok(Some(_)) => next.run(request).await,
                Ok(None) => {
                    ApiError::Unauthorized("dashboard sign-in required".into()).into_response()
                }
                Err(error) => error.into_response(),
            }
        };
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }
    next.run(request).await
}

pub fn protect(router: Router, state: crate::AppState) -> Router {
    router.route_layer(axum::middleware::from_fn_with_state(state, guard))
}

pub async fn login(
    State(state): State<crate::AppState>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    Json(req): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let auth = &state.dashboard_auth;
    if req.email.len() > 320 || req.password.len() > PASSWORD_MAX_BYTES {
        return Err(ApiError::Unauthorized(
            "email or password is incorrect".into(),
        ));
    }
    let email = req.email.trim().to_lowercase();
    let rate_key = format!("ip:{}", address.ip());
    if !auth.allow_login(&rate_key) {
        return Err(ApiError::Forbidden("too many sign-in attempts".into()));
    }
    let row = query::<Postgres>(
        "SELECT id, email, display_name, password_hash FROM dashboard_users WHERE email=$1",
    )
    .bind(email)
    .fetch_optional(&auth.pool)
    .await?;
    let Some(row) = row else {
        return Err(ApiError::Unauthorized(
            "email or password is incorrect".into(),
        ));
    };
    let hash: String = row.try_get("password_hash")?;
    if !verify_password(req.password, hash.clone(), auth).await? {
        return Err(ApiError::Unauthorized(
            "email or password is incorrect".into(),
        ));
    }
    let user = DashboardUser {
        id: row.try_get("id")?,
        email: row.try_get("email")?,
        display_name: row.try_get("display_name")?,
    };
    let mut token_bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut token_bytes);
    let token = URL_SAFE_NO_PAD.encode(token_bytes);
    let mut tx = auth.pool.begin().await?;
    let current_hash: String =
        query::<Postgres>("SELECT password_hash FROM dashboard_users WHERE id=$1 FOR SHARE")
            .bind(user.id)
            .fetch_one(&mut *tx)
            .await?
            .try_get("password_hash")?;
    if current_hash != hash {
        return Err(ApiError::Unauthorized(
            "email or password is incorrect".into(),
        ));
    }
    query::<Postgres>("INSERT INTO dashboard_sessions (user_id, token_hash, expires_at) VALUES ($1,$2,now() + interval '12 hours')")
        .bind(user.id).bind(sha256_hex(&token)).execute(&mut *tx).await?;
    tx.commit().await?;
    let mut response = Json(user).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&session_cookie(&token, auth.secure_cookie))
            .map_err(|_| ApiError::Internal("cookie error".into()))?,
    );
    Ok(response)
}

pub async fn current(
    State(state): State<crate::AppState>,
    headers: HeaderMap,
) -> Result<Json<DashboardUser>, ApiError> {
    let auth = &state.dashboard_auth;
    session_user(&auth.pool, &headers)
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::Unauthorized("dashboard sign-in required".into()))
}

pub async fn logout(
    State(state): State<crate::AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let auth = &state.dashboard_auth;
    if let Some(token) = cookie_token(&headers) {
        query::<Postgres>("DELETE FROM dashboard_sessions WHERE token_hash=$1")
            .bind(sha256_hex(&token))
            .execute(&auth.pool)
            .await?;
    }
    let mut response = axum::http::StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&clear_cookie(auth.secure_cookie))
            .map_err(|_| ApiError::Internal("cookie error".into()))?,
    );
    Ok(response)
}

pub async fn update_profile(
    State(state): State<crate::AppState>,
    headers: HeaderMap,
    Json(req): Json<ProfileRequest>,
) -> Result<Json<DashboardUser>, ApiError> {
    let auth = &state.dashboard_auth;
    let user = session_user(&auth.pool, &headers)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("dashboard sign-in required".into()))?;
    let name = req.display_name.trim();
    if name.is_empty() || name.len() > 120 {
        return Err(ApiError::BadRequest(
            "display name must contain 1 to 120 characters".into(),
        ));
    }
    query::<Postgres>("UPDATE dashboard_users SET display_name=$2, updated_at=now() WHERE id=$1")
        .bind(user.id)
        .bind(name)
        .execute(&auth.pool)
        .await?;
    Ok(Json(DashboardUser {
        display_name: name.to_owned(),
        ..user
    }))
}

pub async fn update_password(
    State(state): State<crate::AppState>,
    headers: HeaderMap,
    Json(req): Json<PasswordRequest>,
) -> Result<Response, ApiError> {
    let auth = &state.dashboard_auth;
    if req.current_password.len() > PASSWORD_MAX_BYTES {
        return Err(ApiError::BadRequest("current password is too long".into()));
    }
    let user = session_user(&auth.pool, &headers)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("dashboard sign-in required".into()))?;
    if !valid_password(&req.new_password) {
        return Err(ApiError::BadRequest(format!(
            "new password must contain at least {PASSWORD_MIN_BYTES} bytes and at most {PASSWORD_MAX_BYTES} bytes"
        )));
    }
    let mut tx = auth.pool.begin().await?;
    let row = query::<Postgres>("SELECT password_hash FROM dashboard_users WHERE id=$1 FOR UPDATE")
        .bind(user.id)
        .fetch_one(&mut *tx)
        .await?;
    let old_hash: String = row.try_get("password_hash")?;
    if !verify_password(req.current_password, old_hash, auth).await? {
        return Err(ApiError::BadRequest("current password is incorrect".into()));
    }
    let new_hash = hash_password(req.new_password, auth).await?;
    query::<Postgres>("UPDATE dashboard_users SET password_hash=$2, updated_at=now() WHERE id=$1")
        .bind(user.id)
        .bind(new_hash)
        .execute(&mut *tx)
        .await?;
    query::<Postgres>("DELETE FROM dashboard_sessions WHERE user_id=$1")
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(axum::http::StatusCode::NO_CONTENT.into_response())
}
