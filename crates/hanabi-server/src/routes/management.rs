use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use hanabi_common::config::{AgentConfig, AgentConfigPatch};
use hanabi_common::dto::{
    CreateEnrollmentTokenRequest, CreateSinkRequest, ServerIdentityResponse, SseEvent,
    UpdateSinkRequest,
};
use uuid::Uuid;

use crate::AppState;
use crate::db::agents::{
    create_enrollment_token, delete_agent, get_global_settings, list_agents,
    list_enrollment_tokens, patch_agent_config, revoke_agent, revoke_enrollment_token,
    update_global_settings,
};
use crate::db::sinks::{create_sink, delete_sink, get_sink_record, list_sinks, update_sink};
use crate::error::ApiError;
use crate::sinks_worker::send_test_sink;

pub async fn get_server_identity(State(state): State<AppState>) -> impl IntoResponse {
    Json(ServerIdentityResponse {
        server_id: state.identity.server_id,
        server_pubkey: state.identity.server_pubkey.clone(),
    })
}

pub async fn list_tokens(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let tokens = list_enrollment_tokens(&state.pool).await?;
    Ok(Json(tokens))
}

pub async fn create_token(
    State(state): State<AppState>,
    Json(req): Json<CreateEnrollmentTokenRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let created = create_enrollment_token(&state.pool, req).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn delete_token(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    revoke_enrollment_token(&state.pool, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_settings(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let settings = get_global_settings(&state.pool).await?;
    Ok(Json(settings))
}

pub async fn put_settings(
    State(state): State<AppState>,
    Json(cfg): Json<AgentConfig>,
) -> Result<impl IntoResponse, ApiError> {
    let updated = update_global_settings(&state.pool, cfg).await?;
    Ok(Json(updated))
}

pub async fn get_agents(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let agents = list_agents(&state.pool).await?;
    Ok(Json(agents))
}

pub async fn patch_config(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
    Json(patch): Json<AgentConfigPatch>,
) -> Result<impl IntoResponse, ApiError> {
    let updated = patch_agent_config(&state.pool, &agent_id, patch).await?;
    Ok(Json(updated))
}

pub async fn post_revoke_agent(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let revoked = revoke_agent(&state.pool, &agent_id).await?;
    let _ = state.sse_tx.send(SseEvent::AgentStatus(revoked.clone()));
    Ok(Json(revoked))
}

pub async fn remove_agent(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    delete_agent(&state.pool, &agent_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_sinks(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let sinks = list_sinks(&state.pool).await?;
    Ok(Json(sinks))
}

pub async fn post_sink(
    State(state): State<AppState>,
    Json(req): Json<CreateSinkRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let sink = create_sink(&state.pool, req).await?;
    Ok((StatusCode::CREATED, Json(sink)))
}

pub async fn put_sink(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateSinkRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let sink = update_sink(&state.pool, id, req).await?;
    Ok(Json(sink))
}

pub async fn remove_sink(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    delete_sink(&state.pool, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test_sink(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let sink = get_sink_record(&state.pool, id).await?;
    let res = send_test_sink(&state.http_client, &sink).await;
    Ok(Json(res))
}
