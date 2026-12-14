use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use hanabi_common::config::{AgentConfig, AgentConfigPatch};
use hanabi_common::dto::{
    CreateEnrollmentTokenRequest, CreateSinkRequest, DerivedAgentStatus, LiveSamplesResponse,
    ServerIdentityResponse, SseEvent, ToggleSampleTapRequest, UpdateSinkRequest,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::AppState;
use crate::db::agents::{
    create_enrollment_token, delete_agent, get_global_settings, list_agents,
    list_enrollment_tokens, patch_agent_config, revoke_agent, revoke_enrollment_token,
    update_global_settings,
};
use crate::db::alerts::query_alert_volume_by_schema_24h;
use crate::db::rules::list_rules;
use crate::db::sinks::{create_sink, delete_sink, get_sink_record, list_sinks, update_sink};
use crate::error::ApiError;
use crate::sigma_service::compute_sources_inventory;
use crate::sinks_worker::send_test_sink;

/// `GET /api/v1/server/identity` handler returning the server's UUID and Ed25519 public key.
pub async fn get_server_identity(State(state): State<AppState>) -> impl IntoResponse {
    Json(ServerIdentityResponse {
        server_id: state.identity.server_id,
        server_pubkey: state.identity.server_pubkey.clone(),
    })
}

/// `GET /api/v1/enrollment-tokens` handler listing enrollment tokens.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn list_tokens(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let tokens = list_enrollment_tokens(&state.pool).await?;
    Ok(Json(tokens))
}

/// `POST /api/v1/enrollment-tokens` handler creating a new enrollment token.
///
/// # Errors
///
/// Returns [`ApiError`] if request validation or database insertion fails.
pub async fn create_token(
    State(state): State<AppState>,
    Json(req): Json<CreateEnrollmentTokenRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let created = create_enrollment_token(&state.pool, req).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `DELETE /api/v1/enrollment-tokens/{id}` handler revoking an enrollment token.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the token does not exist.
pub async fn delete_token(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    revoke_enrollment_token(&state.pool, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/agents/settings` handler returning global agent configuration.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn get_settings(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let settings = get_global_settings(&state.pool).await?;
    Ok(Json(settings))
}

/// `PUT /api/v1/agents/settings` handler validating and updating global agent configuration.
///
/// # Errors
///
/// Returns [`ApiError`] if validation or database update fails.
pub async fn put_settings(
    State(state): State<AppState>,
    Json(cfg): Json<AgentConfig>,
) -> Result<impl IntoResponse, ApiError> {
    let updated = update_global_settings(&state.pool, cfg).await?;
    Ok(Json(updated))
}

/// `GET /api/v1/agents` handler listing all enrolled agents.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn get_agents(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let agents = list_agents(&state.pool).await?;
    Ok(Json(agents))
}

/// `PATCH /api/v1/agents/{agent_id}/config` handler patching per-agent config overrides.
///
/// # Errors
///
/// Returns [`ApiError`] if the agent is missing or validation fails.
pub async fn patch_config(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
    Json(patch): Json<AgentConfigPatch>,
) -> Result<impl IntoResponse, ApiError> {
    let updated = patch_agent_config(&state.pool, &agent_id, patch).await?;
    Ok(Json(updated))
}

/// `POST /api/v1/agents/{agent_id}/revoke` handler revoking an agent and emitting SSE.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the agent does not exist.
pub async fn post_revoke_agent(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let revoked = revoke_agent(&state.pool, &agent_id).await?;
    let _ = state
        .sse_tx
        .send(SseEvent::AgentStatus(Box::new(revoked.clone())));
    Ok(Json(revoked))
}

/// `DELETE /api/v1/agents/{agent_id}` handler removing an agent record.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the agent does not exist.
pub async fn remove_agent(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    delete_agent(&state.pool, &agent_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/sinks` handler listing configured outbound sinks.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn get_sinks(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let sinks = list_sinks(&state.pool).await?;
    Ok(Json(sinks))
}

/// `POST /api/v1/sinks` handler creating a new outbound sink.
///
/// # Errors
///
/// Returns [`ApiError`] if validation or database insertion fails.
pub async fn post_sink(
    State(state): State<AppState>,
    Json(req): Json<CreateSinkRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let sink = create_sink(&state.pool, req).await?;
    Ok((StatusCode::CREATED, Json(sink)))
}

/// `PUT /api/v1/sinks/{id}` handler updating an outbound sink.
///
/// # Errors
///
/// Returns [`ApiError`] if the sink does not exist or validation fails.
pub async fn put_sink(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateSinkRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let sink = update_sink(&state.pool, id, req).await?;
    Ok(Json(sink))
}

/// `DELETE /api/v1/sinks/{id}` handler deleting an outbound sink.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the sink does not exist.
pub async fn remove_sink(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    delete_sink(&state.pool, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/sinks/{id}/test` handler sending a synthetic connectivity test event.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the sink does not exist.
pub async fn test_sink(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let sink = get_sink_record(&state.pool, id).await?;
    let res = send_test_sink(&state.http_client, &sink).await;
    Ok(Json(res))
}

/// `GET /api/v1/sources` handler aggregating discovered sources, parser health, active rules,
/// and 24-hour alert volume across the fleet.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn get_sources(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let agents = list_agents(&state.pool).await?;
    let rules = list_rules(&state.pool).await?;
    let alert_vol = query_alert_volume_by_schema_24h(&state.pool).await?;
    let inventory =
        tokio::task::spawn_blocking(move || compute_sources_inventory(&agents, &rules, &alert_vol))
            .await
            .map_err(|e| ApiError::Internal(format!("sources inventory task failed: {e}")))?;
    Ok(Json(inventory))
}

/// Optional query parameters for `GET /api/v1/samples`.
#[derive(Debug, Default, Deserialize)]
pub struct SamplesQueryParams {
    /// Optional classified schema filter.
    pub schema: Option<String>,
    /// Optional reporting agent identifier filter.
    pub agent_id: Option<String>,
    /// Maximum sample records to return (default 50, capped at 200).
    pub limit: Option<usize>,
}

/// `GET /api/v1/samples` handler returning bounded live sample tap events collected from agents.
///
/// # Errors
///
/// Returns [`ApiError`] if querying active agents fails.
pub async fn get_samples(
    State(state): State<AppState>,
    Query(params): Query<SamplesQueryParams>,
) -> Result<impl IntoResponse, ApiError> {
    let agents = list_agents(&state.pool).await?;
    let tap_enabled_agents: Vec<String> = agents
        .into_iter()
        .filter(|a| {
            matches!(
                a.status,
                DerivedAgentStatus::Online | DerivedAgentStatus::Degraded
            ) && a.effective_config.sample_tap_enabled
        })
        .map(|a| a.agent_id)
        .collect();

    let samples = state
        .sample_store
        .read()
        .map(|store| {
            store.query(
                params.schema.as_deref().filter(|s| !s.trim().is_empty()),
                params.agent_id.as_deref().filter(|s| !s.trim().is_empty()),
                params.limit.unwrap_or(50),
            )
        })
        .unwrap_or_default();

    Ok(Json(LiveSamplesResponse {
        samples,
        tap_enabled_agents,
    }))
}

/// `POST /api/v1/agents/{agent_id}/sample-tap` handler toggling bounded live sample tapping via
/// per-agent config overrides.
///
/// # Errors
///
/// Returns [`ApiError`] if the agent is missing or `cap_per_schema` fails validation.
pub async fn post_agent_sample_tap(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
    Json(req): Json<ToggleSampleTapRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let patch = AgentConfigPatch {
        sample_tap_enabled: Some(Some(req.enabled)),
        sample_tap_cap_per_schema: req.cap_per_schema.map(Some),
        ..Default::default()
    };
    let updated = patch_agent_config(&state.pool, &agent_id, patch).await?;
    Ok(Json(updated))
}
