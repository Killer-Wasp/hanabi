use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use hanabi_common::decode::{list_builtin_pipelines, validate_pipeline_yaml};
use hanabi_common::dto::{
    CreatePipelineRequest, PipelinesListResponse, UpdatePipelineRequest,
    UpdatePipelineRoutingRequest, ValidatePipelineRequest, ValidatePipelineResponse,
};
use uuid::Uuid;

use crate::AppState;
use crate::db::pipelines::{
    create_pipeline, delete_pipeline, get_pipeline_routing_bundle, list_pipelines, update_pipeline,
    update_pipeline_routing,
};
use crate::error::ApiError;

/// `GET /api/v1/pipelines` handler returning built-in pipelines, custom pipelines, and routing.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn get_pipelines(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let builtins = list_builtin_pipelines();
    let custom = list_pipelines(&state.pool).await?;
    let routing = get_pipeline_routing_bundle(&state.pool).await?;
    Ok(Json(PipelinesListResponse {
        builtins,
        custom,
        routing,
    }))
}

/// `POST /api/v1/pipelines` handler validating and creating a custom processing pipeline.
///
/// # Errors
///
/// Returns [`ApiError`] if YAML validation or database insertion fails.
pub async fn post_pipeline(
    State(state): State<AppState>,
    Json(req): Json<CreatePipelineRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let created = create_pipeline(&state.pool, req).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `PUT /api/v1/pipelines/{id}` handler updating a custom processing pipeline.
///
/// # Errors
///
/// Returns [`ApiError`] if the pipeline is missing or YAML validation fails.
pub async fn put_pipeline(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdatePipelineRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let updated = update_pipeline(&state.pool, id, req).await?;
    Ok(Json(updated))
}

/// `DELETE /api/v1/pipelines/{id}` handler deleting a custom processing pipeline.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the pipeline does not exist.
pub async fn remove_pipeline(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    delete_pipeline(&state.pool, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/pipelines/validate` handler validating `rsigma` processing pipeline YAML.
pub async fn validate_pipeline(Json(req): Json<ValidatePipelineRequest>) -> impl IntoResponse {
    match validate_pipeline_yaml(&req.yaml_content) {
        Ok((name, _priority)) => Json(ValidatePipelineResponse {
            valid: true,
            name: Some(name),
            error: None,
        }),
        Err(err) => Json(ValidatePipelineResponse {
            valid: false,
            name: None,
            error: Some(err),
        }),
    }
}

/// `PUT /api/v1/pipelines/routing` handler updating schema-to-pipeline bindings and aliases.
///
/// # Errors
///
/// Returns [`ApiError`] if referenced pipelines are invalid or database update fails.
pub async fn put_pipeline_routing(
    State(state): State<AppState>,
    Json(req): Json<UpdatePipelineRoutingRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let updated = update_pipeline_routing(&state.pool, req).await?;
    Ok(Json(updated))
}
