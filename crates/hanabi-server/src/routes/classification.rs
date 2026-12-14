use axum::Json;
use axum::extract::State;
use hanabi_common::classification::{BUILTIN_SCHEMA_YAML, schema_classifier};
use hanabi_common::decode::{classify_schema, decode_log_line};
use hanabi_common::dto::{
    SchemaClassificationResponse, SchemaClassificationTestRequest,
    SchemaClassificationTestResult, UpdateSchemaClassificationRequest,
};

use crate::AppState;
use crate::db::pipelines::{get_pipeline_routing_bundle, update_schema_classification};
use crate::error::ApiError;

/// Returns the active classification YAML and editable platform defaults.
pub async fn get_classification(
    State(state): State<AppState>,
) -> Result<Json<SchemaClassificationResponse>, ApiError> {
    let routing = get_pipeline_routing_bundle(&state.pool).await?;
    Ok(Json(SchemaClassificationResponse {
        schema_yaml: routing
            .schema_yaml
            .unwrap_or_else(|| BUILTIN_SCHEMA_YAML.to_owned()),
        builtin_yaml: BUILTIN_SCHEMA_YAML.to_owned(),
        version: routing.version,
    }))
}

/// Validates and publishes schema classification YAML using optimistic concurrency.
pub async fn put_classification(
    State(state): State<AppState>,
    Json(req): Json<UpdateSchemaClassificationRequest>,
) -> Result<Json<SchemaClassificationResponse>, ApiError> {
    schema_classifier(Some(&req.schema_yaml)).map_err(|error| {
        ApiError::Unprocessable(format!("invalid schema classification YAML: {error}"), None)
    })?;
    let stored_yaml = (req.schema_yaml != BUILTIN_SCHEMA_YAML).then_some(req.schema_yaml.as_str());
    let version = update_schema_classification(
        &state.pool,
        stored_yaml,
        req.expected_version,
    )
    .await?;
    Ok(Json(SchemaClassificationResponse {
        schema_yaml: req.schema_yaml,
        builtin_yaml: BUILTIN_SCHEMA_YAML.to_owned(),
        version,
    }))
}

/// Compiles a draft signature document and classifies sample logs against it.
pub async fn test_classification(
    Json(req): Json<SchemaClassificationTestRequest>,
) -> Result<Json<Vec<SchemaClassificationTestResult>>, ApiError> {
    let classifier = schema_classifier(Some(&req.schema_yaml)).map_err(|error| {
        ApiError::Unprocessable(format!("invalid schema classification YAML: {error}"), None)
    })?;
    let results = tokio::task::spawn_blocking(move || {
        req.sample_logs
            .into_iter()
            .map(|line| {
                let decoded = decode_log_line(&line);
                let (detected_format, schema) = match decoded {
                    Some(decoded) => (
                        decoded.detected_format.to_owned(),
                        classify_schema(&classifier, &decoded),
                    ),
                    None => ("empty".to_owned(), "unknown".to_owned()),
                };
                SchemaClassificationTestResult {
                    line,
                    detected_format,
                    schema,
                }
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|error| ApiError::Internal(format!("classification preview failed: {error}")))?;
    Ok(Json(results))
}
