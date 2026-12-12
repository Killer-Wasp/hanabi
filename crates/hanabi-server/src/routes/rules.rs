use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use hanabi_common::dto::{CreateRuleRequest, LintRequest, RuleTestRequest, UpdateRuleRequest};
use uuid::Uuid;

use crate::AppState;
use crate::db::agents::list_agents;
use crate::db::rules::{create_rule, delete_rule, get_rules_by_ids, list_rules, update_rule};
use crate::error::ApiError;
use crate::sigma_service::{compute_attack_coverage, lint_sigma_yaml, test_rules_against_logs};

/// `GET /api/v1/rules` handler listing all stored Sigma rules.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn get_rules(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let rules = list_rules(&state.pool).await?;
    Ok(Json(rules))
}

/// `POST /api/v1/rules` handler validating and creating a new Sigma rule.
///
/// # Errors
///
/// Returns [`ApiError`] if YAML validation or database insertion fails.
pub async fn post_rule(
    State(state): State<AppState>,
    Json(req): Json<CreateRuleRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let rule = create_rule(&state.pool, req).await?;
    Ok((StatusCode::CREATED, Json(rule)))
}

/// `PUT /api/v1/rules/{id}` handler updating an existing Sigma rule.
///
/// # Errors
///
/// Returns [`ApiError`] if the rule is missing or YAML validation fails.
pub async fn put_rule(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateRuleRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let rule = update_rule(&state.pool, id, req).await?;
    Ok(Json(rule))
}

/// `DELETE /api/v1/rules/{id}` handler deleting a Sigma rule.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the rule does not exist.
pub async fn remove_rule(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    delete_rule(&state.pool, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/rules/lint` handler linting Sigma YAML on a blocking worker thread.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] if the blocking worker task fails.
pub async fn lint_rule(Json(req): Json<LintRequest>) -> Result<impl IntoResponse, ApiError> {
    let res = tokio::task::spawn_blocking(move || lint_sigma_yaml(&req.yaml_content))
        .await
        .map_err(|e| ApiError::Internal(format!("lint task failed: {e}")))?;
    Ok(Json(res))
}

/// `POST /api/v1/rules/test` handler dry-run testing rules against sample logs on a blocking worker thread.
///
/// # Errors
///
/// Returns [`ApiError`] if fetching stored rules fails, inputs are invalid, or the blocking task fails.
pub async fn test_rules(
    State(state): State<AppState>,
    Json(req): Json<RuleTestRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let db_rules = match req.rule_ids {
        Some(ref ids) => get_rules_by_ids(&state.pool, ids).await?,
        None => Vec::new(),
    };

    let yaml_content = req.yaml_content;
    let sample_logs = req.sample_logs;
    let res = tokio::task::spawn_blocking(move || {
        test_rules_against_logs(yaml_content.as_deref(), &db_rules, &sample_logs)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("rule test task failed: {e}")))??;
    Ok(Json(res))
}

/// `GET /api/v1/coverage` handler computing MITRE ATT&CK coverage on a blocking worker thread.
///
/// # Errors
///
/// Returns [`ApiError`] if loading rules/agents or the blocking worker task fails.
pub async fn get_coverage(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let rules = list_rules(&state.pool).await?;
    let agents = list_agents(&state.pool).await?;
    let cov = tokio::task::spawn_blocking(move || compute_attack_coverage(&rules, &agents))
        .await
        .map_err(|e| ApiError::Internal(format!("coverage task failed: {e}")))?;
    Ok(Json(cov))
}
