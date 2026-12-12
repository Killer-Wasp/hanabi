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

pub async fn get_rules(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let rules = list_rules(&state.pool).await?;
    Ok(Json(rules))
}

pub async fn post_rule(
    State(state): State<AppState>,
    Json(req): Json<CreateRuleRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let rule = create_rule(&state.pool, req).await?;
    Ok((StatusCode::CREATED, Json(rule)))
}

pub async fn put_rule(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateRuleRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let rule = update_rule(&state.pool, id, req).await?;
    Ok(Json(rule))
}

pub async fn remove_rule(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    delete_rule(&state.pool, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn lint_rule(Json(req): Json<LintRequest>) -> impl IntoResponse {
    Json(lint_sigma_yaml(&req.yaml_content))
}

pub async fn test_rules(
    State(state): State<AppState>,
    Json(req): Json<RuleTestRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let db_rules = match req.rule_ids {
        Some(ref ids) => get_rules_by_ids(&state.pool, ids).await?,
        None => Vec::new(),
    };

    let res = test_rules_against_logs(req.yaml_content.as_deref(), &db_rules, &req.sample_logs)?;
    Ok(Json(res))
}

pub async fn get_coverage(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let rules = list_rules(&state.pool).await?;
    let agents = list_agents(&state.pool).await?;
    Ok(Json(compute_attack_coverage(&rules, &agents)))
}
