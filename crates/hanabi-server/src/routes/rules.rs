use std::str::FromStr;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use hanabi_common::decode::default_hanabi_routing_bundle;
use hanabi_common::dto::{
    CoverageWeightPreset, CreateRuleRequest, LintRequest, RuleKind, RuleTestRequest,
    UpdateRuleRequest,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::AppState;
use crate::db::agents::list_agents;
use crate::db::alerts::query_alert_counts_by_rule_24h;
use crate::db::pipelines::get_pipeline_routing_bundle;
use crate::db::rules::{
    create_rule, delete_rule, get_rules_by_ids, list_enabled_filter_rules, list_rules,
    list_rules_by_kind, update_rule,
};
use crate::error::ApiError;
use crate::sigma_service::{
    compute_attack_coverage_with_options, export_coverage_csv, extract_rule_metadata,
    lint_sigma_yaml, test_rules_against_logs_with_options,
};

/// Optional query parameters for `GET /api/v1/rules`.
#[derive(Debug, Default, Deserialize)]
pub struct RulesQueryParams {
    /// Optional rule kind filter (`detection`, `correlation`, `filter`).
    pub kind: Option<String>,
}

/// Optional query parameters for `GET /api/v1/coverage`.
#[derive(Debug, Default, Deserialize)]
pub struct CoverageQueryParams {
    /// Optional weighting preset (`balanced`, `enterprise_windows`, `cloud_aws`, `linux_server`, `network_edge`).
    pub preset: Option<String>,
    /// Optional response format (`json` or `csv`).
    pub format: Option<String>,
}

/// `GET /api/v1/rules` handler listing stored Sigma rules optionally filtered by kind.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] if `kind` is invalid, or [`ApiError`] if querying PostgreSQL fails.
pub async fn get_rules(
    State(state): State<AppState>,
    Query(params): Query<RulesQueryParams>,
) -> Result<impl IntoResponse, ApiError> {
    let kind = match params.kind {
        Some(ref s) if !s.trim().is_empty() => {
            Some(RuleKind::from_str(s).map_err(ApiError::BadRequest)?)
        }
        _ => None,
    };
    let rules = list_rules_by_kind(&state.pool, kind).await?;
    Ok(Json(rules))
}

/// `GET /api/v1/policies` handler listing stored Sigma filter suppression policies.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn get_policies(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let policies = list_rules_by_kind(&state.pool, Some(RuleKind::Filter)).await?;
    Ok(Json(policies))
}

/// `POST /api/v1/policies` handler validating and creating a new Sigma `filter` suppression policy.
///
/// # Errors
///
/// Returns [`ApiError::Unprocessable`] if the YAML is invalid or is not a Sigma `filter` rule.
pub async fn post_policy(
    State(state): State<AppState>,
    Json(mut req): Json<CreateRuleRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let meta = extract_rule_metadata(&req.yaml_content).map_err(|diags| {
        let details = serde_json::to_value(diags).ok();
        ApiError::Unprocessable("invalid Sigma filter YAML".to_string(), details)
    })?;
    if meta.rule_kind != RuleKind::Filter {
        return Err(ApiError::Unprocessable(
            "suppression policy YAML must contain a Sigma 'filter:' document".to_string(),
            None,
        ));
    }
    if req.pack_name.is_none() {
        req.pack_name = Some("suppression".to_string());
    }
    let created = create_rule(&state.pool, req).await?;
    Ok((StatusCode::CREATED, Json(created)))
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
    let filter_rules = if req.include_active_filters {
        list_enabled_filter_rules(&state.pool).await?
    } else {
        Vec::new()
    };
    let mut routing = get_pipeline_routing_bundle(&state.pool).await?;
    if !req.use_configured_pipelines {
        let schema_yaml = routing.schema_yaml.take();
        routing = default_hanabi_routing_bundle();
        routing.schema_yaml = schema_yaml;
    }
    let routing = Some(routing);

    let yaml_content = req.yaml_content;
    let sample_logs = req.sample_logs;
    let enable_correlation = req.enable_correlation;
    let res = tokio::task::spawn_blocking(move || {
        test_rules_against_logs_with_options(
            yaml_content.as_deref(),
            &db_rules,
            &filter_rules,
            &sample_logs,
            enable_correlation,
            routing.as_ref(),
        )
    })
    .await
    .map_err(|e| ApiError::Internal(format!("rule test task failed: {e}")))??;
    Ok(Json(res))
}

/// `GET /api/v1/coverage` handler computing MITRE ATT&CK coverage with optional weighting preset
/// and JSON or CSV export format.
///
/// # Errors
///
/// Returns [`ApiError`] if query parameters are invalid, loading data fails, or the blocking task fails.
pub async fn get_coverage(
    State(state): State<AppState>,
    Query(params): Query<CoverageQueryParams>,
) -> Result<Response, ApiError> {
    let preset = match params.preset {
        Some(ref p) if !p.trim().is_empty() => {
            CoverageWeightPreset::from_str(p).map_err(ApiError::BadRequest)?
        }
        _ => CoverageWeightPreset::Balanced,
    };
    let export_csv = params
        .format
        .as_deref()
        .is_some_and(|f| f.trim().eq_ignore_ascii_case("csv"));

    let rules = list_rules(&state.pool).await?;
    let agents = list_agents(&state.pool).await?;
    let rule_alerts_24h = query_alert_counts_by_rule_24h(&state.pool).await?;
    let cov = tokio::task::spawn_blocking(move || {
        compute_attack_coverage_with_options(&rules, &agents, &rule_alerts_24h, preset)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("coverage task failed: {e}")))?;

    if export_csv {
        let csv_body = export_coverage_csv(&cov);
        let mut resp = (StatusCode::OK, csv_body).into_response();
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/csv; charset=utf-8"),
        );
        resp.headers_mut().insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"hanabi-attack-coverage.csv\""),
        );
        return Ok(resp);
    }

    Ok(Json(cov).into_response())
}
