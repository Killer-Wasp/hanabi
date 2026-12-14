use std::str::FromStr;

use hanabi_common::crypto::sha256_hex;
use hanabi_common::dto::{
    CreateRuleRequest, PipelineRoutingBundle, RuleBundleItem, RuleBundleResponse, RuleKind,
    RuleSummary, UpdateRuleRequest,
};
use sqlx_core::query::query;
use sqlx_core::row::Row;
use sqlx_postgres::{PgPool, PgRow, Postgres};
use uuid::Uuid;

use crate::db::pipelines::get_pipeline_routing_bundle;
use crate::error::ApiError;
use crate::sigma_service::extract_rule_metadata;

/// Computes the deterministic SHA-256 ETag for a rule bundle independent of input slice order.
pub fn compute_rules_etag(items: &[RuleBundleItem]) -> String {
    compute_bundle_etag(items, None)
}

/// Computes the deterministic SHA-256 ETag for a rule bundle and optional pipeline routing config.
pub fn compute_bundle_etag(
    items: &[RuleBundleItem],
    routing: Option<&PipelineRoutingBundle>,
) -> String {
    let mut pairs: Vec<(Uuid, i64)> = items.iter().map(|r| (r.id, r.version)).collect();
    pairs.sort_by_key(|(id, _)| *id);
    let mut canonical = pairs
        .iter()
        .map(|(id, v)| format!("{id}:{v}"))
        .collect::<Vec<_>>()
        .join("\n");
    if let Some(r) = routing {
        canonical.push_str(&format!("\nrouting:v{}", r.version));
        let mut pipe_pairs: Vec<(Uuid, i64)> =
            r.pipelines.iter().map(|p| (p.id, p.version)).collect();
        pipe_pairs.sort_by_key(|(id, _)| *id);
        for (pid, pver) in pipe_pairs {
            canonical.push_str(&format!("\npipeline:{pid}:{pver}"));
        }
    }
    sha256_hex(&canonical)
}

fn map_rule_row(row: &PgRow) -> Result<RuleSummary, ApiError> {
    let kind_str: String = row.try_get("rule_kind")?;
    let rule_kind = RuleKind::from_str(&kind_str).unwrap_or_default();
    let filter_target_rules: Vec<String> = row.try_get("filter_target_rules")?;

    Ok(RuleSummary {
        id: row.try_get("id")?,
        sigma_id: row.try_get("sigma_id")?,
        title: row.try_get("title")?,
        description: row.try_get("description")?,
        level: row.try_get("level")?,
        logsource_product: row.try_get("logsource_product")?,
        logsource_category: row.try_get("logsource_category")?,
        logsource_service: row.try_get("logsource_service")?,
        mitre_tags: row.try_get("mitre_tags")?,
        rule_kind,
        filter_target_rules,
        yaml_content: row.try_get("yaml_content")?,
        enabled: row.try_get("enabled")?,
        pack_name: row.try_get("pack_name")?,
        version: row.try_get("version")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// Lists all stored Sigma rules ordered by pack name and title.
///
/// # Errors
///
/// Returns [`ApiError`] if the database query or row mapping fails.
pub async fn list_rules(pool: &PgPool) -> Result<Vec<RuleSummary>, ApiError> {
    list_rules_by_kind(pool, None).await
}

/// Lists stored Sigma rules optionally filtered by [`RuleKind`].
///
/// # Errors
///
/// Returns [`ApiError`] if the database query or row mapping fails.
pub async fn list_rules_by_kind(
    pool: &PgPool,
    kind: Option<RuleKind>,
) -> Result<Vec<RuleSummary>, ApiError> {
    let rows = if let Some(k) = kind {
        query::<Postgres>(
            "SELECT * FROM rules WHERE rule_kind = $1 ORDER BY pack_name ASC, title ASC",
        )
        .bind(k.as_str())
        .fetch_all(pool)
        .await?
    } else {
        query::<Postgres>("SELECT * FROM rules ORDER BY pack_name ASC, title ASC")
            .fetch_all(pool)
            .await?
    };
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(map_rule_row(&r)?);
    }
    Ok(out)
}

/// Lists all enabled Sigma filter / suppression policy rules.
///
/// # Errors
///
/// Returns [`ApiError`] if querying PostgreSQL fails.
pub async fn list_enabled_filter_rules(pool: &PgPool) -> Result<Vec<RuleSummary>, ApiError> {
    let rows = query::<Postgres>(
        "SELECT * FROM rules WHERE rule_kind = 'filter' AND enabled = TRUE ORDER BY title ASC",
    )
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(map_rule_row(&r)?);
    }
    Ok(out)
}

/// Fetches a single Sigma rule by database UUID.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if no rule exists with `id`, or a database error on query failure.
pub async fn get_rule(pool: &PgPool, id: Uuid) -> Result<RuleSummary, ApiError> {
    let row = query::<Postgres>("SELECT * FROM rules WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("rule {id} not found")))?;
    map_rule_row(&row)
}

/// Fetches all Sigma rules matching any UUID in `ids`.
///
/// # Errors
///
/// Returns [`ApiError`] if the database query or row mapping fails.
pub async fn get_rules_by_ids(pool: &PgPool, ids: &[Uuid]) -> Result<Vec<RuleSummary>, ApiError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = query::<Postgres>("SELECT * FROM rules WHERE id = ANY($1)")
        .bind(ids)
        .fetch_all(pool)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(map_rule_row(&r)?);
    }
    Ok(out)
}

/// Returns all enabled Sigma rules and their deterministic bundle ETag.
///
/// # Errors
///
/// Returns [`ApiError`] if the database query fails.
pub async fn list_enabled_rules_bundle(pool: &PgPool) -> Result<RuleBundleResponse, ApiError> {
    let rows = query::<Postgres>(
        "SELECT id, sigma_id, yaml_content, version FROM rules WHERE enabled = TRUE ORDER BY id ASC",
    )
    .fetch_all(pool)
    .await?;

    let mut rules = Vec::with_capacity(rows.len());
    for row in rows {
        rules.push(RuleBundleItem {
            id: row.try_get("id")?,
            sigma_id: row.try_get("sigma_id")?,
            yaml_content: row.try_get("yaml_content")?,
            version: row.try_get("version")?,
        });
    }
    let routing = get_pipeline_routing_bundle(pool).await?;
    let etag = compute_bundle_etag(&rules, Some(&routing));
    Ok(RuleBundleResponse {
        etag,
        rules,
        pipeline_routing: Some(routing),
    })
}

/// Validates and inserts a new Sigma rule into the database.
///
/// # Errors
///
/// Returns [`ApiError::Unprocessable`] if YAML validation fails, or a database error on insert failure.
pub async fn create_rule(pool: &PgPool, req: CreateRuleRequest) -> Result<RuleSummary, ApiError> {
    let meta = extract_rule_metadata(&req.yaml_content).map_err(|diags| {
        let details = serde_json::to_value(diags).ok();
        ApiError::Unprocessable("invalid Sigma YAML".to_string(), details)
    })?;

    let enabled = req.enabled.unwrap_or(true);
    let pack_name = req.pack_name.unwrap_or_else(|| "custom".to_string());

    let row = query::<Postgres>(
        r#"
        INSERT INTO rules (
            sigma_id, title, description, level,
            logsource_product, logsource_category, logsource_service,
            mitre_tags, rule_kind, filter_target_rules, yaml_content, enabled, pack_name
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        RETURNING *
        "#,
    )
    .bind(&meta.sigma_id)
    .bind(&meta.title)
    .bind(&meta.description)
    .bind(&meta.level)
    .bind(&meta.logsource_product)
    .bind(&meta.logsource_category)
    .bind(&meta.logsource_service)
    .bind(&meta.mitre_tags)
    .bind(meta.rule_kind.as_str())
    .bind(&meta.filter_target_rules)
    .bind(&req.yaml_content)
    .bind(enabled)
    .bind(&pack_name)
    .fetch_one(pool)
    .await?;

    map_rule_row(&row)
}

/// Updates an existing Sigma rule, bumping its revision version.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if `id` does not exist, or [`ApiError::Unprocessable`] if the
/// updated YAML fails validation.
pub async fn update_rule(
    pool: &PgPool,
    id: Uuid,
    req: UpdateRuleRequest,
) -> Result<RuleSummary, ApiError> {
    let existing = get_rule(pool, id).await?;

    let new_yaml = req.yaml_content.unwrap_or(existing.yaml_content);
    let meta = extract_rule_metadata(&new_yaml).map_err(|diags| {
        let details = serde_json::to_value(diags).ok();
        ApiError::Unprocessable("invalid Sigma YAML".to_string(), details)
    })?;
    let enabled = req.enabled.unwrap_or(existing.enabled);
    let pack_name = req.pack_name.unwrap_or(existing.pack_name);

    let row = query::<Postgres>(
        r#"
        UPDATE rules
        SET sigma_id = $2,
            title = $3,
            description = $4,
            level = $5,
            logsource_product = $6,
            logsource_category = $7,
            logsource_service = $8,
            mitre_tags = $9,
            rule_kind = $10,
            filter_target_rules = $11,
            yaml_content = $12,
            enabled = $13,
            pack_name = $14,
            version = version + 1,
            updated_at = now()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(id)
    .bind(&meta.sigma_id)
    .bind(&meta.title)
    .bind(&meta.description)
    .bind(&meta.level)
    .bind(&meta.logsource_product)
    .bind(&meta.logsource_category)
    .bind(&meta.logsource_service)
    .bind(&meta.mitre_tags)
    .bind(meta.rule_kind.as_str())
    .bind(&meta.filter_target_rules)
    .bind(&new_yaml)
    .bind(enabled)
    .bind(&pack_name)
    .fetch_one(pool)
    .await?;

    map_rule_row(&row)
}

/// Deletes a Sigma rule by UUID.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if no rule exists with `id`.
pub async fn delete_rule(pool: &PgPool, id: Uuid) -> Result<(), ApiError> {
    let res = query::<Postgres>("DELETE FROM rules WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound(format!("rule {id} not found")));
    }
    Ok(())
}
